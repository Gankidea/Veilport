#!/usr/bin/env python3
"""Controlled zero-downtime incremental deployment & rollback tool for Docker micro-apps.

Pure Python 3.10+ standard library. Uses pinned Ed25519 SSH host verification, shlex.join,
strict input allowlists, DoH DNS convergence pre-flight (prevents Let's Encrypt rate-limit burnout),
pre-flight SHA-256 TOCTOU guards, non-root volume permission handling (e.g. GoatCounter SQLite),
2-round 443+TLS end-to-end verification (new apps + existing main site & optional vault regression),
and strict automatic rollback on any failure.

Modes:
- --dry-run : Read-only DNS & remote inspection + unified diffs & plan preview (zero remote writes).
- --apply   : Timestamped backup -> port-80-only ACME cert issuance -> persistent dirs & non-root chown ->
              incremental Compose merge & backup-infra.sh update -> `docker compose up -d --no-recreate` ->
              loopback health probe -> apps-*.conf & 443 Stream SNI update -> nginx reload ->
              2-round 443+TLS end-to-end & regression verification -> strict auto-rollback on failure.
- --rollback: Strictly validated backup directory restore (/root/vps-apps-deploy-YYYYMMDD-HHMMSS).
"""
from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import ipaddress
import json
import re
import shlex
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
INFRA_DIR = PROJECT_ROOT / "outputs" / "vps-infra"
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_HOSTS = LOCAL_DIR / "hosts.json"
DEFAULT_KNOWN_HOSTS = LOCAL_DIR / "known_hosts"

DEFAULT_DOMAIN = "example.com"
DEFAULT_VAULT_DOMAIN = ""
DEFAULT_STREAM_CONF = "/etc/nginx/streams-enabled/vps-stream.conf"
DEFAULT_VAULT_CONF = "/etc/nginx/conf.d/vault.conf"
DEFAULT_COMPOSE_PATH = "/opt/infra/docker-compose.yml"
DEFAULT_BACKUP_SCRIPT_PATH = "/opt/infra/backup-infra.sh"
DEFAULT_WEBROOT = "/var/www/vps-acme"
DEFAULT_RELOAD_HOOK = "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx"
BACKUP_ROOT = Path("/root")
ALLOWED_ROLLBACK_PREFIXES = ("/etc/nginx/", "/opt/infra/")

SUPPORTED_APPS = ("vaultwarden", "ntfy", "goatcounter")
DEFAULT_ROLLOUT_APPS = ("ntfy", "goatcounter")
DEFAULT_RESOLVERS = ("google", "cloudflare")
DOH_ENDPOINTS = {
    "google": "https://dns.google/resolve?{query}",
    "cloudflare": "https://cloudflare-dns.com/dns-query?{query}",
}

DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SAFE_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
BACKUP_DIR_NAME_RE = re.compile(r"^vps-apps-deploy-\d{8}-\d{6}$")

if str(INFRA_DIR) not in sys.path:
    sys.path.insert(0, str(INFRA_DIR))

import render_docker_app as rda


REMOTE_INSPECT_SCRIPT = r"""
import hashlib, json, os, pathlib, shutil, socket, subprocess, sys

payload = json.loads(sys.argv[1])
stream_path = pathlib.Path(payload["stream_conf_path"])
if not stream_path.is_file() and str(stream_path) == "/etc/nginx/streams-enabled/vps-stream.conf":
    sdir = pathlib.Path("/etc/nginx/streams-enabled")
    if sdir.is_dir():
        for cand in sorted(sdir.glob("*.conf")):
            if not cand.is_symlink() and cand.is_file():
                st_txt = cand.read_text(encoding="utf-8", errors="replace")
                if "ssl_preread" in st_txt or "127.0.0.1:9443" in st_txt:
                    stream_path = cand
                    break
vault_conf_path = pathlib.Path(payload["vault_conf_path"])
compose_path = pathlib.Path(payload["compose_path"])
backup_script_path = pathlib.Path(payload["backup_script_path"])
reload_hook_path = pathlib.Path(payload.get("reload_hook_path", "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx"))
apps = payload["apps"]

def read_file_meta(p):
    if p.is_symlink():
        return {"exists": False, "symlink": True, "text": "", "sha256": ""}
    if not p.is_file():
        return {"exists": False, "symlink": False, "text": "", "sha256": ""}
    raw = p.read_bytes()
    return {
        "exists": True,
        "symlink": False,
        "text": raw.decode("utf-8", errors="replace"),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }

def run_cmd(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as exc:
        return -1, "", str(exc)

rc_v, out_v, err_v = run_cmd(["nginx", "-v"])
nginx_version_raw = err_v or out_v
rc_t, out_t, err_t = run_cmd(["nginx", "-t"])
certbot_path = shutil.which("certbot") or ""
reload_hook_symlink = reload_hook_path.is_symlink()
reload_hook_exists = (not reload_hook_symlink) and reload_hook_path.is_file()
reload_hook_executable = reload_hook_exists and os.access(reload_hook_path, os.X_OK)

compose_cmd = None
rc_dc2, _, _ = run_cmd(["docker", "compose", "version"])
if rc_dc2 == 0:
    compose_cmd = ["docker", "compose"]
elif shutil.which("docker-compose"):
    compose_cmd = ["docker-compose"]

def inspect_container(cname):
    rc_c, out_c, _ = run_cmd(
        ["docker", "inspect", "-f", "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", cname]
    )
    if rc_c == 0 and out_c:
        st, _, hl = out_c.partition("|")
        return {"exists": True, "status": st.strip(), "health": hl.strip() or "none"}
    return {"exists": False, "status": "absent", "health": "none"}

containers = {
    "infra-caddy": inspect_container("infra-caddy"),
    "infra-vaultwarden": inspect_container("infra-vaultwarden"),
}
apps_status = {}
for app_spec in apps:
    cname = app_spec["container_name"]
    containers[cname] = inspect_container(cname)
    port = int(app_spec["port"])
    port_listening = False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            port_listening = True
    except OSError:
        port_listening = False
    cert_file = pathlib.Path("/etc/letsencrypt/live") / app_spec["domain"] / "fullchain.pem"
    apps_status[app_spec["name"]] = {
        "domain": app_spec["domain"],
        "port": port,
        "port_listening": port_listening,
        "cert_exists": cert_file.exists(),
        "nginx_conf": read_file_meta(pathlib.Path(app_spec["nginx_target_path"])),
        "container": containers[cname],
    }

print(json.dumps({
    "nginx_version_raw": nginx_version_raw,
    "nginx_test_ok": rc_t == 0,
    "nginx_test_detail": (err_t or out_t)[-300:],
    "certbot_available": bool(certbot_path),
    "certbot_reload_hook": {
        "path": str(reload_hook_path),
        "exists": reload_hook_exists,
        "symlink": reload_hook_symlink,
        "executable": reload_hook_executable,
        "ok": reload_hook_executable,
    },
    "compose_cmd": compose_cmd,
    "has_ipv6": pathlib.Path("/proc/net/if_inet6").exists(),
    "containers": containers,
    "apps": apps_status,
    "stream_conf_path": str(stream_path),
    "stream_conf": read_file_meta(stream_path),
    "vault_conf": read_file_meta(vault_conf_path),
    "compose_file": read_file_meta(compose_path),
    "backup_script": read_file_meta(backup_script_path),
}, ensure_ascii=False))
"""


REMOTE_APPLY_SCRIPT = r"""
import base64, hashlib, http.client, json, os, pathlib, shutil, socket, ssl, subprocess, sys, time

payload = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))

domain = payload["domain"]
vault_domain = payload["vault_domain"]
webroot = payload["webroot"]
stream_path = pathlib.Path(payload["stream_conf_path"])
compose_path = pathlib.Path(payload["compose_path"])
backup_script_path = pathlib.Path(payload["backup_script_path"])
expected_stream_sha = payload["expected_stream_sha"]
expected_compose_sha = payload["expected_compose_sha"]
expected_backup_script_sha = payload.get("expected_backup_script_sha") or ""
new_stream_text = payload["new_stream_text"]
new_compose_text = payload["new_compose_text"]
new_backup_script_text = payload["new_backup_script_text"]
apps = payload["apps"]
backup_root = pathlib.Path(payload.get("backup_root", "/root"))
cert_live_dir = pathlib.Path(payload.get("cert_live_dir", "/etc/letsencrypt/live"))
reload_hook_path = pathlib.Path(payload.get("reload_hook_path", "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx"))
nginx_bin = payload.get("nginx_bin", "nginx")
systemctl_bin = payload.get("systemctl_bin", "systemctl")
certbot_bin = payload.get("certbot_bin", "certbot")
docker_bin = payload.get("docker_bin", "docker")
https_port = int(payload.get("https_port", 443))
verify_tls = bool(payload.get("verify_tls", True))

check_paths = [stream_path, compose_path, backup_script_path, reload_hook_path]
for app_spec in apps:
    check_paths.append(pathlib.Path(app_spec["nginx_target_path"]))
    check_paths.append(pathlib.Path(app_spec["temp_acme_conf_path"]))
for p in check_paths:
    if p.is_symlink():
        raise ValueError("拒绝操作符号链接路径: " + str(p))
if not stream_path.is_file():
    raise ValueError("缺少关键源文件（streams-enabled/*.conf）")

if hashlib.sha256(stream_path.read_bytes()).hexdigest() != expected_stream_sha:
    raise ValueError("443 Stream 配置在变更前已发生变化，已中止部署")
if expected_compose_sha:
    if not compose_path.is_file() or hashlib.sha256(compose_path.read_bytes()).hexdigest() != expected_compose_sha:
        raise ValueError("docker-compose.yml 在变更前已发生变化，已中止部署")
elif compose_path.exists():
    raise ValueError("docker-compose.yml 在预检后意外出现，已中止部署")
if expected_backup_script_sha:
    if not backup_script_path.is_file() or hashlib.sha256(backup_script_path.read_bytes()).hexdigest() != expected_backup_script_sha:
        raise ValueError("backup-infra.sh 在变更前已发生变化，已中止部署")

def run_cmd(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

def resolve_compose_cmd():
    r = run_cmd([docker_bin, "compose", "version"], timeout=15)
    if r.returncode == 0:
        return [docker_bin, "compose"]
    dc1 = shutil.which("docker-compose")
    if dc1:
        return [dc1]
    raise RuntimeError("未检测到 docker compose 或 docker-compose 命令")

compose_cmd = resolve_compose_cmd()

# Step 1: Create 0700 timestamped backup directory & record original file modes
backup_root.mkdir(parents=True, exist_ok=True)
ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
backup_dir = backup_root / f"vps-apps-deploy-{ts}"
if backup_dir.exists():
    time.sleep(1.05)
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    backup_dir = backup_root / f"vps-apps-deploy-{ts}"
if backup_dir.exists() or backup_dir.is_symlink():
    raise ValueError("目标备份目录已存在，拒绝覆盖: " + str(backup_dir))
backup_dir.mkdir(mode=0o700)
os.chmod(backup_dir, 0o700)

tracked = {
    "stream_conf": stream_path,
    "compose_file": compose_path,
    "backup_script": backup_script_path,
}
for app_spec in apps:
    tracked[f"nginx_{app_spec['name']}"] = pathlib.Path(app_spec["nginx_target_path"])

added_containers = [a["container_name"] for a in apps if not a.get("preexisting_service")]
added_services = [a["name"] for a in apps if not a.get("preexisting_service")]
preexisting_containers = [a["container_name"] for a in apps if a.get("preexisting_service")]

manifest = {
    "created_utc": ts,
    "domain": domain,
    "vault_domain": vault_domain,
    "apps": [a["name"] for a in apps],
    "added_containers": added_containers,
    "added_services": added_services,
    "preexisting_containers": preexisting_containers,
    "files": {},
}
for key, src in tracked.items():
    if src.is_file():
        orig_mode = src.stat().st_mode & 0o777
        dst = backup_dir / f"{key}.bak"
        shutil.copy2(src, dst)
        os.chmod(dst, 0o600)
        manifest["files"][key] = {
            "path": str(src),
            "existed": True,
            "backup_file": dst.name,
            "mode": orig_mode,
            "sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
        }
    else:
        manifest["files"][key] = {"path": str(src), "existed": False}

manifest_file = backup_dir / "manifest.json"
manifest_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
os.chmod(manifest_file, 0o600)

compose_touched = False
nginx_touched = False
reload_hook_installed = False
temp_acme_paths = []

def _restore_entry(meta):
    dst = pathlib.Path(meta["path"])
    if meta.get("existed"):
        src = backup_dir / meta["backup_file"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, int(meta.get("mode", 0o644)))
    else:
        if dst.exists() and not dst.is_symlink():
            dst.unlink()

def restore_all():
    errors = []
    for tp in list(temp_acme_paths):
        try:
            if tp.exists() and not tp.is_symlink():
                tp.unlink()
        except Exception as exc:
            errors.append(f"清理临时 ACME 配置 {tp} 失败: {exc}")

    # Restore files & reload Nginx FIRST so production ingress recovers immediately
    for key, meta in manifest["files"].items():
        try:
            _restore_entry(meta)
        except Exception as exc:
            errors.append(f"还原文件 {meta.get('path') or key} 失败: {exc}")

    if nginx_touched:
        try:
            t_rb = run_cmd([nginx_bin, "-t"], timeout=20)
            if t_rb.returncode != 0:
                errors.append("回滚校验 nginx -t 失败: " + (t_rb.stderr or t_rb.stdout)[-300:])
            else:
                r_rb = run_cmd([systemctl_bin, "reload", "nginx"], timeout=25)
                if r_rb.returncode != 0:
                    errors.append("回滚执行 systemctl reload nginx 失败: " + (r_rb.stderr or r_rb.stdout)[-300:])
        except Exception as exc:
            errors.append(f"回滚重载 Nginx 异常: {exc}")

    if compose_touched:
        for cname in added_containers:
            try:
                probe = run_cmd([docker_bin, "inspect", "-f", "{{.State.Status}}", cname], timeout=10)
                if probe.returncode == 0:
                    rm_rb = run_cmd([docker_bin, "rm", "-f", cname], timeout=30)
                    if rm_rb.returncode != 0:
                        errors.append(f"回滚清理新增容器 {cname} 失败: " + (rm_rb.stderr or rm_rb.stdout)[-300:])
            except Exception as exc:
                errors.append(f"回滚清理新增容器 {cname} 异常: {exc}")

    if errors:
        raise RuntimeError("; ".join(errors))

def local_tls_request(sni_host, req_path):
    ctx = ssl.create_default_context()
    if verify_tls:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    raw_sock = socket.create_connection(("127.0.0.1", https_port), timeout=5)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni_host)
    try:
        alpn = tls_sock.selected_alpn_protocol() or ""
    finally:
        tls_sock.close()

    hctx = ssl.create_default_context()
    if verify_tls:
        hctx.check_hostname = True
        hctx.verify_mode = ssl.CERT_REQUIRED
    else:
        hctx.check_hostname = False
        hctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(sni_host, port=https_port, timeout=6, context=hctx)
    conn._create_connection = lambda _addr, *a, **kw: socket.create_connection(("127.0.0.1", https_port), timeout=6)
    try:
        conn.request("GET", req_path, headers={"Host": sni_host, "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(8192)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return {"status": resp.status, "alpn": alpn, "headers": hdrs, "body": body.decode("utf-8", errors="replace")}
    finally:
        conn.close()

def detect_image_uid_gid(image_ref, default_uid=1000, default_gid=1000):
    try:
        run_cmd([docker_bin, "pull", image_ref], timeout=180)
        u_res = run_cmd([docker_bin, "run", "--rm", "--entrypoint", "id", image_ref, "-u"], timeout=20)
        g_res = run_cmd([docker_bin, "run", "--rm", "--entrypoint", "id", image_ref, "-g"], timeout=20)
        if u_res.returncode == 0 and g_res.returncode == 0:
            u_str = u_res.stdout.strip().splitlines()[-1].strip()
            g_str = g_res.stdout.strip().splitlines()[-1].strip()
            if u_str.isdigit() and g_str.isdigit():
                return int(u_str), int(g_str)
    except Exception:
        pass
    return default_uid, default_gid

certs_issued = []
dir_permissions = {}

try:
    # Step 2: Ensure reload-nginx hook and issue Certbot certs for new domains via port 80 ACME only
    if not (reload_hook_path.is_file() and os.access(reload_hook_path, os.X_OK)):
        reload_hook_path.parent.mkdir(parents=True, exist_ok=True)
        reload_hook_path.write_text("#!/bin/sh\nset -e\n/usr/sbin/nginx -t && /bin/systemctl reload nginx\n", encoding="utf-8")
        os.chmod(reload_hook_path, 0o755)
        reload_hook_installed = True

    acme_dir = pathlib.Path(webroot) / ".well-known" / "acme-challenge"
    acme_dir.mkdir(parents=True, exist_ok=True)
    for app_spec in apps:
        app_domain = app_spec["domain"]
        cert_file = cert_live_dir / app_domain / "fullchain.pem"
        if cert_file.exists():
            continue
        temp_conf = pathlib.Path(app_spec["temp_acme_conf_path"])
        temp_conf.parent.mkdir(parents=True, exist_ok=True)
        temp_conf.write_text(app_spec["temp_acme_only_conf"], encoding="utf-8")
        os.chmod(temp_conf, 0o644)
        temp_acme_paths.append(temp_conf)
        nginx_touched = True

        t0 = run_cmd([nginx_bin, "-t"], timeout=20)
        if t0.returncode != 0:
            raise RuntimeError(f"临时 ACME 80 配置 ({app_domain}) nginx -t 失败: " + (t0.stderr or t0.stdout)[-300:])
        r0 = run_cmd([systemctl_bin, "reload", "nginx"], timeout=25)
        if r0.returncode != 0:
            raise RuntimeError(f"临时 ACME 80 配置 ({app_domain}) reload 失败: " + (r0.stderr or r0.stdout)[-300:])

        c_res = run_cmd([
            certbot_bin, "certonly", "--webroot", "-w", webroot, "-d", app_domain,
            "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
            "--key-type", "ecdsa",
        ], timeout=180)
        if c_res.returncode != 0 or not cert_file.exists():
            raise RuntimeError(f"Certbot 签发 {app_domain} 证书失败: " + (c_res.stderr or c_res.stdout)[-300:])
        certs_issued.append(app_domain)
        if temp_conf.exists() and not temp_conf.is_symlink():
            temp_conf.unlink()
        if temp_conf in temp_acme_paths:
            temp_acme_paths.remove(temp_conf)

    # Step 3: Create persistent host directories with correct ownership & update Compose + backup-infra.sh
    for app_spec in apps:
        non_root_uid_gid = None
        if app_spec.get("non_root"):
            uid, gid = detect_image_uid_gid(
                app_spec["image"],
                int(app_spec.get("default_uid", 1000)),
                int(app_spec.get("default_gid", 1000)),
            )
            non_root_uid_gid = (uid, gid)
        for host_dir in app_spec.get("host_dirs") or ():
            dp = pathlib.Path(host_dir)
            if dp.is_symlink():
                raise ValueError("持久化目录不能为符号链接: " + str(dp))
            dp.mkdir(parents=True, exist_ok=True)
            os.chmod(dp, 0o750)
            if non_root_uid_gid is not None and os.geteuid() == 0:
                uid, gid = non_root_uid_gid
                os.chown(dp, uid, gid)
                for child in dp.rglob("*"):
                    if not child.is_symlink():
                        os.chown(child, uid, gid)
                dir_permissions[str(dp)] = f"{uid}:{gid} (0750)"
            else:
                dir_permissions[str(dp)] = "0750"

    compose_mode = int(manifest["files"]["compose_file"].get("mode", 0o644))
    compose_path.write_text(new_compose_text, encoding="utf-8")
    os.chmod(compose_path, compose_mode)
    compose_touched = True

    backup_script_mode = int(manifest["files"]["backup_script"].get("mode", 0o700)) if manifest["files"]["backup_script"].get("existed") else 0o700
    backup_script_path.parent.mkdir(parents=True, exist_ok=True)
    backup_script_path.write_text(new_backup_script_text, encoding="utf-8")
    os.chmod(backup_script_path, backup_script_mode)

    # Step 4: Start ONLY the target new services without touching existing infra-vaultwarden
    target_services = [a["name"] for a in apps]
    up_res = run_cmd(compose_cmd + ["-f", str(compose_path), "up", "-d", "--no-recreate", *target_services], timeout=240)
    if up_res.returncode != 0:
        raise RuntimeError("docker compose up -d 失败: " + (up_res.stderr or up_res.stdout)[-300:])

    # Wait for loopback health endpoints of every deployed app
    for app_spec in apps:
        app_port = int(app_spec["port"])
        hc_path = app_spec["healthcheck_path"]
        expect_healthy_json = bool(app_spec.get("expect_healthy_json", False))
        ready = False
        last_hc_err = ""
        for _ in range(40):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port=app_port, timeout=2)
                conn.request("GET", hc_path)
                resp = conn.getresponse()
                body = resp.read(4096)
                conn.close()
                if expect_healthy_json:
                    if resp.status == 200 and json.loads(body.decode("utf-8")).get("healthy") is True:
                        ready = True
                        break
                    last_hc_err = f"HTTP {resp.status}"
                elif resp.status == 200:
                    ready = True
                    break
                else:
                    last_hc_err = f"HTTP {resp.status}"
            except Exception as exc:
                last_hc_err = str(exc)
            time.sleep(0.5)
        if not ready:
            raise RuntimeError(f"容器 {app_spec['container_name']} (127.0.0.1:{app_port}{hc_path}) 启动超时: {last_hc_err}")

    # Step 5: Write apps-*.conf, update 443 Stream SNI, test and reload Nginx
    for app_spec in apps:
        target_conf = pathlib.Path(app_spec["nginx_target_path"])
        target_conf.parent.mkdir(parents=True, exist_ok=True)
        target_conf.write_text(app_spec["nginx_conf"], encoding="utf-8")
        os.chmod(target_conf, 0o644)
    stream_mode = int(manifest["files"]["stream_conf"].get("mode", 0o644))
    stream_path.write_text(new_stream_text, encoding="utf-8")
    os.chmod(stream_path, stream_mode)
    nginx_touched = True

    t1 = run_cmd([nginx_bin, "-t"], timeout=20)
    if t1.returncode != 0:
        raise RuntimeError("新 Nginx 配置 nginx -t 失败: " + (t1.stderr or t1.stdout)[-300:])
    r1 = run_cmd([systemctl_bin, "reload", "nginx"], timeout=25)
    if r1.returncode != 0:
        raise RuntimeError("systemctl reload nginx 失败: " + (r1.stderr or r1.stdout)[-300:])

    # Step 6: 2 consecutive end-to-end verification rounds via 443 + real TLS (new apps + existing regression)
    checks = {}
    last_err = ""
    consecutive_ok = 0
    for _ in range(10):
        try:
            main_r = local_tls_request(domain, "/")
            if main_r["status"] != 200 or main_r["alpn"] != "h2":
                raise RuntimeError(f"主站回归验活失败: status={main_r['status']} alpn={main_r['alpn']}")
            regression_info = {
                "main_https_status": main_r["status"],
                "main_alpn": main_r["alpn"],
            }
            if vault_domain:
                vault_alive_r = local_tls_request(vault_domain, "/alive")
                vault_admin_r = local_tls_request(vault_domain, "/admin")
                if vault_alive_r["status"] != 200 or vault_alive_r["alpn"] != "h2":
                    raise RuntimeError(f"密码库回归验活失败: status={vault_alive_r['status']} alpn={vault_alive_r['alpn']}")
                if vault_admin_r["status"] != 404:
                    raise RuntimeError(f"密码库 /admin 回归未返回 404: status={vault_admin_r['status']}")
                if "alt-svc" in vault_alive_r["headers"]:
                    raise RuntimeError("密码库响应头出现 alt-svc")
                regression_info.update({
                    "vault_alive_status": vault_alive_r["status"],
                    "vault_alive_alpn": vault_alive_r["alpn"],
                    "vault_admin_status": vault_admin_r["status"],
                })

            app_checks = {}
            for app_spec in apps:
                adom = app_spec["domain"]
                apath = app_spec["healthcheck_path"]
                ar = local_tls_request(adom, apath)
                if ar["status"] != 200 or ar["alpn"] != "h2":
                    raise RuntimeError(f"应用 {adom}{apath} 验活未通过: status={ar['status']} alpn={ar['alpn']}")
                if "alt-svc" in ar["headers"]:
                    raise RuntimeError(f"应用 {adom} 响应头出现 alt-svc")
                if app_spec.get("expect_healthy_json"):
                    parsed_hc = json.loads(ar["body"])
                    if not isinstance(parsed_hc, dict) or parsed_hc.get("healthy") is not True:
                        raise RuntimeError(f"应用 {adom}{apath} 未返回 healthy=true")
                app_checks[app_spec["name"]] = {
                    "domain": adom,
                    "path": apath,
                    "status": ar["status"],
                    "alpn": ar["alpn"],
                    "has_alt_svc": False,
                }

            container_checks = {}
            check_containers = list(dict.fromkeys(
                (["infra-vaultwarden"] if vault_domain else []) + [a["container_name"] for a in apps]
            ))
            for cname in check_containers:
                ci = run_cmd(
                    [docker_bin, "inspect", "-f", "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", cname],
                    timeout=10,
                )
                if ci.returncode != 0:
                    raise RuntimeError(f"无法查询容器状态: {cname}")
                st, _, hl = (ci.stdout or "").strip().partition("|")
                if st != "running" or hl == "unhealthy":
                    raise RuntimeError(f"容器状态异常: {cname} (status={st}, health={hl})")
                container_checks[cname] = {"status": st, "health": hl or "none"}

            checks = {
                "https_port": https_port,
                "verify_tls": verify_tls,
                "regression": regression_info,
                "apps": app_checks,
                "containers": container_checks,
            }
            consecutive_ok += 1
            if consecutive_ok >= 2:
                break
        except Exception as exc:
            consecutive_ok = 0
            last_err = str(exc)
        time.sleep(0.4)

    if consecutive_ok < 2:
        raise RuntimeError(f"上线后连续 2 轮端到端验活失败: {last_err}")

    print(json.dumps({
        "ok": True,
        "rolled_back": False,
        "backup_dir": str(backup_dir),
        "certs_issued": certs_issued,
        "reload_hook_installed": reload_hook_installed,
        "dir_permissions": dir_permissions,
        "checks": checks,
    }, ensure_ascii=False))
except Exception as exc:
    rb_error = None
    try:
        restore_all()
    except Exception as rbe:
        rb_error = str(rbe)
    print(json.dumps({
        "ok": False,
        "rolled_back": rb_error is None,
        "backup_dir": str(backup_dir),
        "error": str(exc),
        "rollback_error": rb_error,
    }, ensure_ascii=False))
    raise SystemExit(2)
"""


REMOTE_ROLLBACK_SCRIPT = r"""
import json, os, pathlib, re, shutil, subprocess, sys

backup_dir = pathlib.Path(sys.argv[1])
backup_root = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path("/root")
nginx_bin = sys.argv[3] if len(sys.argv) > 3 else "nginx"
systemctl_bin = sys.argv[4] if len(sys.argv) > 4 else "systemctl"
docker_bin = sys.argv[5] if len(sys.argv) > 5 else "docker"
allowed_prefixes = tuple(json.loads(sys.argv[6])) if len(sys.argv) > 6 else ("/etc/nginx/", "/opt/infra/")

for pfx in allowed_prefixes:
    if not isinstance(pfx, str) or not pfx.startswith("/") or not pfx.endswith("/") or ".." in pathlib.Path(pfx).parts:
        raise ValueError("非法的回滚允许前缀配置: " + repr(pfx))

name_re = re.compile(r"^vps-apps-deploy-\d{8}-\d{6}$")
if (
    backup_root.is_symlink()
    or not backup_root.is_dir()
    or any(part == ".." for part in backup_dir.parts)
    or backup_dir.parent != backup_root
    or not name_re.fullmatch(backup_dir.name)
    or backup_dir.is_symlink()
    or not backup_dir.is_dir()
):
    raise ValueError("非法的部署备份目录: " + str(backup_dir))

resolved_backup_dir = backup_dir.resolve(strict=True)
resolved_backup_root = backup_root.resolve(strict=True)
if resolved_backup_dir.parent != resolved_backup_root:
    raise ValueError("部署备份目录真实路径越界，已拒绝: " + str(backup_dir))

manifest_file = backup_dir / "manifest.json"
if manifest_file.is_symlink() or not manifest_file.is_file():
    raise ValueError("备份目录缺少 manifest.json: " + str(backup_dir))
if manifest_file.resolve(strict=True).parent != resolved_backup_dir:
    raise ValueError("manifest.json 真实路径越界，已拒绝: " + str(manifest_file))

manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
files_meta = manifest.get("files") or {}
if not isinstance(files_meta, dict) or not files_meta:
    raise ValueError("manifest.json 缺少合法的 files 记录")

resolved_prefixes = [pathlib.Path(pfx).resolve() for pfx in allowed_prefixes]

def _validate_target(raw_path):
    if not isinstance(raw_path, str) or not raw_path.startswith("/"):
        raise ValueError("拒绝写入非法目标路径: " + repr(raw_path))
    target = pathlib.Path(raw_path)
    if any(part == ".." for part in target.parts):
        raise ValueError("拒绝写入含 .. 的目标路径: " + raw_path)
    if not any(raw_path.startswith(pfx) for pfx in allowed_prefixes):
        raise ValueError("目标路径不在回滚白名单目录内: " + raw_path)
    if target.is_symlink() or target.parent.is_symlink():
        raise ValueError("目标路径或其父目录为符号链接，已拒绝: " + raw_path)
    cur = target.parent
    while not cur.exists() and cur != cur.parent:
        if cur.is_symlink():
            raise ValueError("目标路径祖先目录为符号链接，已拒绝: " + raw_path)
        cur = cur.parent
    if cur.is_symlink():
        raise ValueError("目标路径祖先目录为符号链接，已拒绝: " + raw_path)
    resolved_ancestor = cur.resolve(strict=True)
    if not any(
        resolved_ancestor == rp or resolved_ancestor.is_relative_to(rp)
        for rp in resolved_prefixes
    ):
        raise ValueError("目标路径真实目录越界，已拒绝: " + raw_path)
    return target

# Pre-validate all entries before mutating any state
validated_entries = {}
for key, meta in files_meta.items():
    if not isinstance(meta, dict):
        raise ValueError("manifest.json 条目格式非法: " + repr(key))
    target = _validate_target(meta.get("path"))
    src = None
    if meta.get("existed"):
        bname = str(meta.get("backup_file") or "")
        if not bname or "/" in bname or "\\" in bname or ".." in bname:
            raise ValueError("非法备份文件名: " + bname)
        src = backup_dir / bname
        if src.is_symlink() or not src.is_file():
            raise ValueError("缺失备份文件: " + str(src))
        if src.resolve(strict=True).parent != resolved_backup_dir:
            raise ValueError("备份文件真实路径越界，已拒绝: " + str(src))
    validated_entries[key] = (target, src, meta)

added_containers = manifest.get("added_containers") or []
preexisting_containers = set(manifest.get("preexisting_containers") or [])
deployed_apps = set(manifest.get("apps") or [])
compose_meta = validated_entries.get("compose_file")
vaultwarden_preexisted = "infra-vaultwarden" in preexisting_containers
if not vaultwarden_preexisted and compose_meta and compose_meta[1] is not None:
    try:
        prev_compose_txt = compose_meta[1].read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?m)^\s{2}vaultwarden\s*:", prev_compose_txt) or re.search(r"(?i)\binfra-vaultwarden\b", prev_compose_txt):
            vaultwarden_preexisted = True
    except OSError:
        vaultwarden_preexisted = True
cname_re = re.compile(r"^infra-[a-z][a-z0-9-]{0,31}$")
for cname in added_containers:
    if not isinstance(cname, str) or not cname_re.fullmatch(cname):
        raise ValueError("manifest.json 包含非法容器名，拒绝回滚: " + repr(cname))
    if cname == "infra-vaultwarden" and ("vaultwarden" not in deployed_apps or vaultwarden_preexisted):
        raise ValueError("manifest.json 包含非法容器名，拒绝回滚: " + repr(cname))

removed_containers = []
for cname in added_containers:
    probe = subprocess.run([docker_bin, "inspect", "-f", "{{.State.Status}}", cname], capture_output=True, text=True, timeout=10)
    if probe.returncode == 0:
        rm = subprocess.run([docker_bin, "rm", "-f", cname], capture_output=True, text=True, timeout=30)
        if rm.returncode != 0:
            raise RuntimeError(f"回滚清理容器 {cname} 失败: " + (rm.stderr or rm.stdout)[-300:])
        removed_containers.append(cname)

restored = []
removed = []
for key, (target, src, meta) in validated_entries.items():
    if meta.get("existed"):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        os.chmod(target, int(meta.get("mode", 0o644)))
        restored.append(str(target))
    else:
        if target.exists() and not target.is_symlink():
            target.unlink()
            removed.append(str(target))

t = subprocess.run([nginx_bin, "-t"], capture_output=True, text=True, timeout=20)
if t.returncode != 0:
    raise RuntimeError("回滚后 nginx -t 失败: " + (t.stderr or t.stdout)[-300:])
r = subprocess.run([systemctl_bin, "reload", "nginx"], capture_output=True, text=True, timeout=25)
if r.returncode != 0:
    raise RuntimeError("回滚后 reload nginx 失败: " + (r.stderr or r.stdout)[-300:])

print(json.dumps({
    "ok": True,
    "rolled_back": True,
    "restored_from": str(backup_dir),
    "removed_containers": removed_containers,
    "restored_files": restored,
    "removed_files": removed,
}, ensure_ascii=False))
"""


def validate_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise ValueError("域名必须为字符串")
    clean = domain.strip().lower().rstrip(".")
    if not clean or len(clean) > 253 or not DOMAIN_RE.fullmatch(clean):
        raise ValueError(f"非法域名格式: {domain!r}")
    return clean


def validate_abs_path(path_str: str, label: str = "路径") -> str:
    if not isinstance(path_str, str) or not SAFE_ABS_PATH_RE.fullmatch(path_str):
        raise ValueError(f"非法{label}: {path_str!r}")
    if any(part == ".." for part in Path(path_str).parts):
        raise ValueError(f"{label}禁止包含 ..: {path_str!r}")
    return path_str


def validate_backup_dir(backup_dir: str, backup_root: Path = BACKUP_ROOT) -> str:
    if not isinstance(backup_dir, str) or not SAFE_ABS_PATH_RE.fullmatch(backup_dir):
        raise ValueError(f"非法回滚备份目录: {backup_dir!r}")
    cleaned = backup_dir.rstrip("/")
    p = Path(cleaned)
    if any(part == ".." for part in p.parts) or p.parent != backup_root or not BACKUP_DIR_NAME_RE.fullmatch(p.name):
        raise ValueError(
            f"回滚备份目录必须严格匹配 {backup_root}/vps-apps-deploy-YYYYMMDD-HHMMSS: {backup_dir!r}"
        )
    return str(p)


def parse_apps_arg(raw_apps: str | Sequence[str]) -> list[str]:
    if isinstance(raw_apps, str):
        tokens = [t.strip().lower() for t in raw_apps.split(",") if t.strip()]
    else:
        tokens = []
        for item in raw_apps:
            for t in str(item).split(","):
                if t.strip():
                    tokens.append(t.strip().lower())
    if not tokens:
        raise ValueError(f"必须至少指定一个应用（支持: {', '.join(SUPPORTED_APPS)}）")
    result: list[str] = []
    for name in tokens:
        if name not in SUPPORTED_APPS:
            raise ValueError(f"不支持的应用预置: {name!r}（仅支持: {', '.join(SUPPORTED_APPS)}）")
        if name not in result:
            result.append(name)
    return result


def load_host(host_id: str, hosts_path: Path = DEFAULT_HOSTS) -> dict[str, Any]:
    if not isinstance(host_id, str) or not host_id.strip():
        raise ValueError("必须显式指定目标主机 ID (--host-id)")
    clean_id = host_id.strip()
    if not hosts_path.is_file():
        raise FileNotFoundError(f"主机配置文件不存在: {hosts_path}")
    data = json.loads(hosts_path.read_text(encoding="utf-8"))
    hosts = data.get("hosts") or []
    matches = [h for h in hosts if isinstance(h, dict) and h.get("id") == clean_id]
    if len(matches) != 1:
        raise ValueError(f"在 hosts.json 中未找到唯一主机记录: {clean_id}")
    host = matches[0]
    if (
        not host.get("host")
        or host.get("revocation")
        or host.get("retirement")
        or host.get("retired") is True
        or str(host.get("status", "")).strip().lower() == "retired"
    ):
        raise ValueError(f"主机缺少地址或处于退役/撤权状态，拒绝执行: {clean_id}")
    if not host.get("host_key_alias"):
        raise ValueError(f"主机 {clean_id} 缺少固定 SSH 指纹 (host_key_alias)，拒绝执行")
    if not host.get("identity"):
        raise ValueError(f"主机 {clean_id} 缺少私钥路径 (identity)，拒绝执行")
    return host


def build_ssh_command(host: dict[str, Any], known_hosts: Path = DEFAULT_KNOWN_HOSTS) -> list[str]:
    if not host.get("host_key_alias"):
        raise ValueError("主机缺少固定 SSH 指纹 (host_key_alias)")
    if not host.get("identity"):
        raise ValueError("主机缺少私钥路径 (identity)")
    return [
        "ssh",
        "-T",
        "-F", "/dev/null",
        "-i", str(host["identity"]),
        "-p", str(host.get("port", 22)),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "ClearAllForwardings=yes",
        "-o", "ConnectTimeout=15",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none",
        "-o", "UpdateHostKeys=no",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "HostKeyAlias=" + str(host["host_key_alias"]),
        "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "CheckHostIP=no",
        f"{host.get('user', 'root')}@{host['host']}",
    ]


def _default_ssh_run(
    host: dict[str, Any],
    known_hosts: Path,
    remote_cmd: str,
    *,
    stdin_text: str | None = None,
    timeout: int = 240,
) -> subprocess.CompletedProcess:
    cmd = build_ssh_command(host, known_hosts) + [remote_cmd]
    return subprocess.run(cmd, input=stdin_text, text=True, capture_output=True, timeout=timeout)


def _query_doh_records(resolver: str, domain: str, qtype: str, timeout: int = 8) -> dict[str, Any]:
    tmpl = DOH_ENDPOINTS.get(resolver)
    if not tmpl:
        raise ValueError(f"不支持的 DNS 解析器: {resolver}")
    url = tmpl.format(query=urllib.parse.urlencode({"name": domain, "type": qtype}))
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(65536).decode("utf-8"))
    if data.get("Status") not in (0, 3) or data.get("TC"):
        return {"ok": False, "ips": [], "error": "dns_response_incomplete"}
    rr_type = 1 if qtype == "A" else 28
    addr_cls = ipaddress.IPv4Address if qtype == "A" else ipaddress.IPv6Address
    ips = sorted({str(addr_cls(ans["data"])) for ans in data.get("Answer", []) if ans.get("type") == rr_type})
    return {"ok": True, "ips": ips, "error": None}


def verify_apps_dns(
    domains: Sequence[str],
    expected_ipv4: str,
    *,
    resolvers: Sequence[str] = DEFAULT_RESOLVERS,
    dns_query: Callable[[str, str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify every app domain uniquely resolves to target IPv4 (with zero AAAA) across all resolvers."""
    norm_v4 = str(ipaddress.IPv4Address(str(expected_ipv4).strip()))
    query_fn = dns_query or _query_doh_records
    per_domain: dict[str, Any] = {}
    errors: list[str] = []

    for raw_dom in domains:
        dom = validate_domain(raw_dom)
        res_map: dict[str, Any] = {}
        observed = []
        for resolver in resolvers:
            try:
                res_a = query_fn(resolver, dom, "A")
                res_aaaa = query_fn(resolver, dom, "AAAA")
            except Exception as exc:
                res_map[resolver] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                errors.append(f"{dom}@{resolver}:query_failed")
                continue
            if not res_a.get("ok") or not res_aaaa.get("ok"):
                err = res_a.get("error") or res_aaaa.get("error") or "dns_query_failed"
                res_map[resolver] = {"ok": False, "a": res_a.get("ips", []), "aaaa": res_aaaa.get("ips", []), "error": err}
                errors.append(f"{dom}@{resolver}:{err}")
                continue
            a_ips = sorted(str(ipaddress.IPv4Address(ip)) for ip in res_a.get("ips", []))
            aaaa_ips = sorted(str(ipaddress.IPv6Address(ip)) for ip in res_aaaa.get("ips", []))
            observed.append((tuple(a_ips), tuple(aaaa_ips)))
            item_errs: list[str] = []
            if a_ips != [norm_v4]:
                item_errs.append(f"a_mismatch:{a_ips}!={[norm_v4]}")
            if aaaa_ips:
                item_errs.append(f"unexpected_aaaa:{aaaa_ips}")
            ok_item = len(item_errs) == 0
            res_map[resolver] = {"ok": ok_item, "a": a_ips, "aaaa": aaaa_ips, "errors": item_errs}
            if not ok_item:
                errors.extend(f"{dom}@{resolver}:{e}" for e in item_errs)
        consistent = len(set(observed)) == 1 and len(observed) == len(resolvers)
        domain_ok = consistent and all(r.get("ok") is True for r in res_map.values())
        per_domain[dom] = {"ok": domain_ok, "consistent": consistent, "resolvers": res_map}

    return {
        "ok": bool(per_domain) and all(d["ok"] for d in per_domain.values()) and not errors,
        "expected_ipv4": norm_v4,
        "domains": per_domain,
        "errors": errors,
    }


def render_temp_acme_only_conf(app_domain: str, *, webroot: str = DEFAULT_WEBROOT, ipv6: bool = True) -> str:
    app_domain = rda.validate_domain(app_domain)
    webroot = rda.validate_webroot(webroot)
    listen_v6 = "    listen [::]:80;\n" if ipv6 else ""
    return (
        f"# Temporary ACME webroot block for {app_domain} during incremental app rollout\n"
        f"server {{\n"
        f"    listen 80;\n"
        f"{listen_v6}"
        f"    server_name {app_domain};\n"
        f"    access_log off;\n"
        f"    location /.well-known/acme-challenge/ {{\n"
        f"        root {webroot};\n"
        f"    }}\n"
        f"    location / {{\n"
        f"        return 301 https://{app_domain}$request_uri;\n"
        f"    }}\n"
        f"}}\n"
    )


def transform_stream_sni_multi(stream_text: str, domains: Sequence[str]) -> dict[str, Any]:
    """Idempotently map all app domains to 127.0.0.1:8443 inside map $ssl_preread_server_name."""
    clean_domains = [rda.validate_domain(d) for d in domains]
    header_re = re.compile(r"map\s+\$ssl_preread_server_name\s+\$[A-Za-z0-9_]+\s*\{")
    m = header_re.search(stream_text)
    if not m:
        raise ValueError("未在 443 Stream 配置中找到 `map $ssl_preread_server_name ... { ... }` 块")

    open_brace = m.end() - 1
    depth = 0
    in_comment = False
    close_brace = -1
    for idx in range(open_brace, len(stream_text)):
        ch = stream_text[idx]
        if in_comment:
            if ch == "\n":
                in_comment = False
            continue
        if ch == "#":
            in_comment = True
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                close_brace = idx
                break
    if close_brace < 0:
        raise ValueError("443 Stream 配置中的 `map $ssl_preread_server_name` 块花括号未闭合")

    prefix = stream_text[m.start() : m.end()]
    body = stream_text[m.end() : close_brace]
    suffix = "}"
    target_backend = "127.0.0.1:8443"

    new_body = body
    for dom in clean_domains:
        entry_re = re.compile(rf"^([ \t]*){re.escape(dom)}\s+([^;\s]+)\s*;", re.M)
        existing = entry_re.search(new_body)
        if existing:
            if existing.group(2) != target_backend:
                new_body = entry_re.sub(rf"\g<1>{dom} {target_backend};", new_body, count=1)
        else:
            default_re = re.compile(r"^([ \t]*)(default\s+[^;]+;)", re.M)
            dm = default_re.search(new_body)
            if dm:
                indent = dm.group(1)
                new_body = default_re.sub(
                    rf"{indent}{dom} {target_backend};\n\g<1>\g<2>",
                    new_body,
                    count=1,
                )
            else:
                tail = "" if new_body.endswith("\n") else "\n"
                new_body = f"{new_body}{tail}        {dom} {target_backend};\n"

    new_text = stream_text[: m.start()] + prefix + new_body + suffix + stream_text[close_brace + 1 :]
    changed = new_text != stream_text
    diff = "".join(
        difflib.unified_diff(
            stream_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile="streams-enabled/vps-stream.conf (before)",
            tofile="streams-enabled/vps-stream.conf (after)",
        )
    )
    return {"new_text": new_text, "changed": changed, "diff": diff}


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_compose_structure(compose_text: str) -> dict[str, Any]:
    """Parse services map and locate insertion point inside services: while preserving top-level blocks."""
    lines = compose_text.splitlines(keepends=True)
    services: dict[str, list[str]] = {}
    in_services = False
    service_indent: int | None = None
    current_service: str | None = None
    services_end_idx = len(lines)

    for idx, raw in enumerate(lines):
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.lstrip(" ")
        if indent == 0:
            if re.fullmatch(r"services\s*:", stripped):
                in_services = True
                current_service = None
                continue
            if in_services:
                services_end_idx = idx
                break
            continue
        if not in_services:
            continue
        if service_indent is None:
            service_indent = indent
        if indent == service_indent:
            m = re.fullmatch(r"([A-Za-z0-9._-]+)\s*:", stripped)
            if not m:
                raise ValueError(f"无法解析 Compose service 定义行: {raw!r}")
            current_service = m.group(1)
            services[current_service] = []
        elif indent > service_indent and current_service is not None:
            services[current_service].append(cleaned)
        else:
            raise ValueError(f"Compose services 缩进异常: {raw!r}")

    return {
        "services": services,
        "services_end_idx": services_end_idx,
        "lines": lines,
    }


def merge_compose_add_services(
    compose_text: str,
    app_bundles: Sequence[dict[str, Any]],
    *,
    require_vaultwarden: bool = False,
) -> dict[str, Any]:
    """Incrementally merge new app services into /opt/infra/docker-compose.yml (supports blank-host init)."""
    if bool(re.search(r"(?i)\binfra-caddy\b", compose_text)) or bool(re.search(r"(?m)^\s{2}caddy\s*:", compose_text)):
        raise ValueError("目标机仍处于旧 Caddy 架构，请先完成去 Caddy 统一 Nginx 迁移后再增量部署新应用")

    if not compose_text.strip():
        compose_seed = "# Auto-generated by deploy_docker_apps.py (unified host Nginx + Certbot, loopback only)\nservices:\n"
        parsed = _parse_compose_structure(compose_seed)
        existing_services = parsed["services"]
    else:
        parsed = _parse_compose_structure(compose_text)
        existing_services = parsed["services"]
        if require_vaultwarden and "vaultwarden" not in existing_services:
            raise ValueError("目标机 /opt/infra/docker-compose.yml 缺少 services.vaultwarden，拒绝自动修改")

    to_insert: list[str] = []
    preexisting: list[str] = []
    added: list[str] = []

    for bundle in app_bundles:
        svc_name = bundle["name"]
        expected_port = f"127.0.0.1:{bundle['port']}:{bundle['container_port']}"
        if svc_name in existing_services:
            svc_body = "\n".join(existing_services[svc_name])
            if expected_port not in svc_body:
                raise ValueError(
                    f"Compose 中已存在服务 {svc_name} 但端口映射与预期 {expected_port} 不一致，拒绝自动覆盖"
                )
            preexisting.append(svc_name)
            continue
        to_insert.append(bundle["compose_service_block"].rstrip("\n"))
        added.append(svc_name)

    if not to_insert:
        return {
            "new_text": compose_text,
            "changed": False,
            "added_services": [],
            "preexisting_services": preexisting,
            "diff": "",
        }

    lines = parsed["lines"]
    insert_idx = parsed["services_end_idx"]
    head = "".join(lines[:insert_idx]).rstrip("\n")
    tail = "".join(lines[insert_idx:]).lstrip("\n")
    inserted_chunk = "\n\n".join(to_insert)
    if tail:
        new_text = f"{head}\n\n{inserted_chunk}\n\n{tail}"
    else:
        new_text = f"{head}\n\n{inserted_chunk}\n"
    if not new_text.endswith("\n"):
        new_text += "\n"

    diff = "".join(
        difflib.unified_diff(
            compose_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile="/opt/infra/docker-compose.yml (before)",
            tofile="/opt/infra/docker-compose.yml (after)",
        )
    )
    return {
        "new_text": new_text,
        "changed": new_text != compose_text,
        "added_services": added,
        "preexisting_services": preexisting,
        "diff": diff,
    }


def _host_dirs_from_volumes(volumes: Sequence[str]) -> list[str]:
    dirs: list[str] = []
    for entry in volumes:
        host_part = entry.split(":", 1)[0].strip()
        if host_part.startswith("/opt/infra/") and ".." not in Path(host_part).parts:
            if host_part not in dirs:
                dirs.append(host_part)
    return dirs


def _app_domain_for(app_name: str, base_domain: str) -> str:
    sub_map = {"vaultwarden": "vault", "ntfy": "notify", "goatcounter": "stats"}
    sub = sub_map.get(app_name, app_name)
    return f"{sub}.{base_domain}"


def _nginx_supports_http2_directive(version_raw: str) -> bool:
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", version_raw or "")
    if not m:
        return True
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) >= (1, 25, 1)


def run_deploy(
    host: dict[str, Any],
    *,
    apps: Sequence[str] = DEFAULT_ROLLOUT_APPS,
    mode: str = "dry-run",
    domain: str = DEFAULT_DOMAIN,
    vault_domain: str | None = DEFAULT_VAULT_DOMAIN,
    stream_conf_path: str = DEFAULT_STREAM_CONF,
    vault_conf_path: str = DEFAULT_VAULT_CONF,
    compose_path: str = DEFAULT_COMPOSE_PATH,
    backup_script_path: str = DEFAULT_BACKUP_SCRIPT_PATH,
    webroot: str = DEFAULT_WEBROOT,
    known_hosts: Path = DEFAULT_KNOWN_HOSTS,
    backup_dir: str | None = None,
    resolvers: Sequence[str] = DEFAULT_RESOLVERS,
    dns_query: Callable[[str, str, str], dict[str, Any]] | None = None,
    ssh_runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict[str, Any]:
    if mode not in ("dry-run", "apply", "rollback"):
        raise ValueError(f"不支持的模式: {mode!r}")

    clean_domain = validate_domain(domain)
    clean_vault = rda.validate_domain(vault_domain) if vault_domain else ""
    clean_stream = validate_abs_path(stream_conf_path, "Stream 配置路径")
    clean_vconf = validate_abs_path(vault_conf_path, "vault.conf 路径")
    clean_compose = validate_abs_path(compose_path, "docker-compose.yml 路径")
    clean_bscript = validate_abs_path(backup_script_path, "backup-infra.sh 路径")
    clean_webroot = rda.validate_webroot(webroot)
    runner = ssh_runner or _default_ssh_run

    if mode == "rollback":
        if not backup_dir:
            raise ValueError("--rollback 模式必须提供 --backup-dir")
        clean_backup = validate_backup_dir(backup_dir)
        remote_cmd = shlex.join(["python3", "-B", "-", clean_backup])
        proc = runner(host, known_hosts, remote_cmd, stdin_text=REMOTE_ROLLBACK_SCRIPT, timeout=150)
        if proc.returncode != 0:
            raise RuntimeError(f"远端回滚失败 (rc={proc.returncode}): {(proc.stderr or proc.stdout)[-300:]}")
        return json.loads(proc.stdout)

    clean_apps = parse_apps_arg(apps)
    bundles_initial = [
        rda.render_preset(
            app_name,
            {
                "domain": clean_vault if (app_name == "vaultwarden" and clean_vault) else _app_domain_for(app_name, clean_domain),
                "webroot": clean_webroot,
            },
        )
        for app_name in clean_apps
    ]
    app_domains = [b["domain"] for b in bundles_initial]

    # Step A: Public DoH DNS pre-flight (A uniquely == target IP, zero AAAA)
    dns_report = verify_apps_dns(
        app_domains,
        str(host["host"]),
        resolvers=resolvers,
        dns_query=dns_query,
    )

    # Step B: Read-only remote inspection
    inspect_payload = {
        "stream_conf_path": clean_stream,
        "vault_conf_path": clean_vconf,
        "compose_path": clean_compose,
        "backup_script_path": clean_bscript,
        "reload_hook_path": DEFAULT_RELOAD_HOOK,
        "apps": [
            {
                "name": b["name"],
                "container_name": b["container_name"],
                "domain": b["domain"],
                "port": b["port"],
                "nginx_target_path": b["nginx_target_path"],
            }
            for b in bundles_initial
        ],
    }
    inspect_cmd = shlex.join(["python3", "-B", "-", json.dumps(inspect_payload, ensure_ascii=False)])
    inspect_proc = runner(host, known_hosts, inspect_cmd, stdin_text=REMOTE_INSPECT_SCRIPT, timeout=30)
    if inspect_proc.returncode != 0:
        raise RuntimeError(f"远端只读预检失败 (rc={inspect_proc.returncode}): {(inspect_proc.stderr or inspect_proc.stdout)[-300:]}")
    inspected = json.loads(inspect_proc.stdout)

    if not inspected.get("stream_conf", {}).get("exists"):
        raise RuntimeError(f"远端不存在 443 Stream 配置: {clean_stream}")
    clean_stream = validate_abs_path(inspected.get("stream_conf_path") or clean_stream, "Stream 配置路径")

    has_ipv6 = bool(inspected.get("has_ipv6", True))
    use_http2_directive = _nginx_supports_http2_directive(inspected.get("nginx_version_raw", ""))
    bundles = [
        rda.render_preset(
            app_name,
            {
                "domain": clean_vault if (app_name == "vaultwarden" and clean_vault) else _app_domain_for(app_name, clean_domain),
                "webroot": clean_webroot,
                "ipv6": has_ipv6,
                "http2_directive": use_http2_directive,
            },
        )
        for app_name in clean_apps
    ]

    compose_exists = bool(inspected.get("compose_file", {}).get("exists"))
    existing_compose_text = inspected["compose_file"]["text"] if compose_exists else ""
    compose_plan = merge_compose_add_services(existing_compose_text, bundles)
    stream_plan = transform_stream_sni_multi(inspected["stream_conf"]["text"], app_domains)
    backup_tmpl_text = (INFRA_DIR / "backup-infra.sh.tmpl").read_text(encoding="utf-8")
    old_backup_text = inspected.get("backup_script", {}).get("text", "")
    backup_script_changed = backup_tmpl_text != old_backup_text
    backup_script_diff = "".join(
        difflib.unified_diff(
            old_backup_text.splitlines(keepends=True),
            backup_tmpl_text.splitlines(keepends=True),
            fromfile=f"{clean_bscript} (before)",
            tofile=f"{clean_bscript} (after)",
        )
    )

    blocking_reasons: list[str] = []
    if not dns_report["ok"]:
        blocking_reasons.append(
            "公网 DNS A 记录尚未全部唯一收敛至目标机 IPv4（防 Let's Encrypt 限流）: " + "; ".join(dns_report["errors"][:6])
        )
    if not inspected.get("nginx_test_ok"):
        blocking_reasons.append(f"远端现有 nginx -t 未通过: {inspected.get('nginx_test_detail', '')}")
    if not inspected.get("certbot_available"):
        blocking_reasons.append("远端未检测到 certbot 命令")
    if not inspected.get("compose_cmd"):
        blocking_reasons.append("远端未检测到 docker compose 命令")
    caddy_c = (inspected.get("containers") or {}).get("infra-caddy") or {}
    if caddy_c.get("exists") and caddy_c.get("status") == "running":
        blocking_reasons.append("远端仍在运行旧容器 infra-caddy，拒绝增量部署")
    vault_installed = bool(inspected.get("vault_conf", {}).get("exists")) or bool(
        ((inspected.get("containers") or {}).get("infra-vaultwarden") or {}).get("exists")
    )
    if vault_installed:
        if not inspected.get("vault_conf", {}).get("exists"):
            blocking_reasons.append(f"远端缺少统一架构 {clean_vconf}（请先确认已处于 Nginx+Certbot 统一模式）")
        vw_c = (inspected.get("containers") or {}).get("infra-vaultwarden") or {}
        if vw_c.get("status") != "running" or vw_c.get("health") == "unhealthy":
            blocking_reasons.append(f"远端既有容器 infra-vaultwarden 状态异常: {vw_c}")
    effective_vault_domain = (
        clean_vault or f"vault.{clean_domain}"
        if (vault_installed or "vaultwarden" in clean_apps)
        else ""
    )

    app_diffs: dict[str, str] = {}
    app_plan_items: list[dict[str, Any]] = []
    for b in bundles:
        st = (inspected.get("apps") or {}).get(b["name"]) or {}
        is_preexisting = b["name"] in compose_plan["preexisting_services"]
        if st.get("port_listening") and not is_preexisting:
            blocking_reasons.append(f"目标端口 127.0.0.1:{b['port']} ({b['name']}) 已被占用")
        old_conf = (st.get("nginx_conf") or {}).get("text", "")
        new_conf = b["nginx_conf"]
        app_diffs[b["nginx_filename"]] = "".join(
            difflib.unified_diff(
                old_conf.splitlines(keepends=True),
                new_conf.splitlines(keepends=True),
                fromfile=f"{b['nginx_target_path']} (before)",
                tofile=f"{b['nginx_target_path']} (after)",
            )
        )
        app_plan_items.append({
            "name": b["name"],
            "container_name": b["container_name"],
            "domain": b["domain"],
            "port": b["port"],
            "container_port": b["container_port"],
            "image": b["image"],
            "mem_limit": b["mem_limit"],
            "nginx_target_path": b["nginx_target_path"],
            "nginx_changed": new_conf != old_conf,
            "needs_cert_issuance": not bool(st.get("cert_exists")),
            "preexisting_service": is_preexisting,
            "host_dirs": _host_dirs_from_volumes(b["volumes"]),
        })

    reload_hook_info = inspected.get("certbot_reload_hook") or {}
    ready_to_apply = len(blocking_reasons) == 0

    plan_summary = {
        "ok": True,
        "mode": mode,
        "ready_to_apply": ready_to_apply,
        "blocking_reasons": blocking_reasons,
        "host": {"id": host.get("id"), "host": host.get("host")},
        "domain": clean_domain,
        "vault_domain": effective_vault_domain,
        "apps": app_plan_items,
        "dns": dns_report,
        "nginx_version": inspected.get("nginx_version_raw"),
        "nginx_test_ok": bool(inspected.get("nginx_test_ok")),
        "certbot_available": bool(inspected.get("certbot_available")),
        "certbot_reload_hook": reload_hook_info,
        "will_install_reload_hook": not bool(reload_hook_info.get("ok")),
        "compose_cmd": inspected.get("compose_cmd"),
        "changes": {
            "stream_conf_changed": stream_plan["changed"],
            "compose_changed": compose_plan["changed"],
            "backup_script_changed": backup_script_changed,
            "added_services": compose_plan["added_services"],
            "preexisting_services": compose_plan["preexisting_services"],
        },
        "diffs": {
            "stream_conf": stream_plan["diff"],
            "compose": compose_plan["diff"],
            "backup_script": backup_script_diff,
            **app_diffs,
        },
    }

    if mode == "dry-run":
        return plan_summary

    if not ready_to_apply:
        raise RuntimeError("增量上线预检未通过，已阻断 --apply：\n- " + "\n- ".join(blocking_reasons))

    apply_apps_payload = []
    for b in bundles:
        is_preexisting = b["name"] in compose_plan["preexisting_services"]
        apply_apps_payload.append({
            "name": b["name"],
            "container_name": b["container_name"],
            "domain": b["domain"],
            "port": b["port"],
            "image": b["image"],
            "healthcheck_path": b["healthcheck_path"],
            "expect_healthy_json": b["name"] == "ntfy",
            "non_root": b["name"] == "goatcounter",
            "default_uid": 1000,
            "default_gid": 1000,
            "host_dirs": _host_dirs_from_volumes(b["volumes"]),
            "nginx_target_path": b["nginx_target_path"],
            "nginx_conf": b["nginx_conf"],
            "temp_acme_conf_path": f"/etc/nginx/conf.d/apps-{b['name']}-acme.conf",
            "temp_acme_only_conf": render_temp_acme_only_conf(b["domain"], webroot=clean_webroot, ipv6=has_ipv6),
            "preexisting_service": is_preexisting,
        })

    apply_payload = {
        "domain": clean_domain,
        "vault_domain": effective_vault_domain,
        "webroot": clean_webroot,
        "stream_conf_path": clean_stream,
        "compose_path": clean_compose,
        "backup_script_path": clean_bscript,
        "reload_hook_path": DEFAULT_RELOAD_HOOK,
        "expected_stream_sha": inspected["stream_conf"]["sha256"],
        "expected_compose_sha": inspected.get("compose_file", {}).get("sha256", ""),
        "expected_backup_script_sha": inspected.get("backup_script", {}).get("sha256", ""),
        "new_stream_text": stream_plan["new_text"],
        "new_compose_text": compose_plan["new_text"],
        "new_backup_script_text": backup_tmpl_text,
        "apps": apply_apps_payload,
        "https_port": 443,
        "verify_tls": True,
    }
    encoded = base64.b64encode(json.dumps(apply_payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    apply_cmd = shlex.join(["python3", "-B", "-", encoded])
    apply_proc = runner(host, known_hosts, apply_cmd, stdin_text=REMOTE_APPLY_SCRIPT, timeout=360)
    try:
        apply_result = json.loads(apply_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"远端增量部署输出非合法 JSON (rc={apply_proc.returncode}): {(apply_proc.stderr or apply_proc.stdout)[-400:]}"
        ) from exc

    if apply_proc.returncode != 0 or not apply_result.get("ok"):
        raise RuntimeError(
            f"增量部署失败（rolled_back={apply_result.get('rolled_back')}）: "
            f"{apply_result.get('error')} | rollback_error={apply_result.get('rollback_error')}"
        )

    return {
        **plan_summary,
        "apply": apply_result,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="受控零中断增量上线/回滚轻量 Docker 应用（ntfy / GoatCounter）工具"
    )
    p.add_argument("--host-id", required=True, help="目标主机 ID（必须显式指定，绝不默认 hosts[0]）")
    p.add_argument("--apps", default=",".join(DEFAULT_ROLLOUT_APPS), help=f"需部署的应用列表（逗号分隔，支持 {','.join(SUPPORTED_APPS)}，默认 {','.join(DEFAULT_ROLLOUT_APPS)}）")
    mode_group = p.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--dry-run", action="store_true", help="只读预检（含 DNS 收敛检查）与统一 diff 预览")
    mode_group.add_argument("--apply", action="store_true", help="执行零中断增量上线（任一步失败自动回滚）")
    mode_group.add_argument("--rollback", action="store_true", help="按时间戳备份目录严格回滚")
    p.add_argument("--backup-dir", default=None, help="--rollback 必填：/root/vps-apps-deploy-YYYYMMDD-HHMMSS")
    p.add_argument("--domain", default=None, help=f"主站域名（留空优先读取 site.json / 环境变量，默认 {DEFAULT_DOMAIN}）")
    p.add_argument("--vault-domain", default=None, help="可选：已部署或待部署的密码库域名（未安装 Vaultwarden 时留空自动跳过）")
    p.add_argument("--webroot", default=DEFAULT_WEBROOT, help=f"Certbot webroot（默认 {DEFAULT_WEBROOT}）")
    p.add_argument("--stream-conf", default=DEFAULT_STREAM_CONF)
    p.add_argument("--vault-conf", default=DEFAULT_VAULT_CONF)
    p.add_argument("--compose-path", default=DEFAULT_COMPOSE_PATH)
    p.add_argument("--backup-script-path", default=DEFAULT_BACKUP_SCRIPT_PATH)
    p.add_argument("--hosts-file", type=Path, default=DEFAULT_HOSTS)
    p.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    p.add_argument("--json", action="store_true", help="以 JSON 格式输出完整报告")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mode = "dry-run" if args.dry_run else ("apply" if args.apply else "rollback")
    try:
        host = load_host(args.host_id, hosts_path=args.hosts_file)
        resolved_domain = args.domain
        if not resolved_domain:
            if str(CONTROL_DIR) not in sys.path:
                sys.path.insert(0, str(CONTROL_DIR))
            import runtime_env as _renv
            resolved_domain = _renv.site_domain(data_dir=args.hosts_file.parent) or DEFAULT_DOMAIN
        resolved_vault = args.vault_domain if args.vault_domain is not None else (f"vault.{resolved_domain}" if resolved_domain else DEFAULT_VAULT_DOMAIN)
        result = run_deploy(
            host,
            apps=parse_apps_arg(args.apps) if mode != "rollback" else SUPPORTED_APPS,
            mode=mode,
            domain=resolved_domain,
            vault_domain=resolved_vault,
            stream_conf_path=args.stream_conf,
            vault_conf_path=args.vault_conf,
            compose_path=args.compose_path,
            backup_script_path=args.backup_script_path,
            webroot=args.webroot,
            known_hosts=args.known_hosts,
            backup_dir=args.backup_dir,
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if mode == "rollback":
            print(f"ROLLBACK OK: restored from {result.get('restored_from')}")
        elif mode == "dry-run":
            print(f"DRY-RUN OK | host={result['host']['id']} ({result['host']['host']}) | ready_to_apply={result['ready_to_apply']}")
            if result["blocking_reasons"]:
                print("Blocking reasons:")
                for reason in result["blocking_reasons"]:
                    print(f"  - {reason}")
            for name, diff_txt in (result.get("diffs") or {}).items():
                if diff_txt:
                    print(f"\n--- Diff: {name} ---\n{diff_txt}")
        else:
            print(f"APPLY OK | backup_dir={result['apply']['backup_dir']} | certs_issued={result['apply']['certs_issued']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
