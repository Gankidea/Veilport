#!/usr/bin/env python3
"""Zero-downtime controlled migration tool: retire infra-caddy and unify onto host Nginx + Certbot.

Pure Python 3.10+ standard library. Uses pinned Ed25519 SSH host verification, shlex.join,
strict input allowlists, pre-flight SHA-256 TOCTOU guards, and full automatic rollback on failure.

Modes:
- --dry-run : Read-only remote inspection + unified diff & plan preview (zero remote writes).
- --apply   : Timestamped backup -> Certbot cert issuance (while Caddy stays live) -> write vault.conf
              & update 443 Stream SNI -> pure infra-vaultwarden Compose up -> nginx reload ->
              multi-check HTTP/2 + /alive + /admin 404 + zero Alt-Svc + container verification ->
              automatic full rollback on any failure.
- --rollback: Strictly validated backup directory restore (/root/vps-caddy-migration-YYYYMMDD-HHMMSS).
"""
from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import json
import posixpath
import re
import shlex
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
INFRA_DIR = PROJECT_ROOT / "outputs" / "vps-infra"
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_HOSTS = LOCAL_DIR / "hosts.json"
DEFAULT_KNOWN_HOSTS = LOCAL_DIR / "known_hosts"

DEFAULT_DOMAIN = "example.com"
DEFAULT_VAULT_DOMAIN = "vault.example.com"
DEFAULT_VAULT_PORT = 18000
DEFAULT_STREAM_CONF = "/etc/nginx/streams-enabled/vps-stream.conf"
DEFAULT_VAULT_CONF = "/etc/nginx/conf.d/vault.conf"
DEFAULT_VAULT_ACME_CONF = "/etc/nginx/conf.d/vault-acme.conf"
DEFAULT_COMPOSE_PATH = "/opt/infra/docker-compose.yml"
DEFAULT_WEBROOT = "/var/www/vps-acme"
DEFAULT_RELOAD_HOOK = "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx"
BACKUP_ROOT = Path("/root")
ALLOWED_ROLLBACK_PREFIXES = ("/etc/nginx/", "/opt/infra/")
DEFAULT_VAULTWARDEN_ENV_KEYS = frozenset({
    "DOMAIN",
    "SIGNUPS_ALLOWED",
    "INVITATIONS_ALLOWED",
    "SHOW_PASSWORD_HINT",
    "WEBSOCKET_ENABLED",
    "EXTENDED_LOGGING",
    "LOG_LEVEL",
    "ADMIN_TOKEN",
    "ROCKET_ADDRESS",
    "ROCKET_PORT",
    "TZ",
})
PRESERVED_VAULTWARDEN_ENV_KEYS = (
    "SIGNUPS_ALLOWED",
    "INVITATIONS_ALLOWED",
    "SHOW_PASSWORD_HINT",
    "WEBSOCKET_ENABLED",
    "EXTENDED_LOGGING",
    "LOG_LEVEL",
    "TZ",
)

DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SAFE_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
BACKUP_DIR_NAME_RE = re.compile(r"^vps-caddy-migration-\d{8}-\d{6}$")

if str(INFRA_DIR) not in sys.path:
    sys.path.insert(0, str(INFRA_DIR))

import render_docker_app as rda


REMOTE_INSPECT_SCRIPT = r"""
import hashlib, json, os, pathlib, shutil, socket, subprocess, sys

stream_path = pathlib.Path(sys.argv[1])
if (not stream_path.is_file() or stream_path.is_symlink()) and str(stream_path) == "/etc/nginx/streams-enabled/vps-stream.conf":
    sdir = pathlib.Path("/etc/nginx/streams-enabled")
    if sdir.is_dir():
        for cand in sorted(sdir.glob("*.conf")):
            if cand.is_symlink() or not cand.is_file():
                continue
            txt = cand.read_text(encoding="utf-8", errors="replace")
            if "ssl_preread" in txt or "127.0.0.1:9443" in txt:
                stream_path = cand
                break
vault_conf_path = pathlib.Path(sys.argv[2])
vault_acme_path = pathlib.Path(sys.argv[3])
compose_path = pathlib.Path(sys.argv[4])
vault_domain = sys.argv[5]
vault_port = int(sys.argv[6])
reload_hook_path = pathlib.Path(sys.argv[7]) if len(sys.argv) > 7 else pathlib.Path("/etc/letsencrypt/renewal-hooks/deploy/reload-nginx")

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
cert_file = pathlib.Path("/etc/letsencrypt/live") / vault_domain / "fullchain.pem"
cert_exists = cert_file.exists()
reload_hook_symlink = reload_hook_path.is_symlink()
reload_hook_exists = (not reload_hook_symlink) and reload_hook_path.is_file()
reload_hook_executable = reload_hook_exists and os.access(reload_hook_path, os.X_OK)

# Check docker compose v2 or v1 availability
compose_cmd = None
rc_dc2, _, _ = run_cmd(["docker", "compose", "version"])
if rc_dc2 == 0:
    compose_cmd = ["docker", "compose"]
elif shutil.which("docker-compose"):
    compose_cmd = ["docker-compose"]

# Inspect container states
containers = {}
for cname in ("infra-caddy", "infra-vaultwarden"):
    rc_c, out_c, _ = run_cmd(
        ["docker", "inspect", "-f", "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", cname]
    )
    if rc_c == 0 and out_c:
        st, _, hl = out_c.partition("|")
        containers[cname] = {"exists": True, "status": st.strip(), "health": hl.strip() or "none"}
    else:
        containers[cname] = {"exists": False, "status": "absent", "health": "none"}

# Desensitized read-only lookup of VAULT_DOMAIN from sibling .env (never reads or returns secrets)
env_vault_domain = ""
env_file = compose_path.parent / ".env"
if not env_file.is_symlink() and env_file.is_file():
    for raw_line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw_line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        ek, ev = s.split("=", 1)
        if ek.strip() == "VAULT_DOMAIN":
            cand = ev.strip().strip("\"'").lower().rstrip(".")
            if len(cand) <= 253 and all(c.isalnum() or c in ".-" for c in cand):
                env_vault_domain = cand
            break

# Check whether target loopback port is listening
port_listening = False
try:
    with socket.create_connection(("127.0.0.1", vault_port), timeout=1.0):
        port_listening = True
except OSError:
    port_listening = False

print(json.dumps({
    "nginx_version_raw": nginx_version_raw,
    "nginx_test_ok": rc_t == 0,
    "nginx_test_detail": (err_t or out_t)[-300:],
    "certbot_available": bool(certbot_path),
    "vault_cert_exists": cert_exists,
    "certbot_reload_hook": {
        "path": str(reload_hook_path),
        "exists": reload_hook_exists,
        "symlink": reload_hook_symlink,
        "executable": reload_hook_executable,
        "ok": reload_hook_executable,
    },
    "compose_cmd": compose_cmd,
    "has_ipv6": pathlib.Path("/proc/net/if_inet6").exists(),
    "port_listening": port_listening,
    "containers": containers,
    "env_vault_domain": env_vault_domain,
    "stream_conf_path": str(stream_path),
    "stream_conf": read_file_meta(stream_path),
    "vault_conf": read_file_meta(vault_conf_path),
    "vault_acme_conf": read_file_meta(vault_acme_path),
    "compose_file": read_file_meta(compose_path),
}, ensure_ascii=False))
"""


REMOTE_APPLY_SCRIPT = r"""
import base64, hashlib, http.client, json, os, pathlib, shutil, socket, ssl, subprocess, sys, time

payload = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))

domain = payload["domain"]
vault_domain = payload["vault_domain"]
vault_port = int(payload["vault_port"])
webroot = payload["webroot"]
stream_path = pathlib.Path(payload["stream_conf_path"])
vault_conf_path = pathlib.Path(payload["vault_conf_path"])
vault_acme_path = pathlib.Path(payload["vault_acme_conf_path"])
compose_path = pathlib.Path(payload["compose_path"])
expected_stream_sha = payload["expected_stream_sha"]
expected_compose_sha = payload["expected_compose_sha"]
new_stream_text = payload["new_stream_text"]
new_vault_conf_text = payload["new_vault_conf_text"]
new_compose_text = payload["new_compose_text"]
temp_acme_only_conf = payload["temp_acme_only_conf"]
backup_root = pathlib.Path(payload.get("backup_root", "/root"))
cert_live_dir = pathlib.Path(payload.get("cert_live_dir", "/etc/letsencrypt/live"))
reload_hook_path = pathlib.Path(payload.get("reload_hook_path", "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx"))
nginx_bin = payload.get("nginx_bin", "nginx")
systemctl_bin = payload.get("systemctl_bin", "systemctl")
certbot_bin = payload.get("certbot_bin", "certbot")
docker_bin = payload.get("docker_bin", "docker")
https_port = int(payload.get("https_port", 443))
verify_tls = bool(payload.get("verify_tls", True))

for p in (stream_path, vault_conf_path, vault_acme_path, compose_path, reload_hook_path):
    if p.is_symlink():
        raise ValueError("拒绝操作符号链接路径: " + str(p))
if not stream_path.is_file() or not compose_path.is_file():
    raise ValueError("缺少关键源文件（streams-enabled/*.conf 或 /opt/infra/docker-compose.yml）")

if hashlib.sha256(stream_path.read_bytes()).hexdigest() != expected_stream_sha:
    raise ValueError("443 Stream 配置在变更前已发生变化，已中止切换")
if hashlib.sha256(compose_path.read_bytes()).hexdigest() != expected_compose_sha:
    raise ValueError("docker-compose.yml 在变更前已发生变化，已中止切换")

def run_cmd(cmd, timeout=60):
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

# Step 1: Create 0700 timestamped backup directory
backup_root.mkdir(parents=True, exist_ok=True)
ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
backup_dir = backup_root / f"vps-caddy-migration-{ts}"
if backup_dir.exists():
    time.sleep(1.05)
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    backup_dir = backup_root / f"vps-caddy-migration-{ts}"
if backup_dir.exists() or backup_dir.is_symlink():
    raise ValueError("目标备份目录已存在，拒绝覆盖: " + str(backup_dir))
backup_dir.mkdir(mode=0o700)
os.chmod(backup_dir, 0o700)

tracked = {
    "stream_conf": stream_path,
    "vault_conf": vault_conf_path,
    "vault_acme_conf": vault_acme_path,
    "compose_file": compose_path,
}
manifest = {
    "created_utc": ts,
    "domain": domain,
    "vault_domain": vault_domain,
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
caddy_removed = False
reload_hook_installed = False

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
    compose_meta = manifest["files"].get("compose_file")
    if compose_meta:
        _restore_entry(compose_meta)
    if compose_touched or caddy_removed:
        up_rb = run_cmd(compose_cmd + ["-f", str(compose_path), "up", "-d", "--remove-orphans"], timeout=120)
        if up_rb.returncode != 0:
            raise RuntimeError("回滚恢复 Docker Compose 失败: " + (up_rb.stderr or up_rb.stdout)[-300:])

    for key, meta in manifest["files"].items():
        if key == "compose_file":
            continue
        _restore_entry(meta)

    if nginx_touched:
        t_rb = run_cmd([nginx_bin, "-t"], timeout=20)
        if t_rb.returncode != 0:
            raise RuntimeError("回滚校验 nginx -t 失败: " + (t_rb.stderr or t_rb.stdout)[-300:])
        r_rb = run_cmd([systemctl_bin, "reload", "nginx"], timeout=25)
        if r_rb.returncode != 0:
            raise RuntimeError("回滚执行 systemctl reload nginx 失败: " + (r_rb.stderr or r_rb.stdout)[-300:])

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
        body = resp.read(4096)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return {"status": resp.status, "alpn": alpn, "headers": hdrs, "body_len": len(body)}
    finally:
        conn.close()

try:
    # Step 2: Ensure Certbot reload-nginx deploy-hook exists & is executable, then obtain cert while Caddy stays live
    if not (reload_hook_path.is_file() and os.access(reload_hook_path, os.X_OK)):
        reload_hook_path.parent.mkdir(parents=True, exist_ok=True)
        reload_hook_path.write_text("#!/bin/sh\nset -e\n/usr/sbin/nginx -t && /bin/systemctl reload nginx\n", encoding="utf-8")
        os.chmod(reload_hook_path, 0o755)
        reload_hook_installed = True

    cert_file = cert_live_dir / vault_domain / "fullchain.pem"
    cert_issued = False
    if not cert_file.exists():
        acme_dir = pathlib.Path(webroot) / ".well-known" / "acme-challenge"
        acme_dir.mkdir(parents=True, exist_ok=True)
        # Switch ONLY port 80 ACME for vault_domain to webroot while keeping Caddy live on 443
        vault_acme_path.parent.mkdir(parents=True, exist_ok=True)
        vault_acme_path.write_text(temp_acme_only_conf, encoding="utf-8")
        os.chmod(vault_acme_path, 0o644)
        nginx_touched = True
        t0 = run_cmd([nginx_bin, "-t"], timeout=20)
        if t0.returncode != 0:
            raise RuntimeError("临时 ACME 80 配置 nginx -t 失败: " + (t0.stderr or t0.stdout)[-300:])
        r0 = run_cmd([systemctl_bin, "reload", "nginx"], timeout=25)
        if r0.returncode != 0:
            raise RuntimeError("临时 ACME 80 配置 reload 失败: " + (r0.stderr or r0.stdout)[-300:])
        c_res = run_cmd([
            certbot_bin, "certonly", "--webroot", "-w", webroot, "-d", vault_domain,
            "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
            "--key-type", "ecdsa",
            "--deploy-hook", "/usr/sbin/nginx -t && /bin/systemctl reload nginx",
        ], timeout=180)
        if c_res.returncode != 0 or not cert_file.exists():
            raise RuntimeError("Certbot 签发 vault 证书失败: " + (c_res.stderr or c_res.stdout)[-300:])
        cert_issued = True

    # Step 3: Zero-downtime cutover (1/4) - Start pure infra-vaultwarden on 127.0.0.1:<vault_port>
    # WITHOUT --remove-orphans so infra-caddy remains live on 18443 during container startup!
    compose_mode = int(manifest["files"]["compose_file"].get("mode", 0o644))
    compose_path.write_text(new_compose_text, encoding="utf-8")
    os.chmod(compose_path, compose_mode)
    compose_touched = True
    up_res = run_cmd(compose_cmd + ["-f", str(compose_path), "up", "-d"], timeout=120)
    if up_res.returncode != 0:
        raise RuntimeError("docker compose up -d 失败: " + (up_res.stderr or up_res.stdout)[-300:])

    # Wait for 127.0.0.1:<vault_port>/alive HTTP 200 while infra-caddy keeps serving 18443
    alive_ready = False
    alive_err = ""
    for _ in range(30):
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port=vault_port, timeout=2)
            conn.request("GET", "/alive")
            resp = conn.getresponse()
            resp.read(1024)
            conn.close()
            if resp.status == 200:
                alive_ready = True
                break
            alive_err = f"HTTP {resp.status}"
        except Exception as exc:
            alive_err = str(exc)
        time.sleep(0.5)
    if not alive_ready:
        raise RuntimeError(f"infra-vaultwarden (127.0.0.1:{vault_port}/alive) 启动超时: {alive_err}")

    # Step 4: Zero-downtime cutover (2/4) - Write vault.conf, update 443 Stream SNI -> 127.0.0.1:8443,
    # remove legacy vault-acme.conf, test and reload Nginx atomically
    vault_conf_path.parent.mkdir(parents=True, exist_ok=True)
    vault_conf_path.write_text(new_vault_conf_text, encoding="utf-8")
    os.chmod(vault_conf_path, 0o644)
    stream_mode = int(manifest["files"]["stream_conf"].get("mode", 0o644))
    stream_path.write_text(new_stream_text, encoding="utf-8")
    os.chmod(stream_path, stream_mode)
    if vault_acme_path.exists() and not vault_acme_path.is_symlink():
        vault_acme_path.unlink()
    nginx_touched = True

    t1 = run_cmd([nginx_bin, "-t"], timeout=20)
    if t1.returncode != 0:
        raise RuntimeError("新 Nginx 配置 nginx -t 失败: " + (t1.stderr or t1.stdout)[-300:])
    r1 = run_cmd([systemctl_bin, "reload", "nginx"], timeout=25)
    if r1.returncode != 0:
        raise RuntimeError("systemctl reload nginx 失败: " + (r1.stderr or r1.stdout)[-300:])

    # Step 5: Zero-downtime cutover (3/4) - Verify 2 consecutive end-to-end rounds via 443 SNI + TLS
    checks = {}
    last_err = ""
    consecutive_ok = 0
    for _ in range(10):
        try:
            main_r = local_tls_request(domain, "/")
            alive_r = local_tls_request(vault_domain, "/alive")
            admin_r = local_tls_request(vault_domain, "/admin")

            if main_r["status"] != 200 or main_r["alpn"] != "h2":
                raise RuntimeError(f"主站验活未通过: status={main_r['status']} alpn={main_r['alpn']}")
            if alive_r["status"] != 200 or alive_r["alpn"] != "h2":
                raise RuntimeError(f"vault /alive 验活未通过: status={alive_r['status']} alpn={alive_r['alpn']}")
            if admin_r["status"] != 404:
                raise RuntimeError(f"vault /admin 未返回 404: status={admin_r['status']}")
            if "alt-svc" in alive_r["headers"] or "alt-svc" in admin_r["headers"]:
                raise RuntimeError("vault 响应头仍包含 alt-svc")

            c_vw = run_cmd(
                [docker_bin, "inspect", "-f", "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", "infra-vaultwarden"],
                timeout=10,
            )
            if c_vw.returncode != 0:
                raise RuntimeError("无法查询 infra-vaultwarden 容器状态")
            vw_status, _, vw_health = (c_vw.stdout or "").strip().partition("|")
            if vw_status != "running" or vw_health == "unhealthy":
                raise RuntimeError(f"infra-vaultwarden 状态异常: status={vw_status} health={vw_health}")

            checks = {
                "https_port": https_port,
                "verify_tls": verify_tls,
                "main_https_status": main_r["status"],
                "main_alpn": main_r["alpn"],
                "vault_alive_status": alive_r["status"],
                "vault_alive_alpn": alive_r["alpn"],
                "vault_admin_status": admin_r["status"],
                "vault_has_alt_svc": False,
                "infra_vaultwarden_status": vw_status,
                "infra_vaultwarden_health": vw_health or "none",
            }
            consecutive_ok += 1
            if consecutive_ok >= 2:
                break
        except Exception as exc:
            consecutive_ok = 0
            last_err = str(exc)
        time.sleep(0.4)

    if consecutive_ok < 2:
        raise RuntimeError(f"切后连续验活失败: {last_err}")

    # Step 6: Zero-downtime cutover (4/4) - Retire infra-caddy ONLY after all verifications pass
    c_caddy_pre = run_cmd([docker_bin, "inspect", "-f", "{{.State.Status}}", "infra-caddy"], timeout=10)
    if c_caddy_pre.returncode == 0:
        rm_res = run_cmd([docker_bin, "rm", "-f", "infra-caddy"], timeout=30)
        if rm_res.returncode != 0:
            raise RuntimeError("退役旧容器 infra-caddy 失败: " + (rm_res.stderr or rm_res.stdout)[-300:])
        caddy_removed = True
    c_caddy_post = run_cmd([docker_bin, "inspect", "-f", "{{.State.Status}}", "infra-caddy"], timeout=10)
    if c_caddy_post.returncode == 0 and (c_caddy_post.stdout or "").strip() == "running":
        raise RuntimeError("infra-caddy 退役后仍在运行")
    checks["infra_caddy_running"] = False

    print(json.dumps({
        "ok": True,
        "rolled_back": False,
        "backup_dir": str(backup_dir),
        "cert_issued": cert_issued,
        "reload_hook_installed": reload_hook_installed,
        "caddy_removed": caddy_removed,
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

name_re = re.compile(r"^vps-caddy-migration-\d{8}-\d{6}$")
if (
    backup_root.is_symlink()
    or not backup_root.is_dir()
    or any(part == ".." for part in backup_dir.parts)
    or backup_dir.parent != backup_root
    or not name_re.fullmatch(backup_dir.name)
    or backup_dir.is_symlink()
    or not backup_dir.is_dir()
):
    raise ValueError("非法的迁移备份目录: " + str(backup_dir))

resolved_backup_dir = backup_dir.resolve(strict=True)
resolved_backup_root = backup_root.resolve(strict=True)
if resolved_backup_dir.parent != resolved_backup_root:
    raise ValueError("迁移备份目录真实路径越界，已拒绝: " + str(backup_dir))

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

# Pre-validate all entries before mutating any file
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

restored = []
removed = []
compose_path = None

def _apply_restore(target, src, meta):
    if meta.get("existed"):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        os.chmod(target, int(meta.get("mode", 0o644)))
        restored.append(str(target))
    else:
        if target.exists() and not target.is_symlink():
            target.unlink()
            removed.append(str(target))

# Restore compose first & bring back legacy containers BEFORE switching Nginx back
compose_restarted = False
if "compose_file" in validated_entries:
    c_target, c_src, c_meta = validated_entries["compose_file"]
    compose_path = c_target
    _apply_restore(c_target, c_src, c_meta)
    if compose_path.is_file():
        c2 = subprocess.run([docker_bin, "compose", "version"], capture_output=True, text=True, timeout=15)
        ccmd = [docker_bin, "compose"] if c2.returncode == 0 else ([shutil.which("docker-compose")] if shutil.which("docker-compose") else None)
        if not ccmd:
            raise RuntimeError("回滚时未找到 docker compose 命令")
        up = subprocess.run(ccmd + ["-f", str(compose_path), "up", "-d", "--remove-orphans"], capture_output=True, text=True, timeout=120)
        if up.returncode != 0:
            raise RuntimeError("回滚恢复容器失败: " + (up.stderr or up.stdout)[-300:])
        compose_restarted = True

for key, (target, src, meta) in validated_entries.items():
    if key == "compose_file":
        continue
    _apply_restore(target, src, meta)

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
    "restored_files": restored,
    "removed_files": removed,
    "compose_restarted": compose_restarted,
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
    p = Path(path_str)
    if any(part == ".." for part in p.parts):
        raise ValueError(f"{label}禁止包含 ..: {path_str!r}")
    return path_str


def validate_backup_dir(backup_dir: str, backup_root: Path = BACKUP_ROOT) -> str:
    if not isinstance(backup_dir, str) or not SAFE_ABS_PATH_RE.fullmatch(backup_dir):
        raise ValueError(f"非法回滚备份目录: {backup_dir!r}")
    cleaned = backup_dir.rstrip("/")
    p = Path(cleaned)
    if any(part == ".." for part in p.parts) or p.parent != backup_root or not BACKUP_DIR_NAME_RE.fullmatch(p.name):
        raise ValueError(
            f"回滚备份目录必须严格匹配 {backup_root}/vps-caddy-migration-YYYYMMDD-HHMMSS: {backup_dir!r}"
        )
    return str(p)


def render_temp_acme_only_conf(vault_domain: str, *, webroot: str = DEFAULT_WEBROOT, ipv6: bool = True) -> str:
    """Render minimal port-80-only ACME webroot server block used during Certbot issuance before Caddy retires."""
    vault_domain = rda.validate_domain(vault_domain)
    webroot = rda.validate_webroot(webroot)
    listen_v6 = "    listen [::]:80;\n" if ipv6 else ""
    return (
        f"# Temporary ACME webroot block for {vault_domain} during Caddy-to-Nginx cutover\n"
        f"server {{\n"
        f"    listen 80;\n"
        f"{listen_v6}"
        f"    server_name {vault_domain};\n"
        f"    access_log off;\n"
        f"    location /.well-known/acme-challenge/ {{\n"
        f"        root {webroot};\n"
        f"    }}\n"
        f"    location / {{\n"
        f"        return 301 https://{vault_domain}$request_uri;\n"
        f"    }}\n"
        f"}}\n"
    )


def transform_stream_sni_config(stream_text: str, vault_domain: str = DEFAULT_VAULT_DOMAIN) -> dict[str, Any]:
    """Idempotently route vault_domain to 127.0.0.1:8443 inside map $ssl_preread_server_name."""
    vault_domain = rda.validate_domain(vault_domain)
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
    entry_re = re.compile(rf"^([ \t]*){re.escape(vault_domain)}\s+([^;\s]+)\s*;", re.M)
    existing = entry_re.search(body)
    target_backend = "127.0.0.1:8443"

    if existing:
        if existing.group(2) == target_backend:
            new_body = body
        else:
            new_body = entry_re.sub(rf"\g<1>{vault_domain} {target_backend};", body, count=1)
    else:
        default_re = re.compile(r"^([ \t]*)(default\s+[^;]+;)", re.M)
        dm = default_re.search(body)
        if dm:
            indent = dm.group(1)
            new_body = default_re.sub(
                rf"{indent}{vault_domain} {target_backend};\n\g<1>\g<2>",
                body,
                count=1,
            )
        else:
            tail = "" if body.endswith("\n") else "\n"
            new_body = f"{body}{tail}        {vault_domain} {target_backend};\n"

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


def _parse_compose_services(compose_text: str) -> dict[str, list[str]]:
    """Extract top-level services: mapping into {service_name: [body_lines]}."""
    lines = compose_text.splitlines()
    services: dict[str, list[str]] = {}
    in_services = False
    service_indent: int | None = None
    current_service: str | None = None

    for raw in lines:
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

    return services


def _normalize_compose_volume(vol_entry: str, compose_path: str = DEFAULT_COMPOSE_PATH) -> str:
    """Normalize a bind-mount volume entry relative to compose_path's parent directory."""
    parts = vol_entry.split(":")
    if len(parts) not in (2, 3):
        return vol_entry
    host_part = parts[0].strip()
    container_part = parts[1].strip()
    mode_part = parts[2].strip() if len(parts) == 3 else ""
    if not host_part or not container_part:
        return vol_entry
    if ".." in PurePosixPath(host_part).parts:
        return vol_entry
    if host_part.startswith("/"):
        norm_host = posixpath.normpath(host_part)
    else:
        compose_dir = posixpath.dirname(posixpath.normpath(compose_path)) or "/"
        norm_host = posixpath.normpath(posixpath.join(compose_dir, host_part))
    norm_container = posixpath.normpath(container_part)
    if mode_part and mode_part != "rw":
        return f"{norm_host}:{norm_container}:{mode_part}"
    return f"{norm_host}:{norm_container}"


def _validate_legacy_compose_for_migration(
    compose_text: str,
    vault_domain: str,
    *,
    compose_path: str = DEFAULT_COMPOSE_PATH,
    env_vault_domain: str | None = None,
) -> dict[str, Any]:
    """Fail-closed guard: refuse overwriting Compose if extra services or custom mounts/env exist."""
    services = _parse_compose_services(compose_text)
    if not services or "vaultwarden" not in services:
        raise ValueError("Compose 缺少预期的 services.vaultwarden 定义，拒绝自动覆写")

    extra_services = sorted(set(services) - {"caddy", "vaultwarden"})
    if extra_services:
        raise ValueError(f"Compose 包含额外服务 {extra_services}，拒绝自动覆写以防误删")

    vw_lines = services["vaultwarden"]
    if not vw_lines:
        raise ValueError("services.vaultwarden 配置为空，拒绝自动覆写")

    prop_indent = min(len(line) - len(line.lstrip(" ")) for line in vw_lines)
    section: str | None = None
    volumes: list[str] = []
    env_items: dict[str, str] = {}
    networks: list[str] = []

    for line in vw_lines:
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.lstrip(" ")
        if indent == prop_indent:
            key, sep, rest = stripped.partition(":")
            if not sep:
                continue
            key = key.strip()
            rest = rest.strip()
            if key == "env_file":
                raise ValueError("vaultwarden 包含自定义 env_file 配置，拒绝自动覆写")
            if key in ("volumes", "environment", "networks"):
                section = key
                if rest and rest not in ("[]", "{}"):
                    raise ValueError(f"vaultwarden {key} 使用内联自定义写法，拒绝自动覆写")
            else:
                section = None
        elif indent > prop_indent and section == "volumes":
            if stripped.startswith("-"):
                item = stripped[1:].strip().strip("\"'")
                if item:
                    volumes.append(item)
        elif indent > prop_indent and section == "networks":
            if stripped.startswith("-"):
                item = stripped[1:].strip().strip("\"'")
                if item:
                    networks.append(item)
            elif ":" in stripped:
                net_k, _, _ = stripped.partition(":")
                if net_k.strip():
                    networks.append(net_k.strip())
        elif indent > prop_indent and section == "environment":
            if stripped.startswith("-"):
                item = stripped[1:].strip().strip("\"'")
                if not item:
                    continue
                if "=" in item:
                    ek, ev = item.split("=", 1)
                    env_items[ek.strip()] = ev.strip().strip("\"'")
                else:
                    env_items[item.strip()] = ""
            elif ":" in stripped:
                ek, ev = stripped.split(":", 1)
                env_items[ek.strip()] = ev.strip().strip("\"'")

    expected_vol = "/opt/infra/vaultwarden/data:/data"
    normalized_vols = [_normalize_compose_volume(v, compose_path=compose_path) for v in volumes]
    if expected_vol not in normalized_vols:
        raise ValueError(f"vaultwarden 挂载卷未包含标准持久化目录 {expected_vol}，拒绝自动覆写")
    unexpected_vols = [orig for orig, norm in zip(volumes, normalized_vols) if norm != expected_vol]
    if unexpected_vols:
        raise ValueError(f"vaultwarden 包含未识别的额外挂载卷 {unexpected_vols}，拒绝自动覆写")

    if len(networks) > 1:
        raise ValueError(f"vaultwarden 包含多个自定义网络 {networks}，拒绝自动覆写")
    preserved_network = rda.validate_network_name(networks[0]) if networks else None

    unknown_env = sorted(k for k in env_items if k not in DEFAULT_VAULTWARDEN_ENV_KEYS)
    if unknown_env:
        raise ValueError(f"vaultwarden 包含非默认自定义环境变量 {unknown_env}，拒绝自动覆写")
    if env_items.get("ADMIN_TOKEN"):
        raise ValueError("vaultwarden 配置了非空 ADMIN_TOKEN，拒绝自动覆写")
    if "ROCKET_PORT" in env_items and env_items["ROCKET_PORT"] != "80":
        raise ValueError(f"vaultwarden 配置了非默认 ROCKET_PORT={env_items['ROCKET_PORT']!r}，拒绝自动覆写")
    if "DOMAIN" in env_items:
        dom_val = env_items["DOMAIN"]
        allowed_domains = {f"https://{vault_domain}", f"https://${{VAULT_DOMAIN:-{vault_domain}}}"}
        if dom_val == "https://${VAULT_DOMAIN}":
            clean_env_dom = (env_vault_domain or "").strip().lower().rstrip(".")
            if clean_env_dom != vault_domain:
                raise ValueError(
                    f"vaultwarden DOMAIN={dom_val!r} 依赖 .env 的 VAULT_DOMAIN，但 .env 未匹配目标域名 {vault_domain!r}，拒绝自动覆写"
                )
        elif dom_val not in allowed_domains:
            raise ValueError(f"vaultwarden DOMAIN={dom_val!r} 与目标域名 {vault_domain!r} 不一致，拒绝自动覆写")

    return {"env_items": env_items, "network_name": preserved_network}


def transform_compose_remove_caddy(
    compose_text: str,
    *,
    vault_domain: str = DEFAULT_VAULT_DOMAIN,
    vault_port: int = DEFAULT_VAULT_PORT,
    compose_path: str = DEFAULT_COMPOSE_PATH,
    env_vault_domain: str | None = None,
) -> dict[str, Any]:
    """Idempotently replace legacy Caddy+Vaultwarden compose with hardened zero-Caddy Vaultwarden compose."""
    vault_domain = rda.validate_domain(vault_domain)
    vault_port = rda.validate_port(vault_port)
    has_caddy = bool(re.search(r"(?i)\binfra-caddy\b|\bcaddy\s*:", compose_text))
    has_target_port = f"127.0.0.1:{vault_port}:80" in compose_text
    has_vw = "infra-vaultwarden" in compose_text

    if not has_caddy and has_vw and has_target_port:
        return {"new_text": compose_text, "changed": False, "already_migrated": True, "diff": ""}

    parsed_legacy = _validate_legacy_compose_for_migration(
        compose_text,
        vault_domain,
        compose_path=compose_path,
        env_vault_domain=env_vault_domain,
    )

    # Preserve pinned image if custom image tag was explicitly set for vaultwarden
    image_match = re.search(r"^\s*image:\s*[\"']?(vaultwarden/server:[^\s\"'#]+)[\"']?", compose_text, re.M)
    image = image_match.group(1) if image_match else "vaultwarden/server:latest"

    merged_env = dict(rda.PRESETS["vaultwarden"]["extra_env"])
    legacy_env = parsed_legacy["env_items"]
    for env_key in PRESERVED_VAULTWARDEN_ENV_KEYS:
        if env_key in legacy_env:
            merged_env[env_key] = legacy_env[env_key]

    bundle = rda.render_preset(
        "vaultwarden",
        {
            "domain": vault_domain,
            "port": vault_port,
            "image": image,
            "extra_env": merged_env,
            "network_name": parsed_legacy["network_name"],
        },
    )
    new_text = bundle["compose_snippet"]
    changed = new_text != compose_text
    diff = "".join(
        difflib.unified_diff(
            compose_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile="/opt/infra/docker-compose.yml (before)",
            tofile="/opt/infra/docker-compose.yml (after)",
        )
    )
    return {"new_text": new_text, "changed": changed, "already_migrated": False, "diff": diff}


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
    timeout: int = 180,
) -> subprocess.CompletedProcess:
    cmd = build_ssh_command(host, known_hosts) + [remote_cmd]
    return subprocess.run(cmd, input=stdin_text, text=True, capture_output=True, timeout=timeout)


def run_migrate(
    host: dict[str, Any],
    *,
    mode: str = "dry-run",
    domain: str = DEFAULT_DOMAIN,
    vault_domain: str = DEFAULT_VAULT_DOMAIN,
    vault_port: int = DEFAULT_VAULT_PORT,
    stream_conf_path: str = DEFAULT_STREAM_CONF,
    vault_conf_path: str = DEFAULT_VAULT_CONF,
    vault_acme_conf_path: str = DEFAULT_VAULT_ACME_CONF,
    compose_path: str = DEFAULT_COMPOSE_PATH,
    webroot: str = DEFAULT_WEBROOT,
    known_hosts: Path = DEFAULT_KNOWN_HOSTS,
    backup_dir: str | None = None,
    ssh_runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict[str, Any]:
    if mode not in ("dry-run", "apply", "rollback"):
        raise ValueError(f"不支持的模式: {mode!r}")

    clean_domain = validate_domain(domain)
    clean_vault = rda.validate_domain(vault_domain)
    clean_port = rda.validate_port(vault_port)
    clean_stream = validate_abs_path(stream_conf_path, "Stream 配置路径")
    clean_vconf = validate_abs_path(vault_conf_path, "vault.conf 路径")
    clean_vacme = validate_abs_path(vault_acme_conf_path, "vault-acme.conf 路径")
    clean_compose = validate_abs_path(compose_path, "docker-compose.yml 路径")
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

    inspect_cmd = shlex.join([
        "python3", "-B", "-",
        clean_stream, clean_vconf, clean_vacme, clean_compose, clean_vault, str(clean_port), DEFAULT_RELOAD_HOOK,
    ])
    inspect_proc = runner(host, known_hosts, inspect_cmd, stdin_text=REMOTE_INSPECT_SCRIPT, timeout=30)
    if inspect_proc.returncode != 0:
        raise RuntimeError(f"远端只读预检失败 (rc={inspect_proc.returncode}): {(inspect_proc.stderr or inspect_proc.stdout)[-300:]}")
    inspected = json.loads(inspect_proc.stdout)

    if not inspected.get("stream_conf", {}).get("exists"):
        raise RuntimeError(f"远端不存在 443 Stream 配置: {clean_stream}")
    if inspected.get("stream_conf_path"):
        clean_stream = validate_abs_path(inspected["stream_conf_path"], label="stream_conf_path")
    if not inspected.get("compose_file", {}).get("exists"):
        raise RuntimeError(f"远端不存在 Docker Compose 配置: {clean_compose}")

    stream_plan = transform_stream_sni_config(inspected["stream_conf"]["text"], vault_domain=clean_vault)
    compose_plan = transform_compose_remove_caddy(
        inspected["compose_file"]["text"],
        vault_domain=clean_vault,
        vault_port=clean_port,
        compose_path=clean_compose,
        env_vault_domain=inspected.get("env_vault_domain"),
    )
    has_ipv6 = bool(inspected.get("has_ipv6", True))
    ver_m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", str(inspected.get("nginx_version_raw") or ""))
    http2_directive = True if not ver_m else (int(ver_m.group(1)), int(ver_m.group(2)), int(ver_m.group(3))) >= (1, 25, 1)
    vault_bundle = rda.render_preset(
        "vaultwarden",
        {
            "domain": clean_vault,
            "port": clean_port,
            "webroot": clean_webroot,
            "ipv6": has_ipv6,
            "http2_directive": http2_directive,
        },
    )
    new_vault_conf = vault_bundle["nginx_conf"]
    old_vault_conf = inspected.get("vault_conf", {}).get("text", "")
    vault_conf_changed = new_vault_conf != old_vault_conf
    vault_conf_diff = "".join(
        difflib.unified_diff(
            old_vault_conf.splitlines(keepends=True),
            new_vault_conf.splitlines(keepends=True),
            fromfile=f"{clean_vconf} (before)",
            tofile=f"{clean_vconf} (after)",
        )
    )
    needs_cert = not bool(inspected.get("vault_cert_exists"))
    removes_legacy_acme = bool(inspected.get("vault_acme_conf", {}).get("exists"))

    port_busy = bool(inspected.get("port_listening"))
    if port_busy and not compose_plan["already_migrated"]:
        raise RuntimeError(f"远端端口 127.0.0.1:{clean_port} 已被占用且尚未处于迁移完成态，已中止")

    reload_hook_info = inspected.get("certbot_reload_hook") or {}
    reload_hook_ok = bool(reload_hook_info.get("ok"))

    plan_summary = {
        "ok": True,
        "mode": mode,
        "host": {"id": host.get("id"), "host": host.get("host")},
        "domain": clean_domain,
        "vault_domain": clean_vault,
        "vault_port": clean_port,
        "nginx_version": inspected.get("nginx_version_raw"),
        "nginx_test_ok": bool(inspected.get("nginx_test_ok")),
        "certbot_available": bool(inspected.get("certbot_available")),
        "certbot_reload_hook": reload_hook_info,
        "will_install_reload_hook": not reload_hook_ok,
        "vault_cert_exists": bool(inspected.get("vault_cert_exists")),
        "needs_cert_issuance": needs_cert,
        "compose_cmd": inspected.get("compose_cmd"),
        "containers": inspected.get("containers"),
        "port_listening": port_busy,
        "removes_legacy_vault_acme_conf": removes_legacy_acme,
        "changes": {
            "stream_conf_changed": stream_plan["changed"],
            "vault_conf_changed": vault_conf_changed,
            "compose_changed": compose_plan["changed"],
            "already_migrated": compose_plan["already_migrated"] and not stream_plan["changed"] and not vault_conf_changed and not removes_legacy_acme,
        },
        "diffs": {
            "stream_conf": stream_plan["diff"],
            "vault_conf": vault_conf_diff,
            "compose_file": compose_plan["diff"],
        },
    }

    if mode == "dry-run":
        return plan_summary

    if not inspected.get("nginx_test_ok"):
        raise RuntimeError(f"切换前远端 nginx -t 未通过: {inspected.get('nginx_test_detail')}")
    if needs_cert and not inspected.get("certbot_available"):
        raise RuntimeError("需要签发 vault 证书但远端未安装 certbot")
    if not inspected.get("compose_cmd"):
        raise RuntimeError("远端未检测到 docker compose 或 docker-compose 命令")

    payload = {
        "domain": clean_domain,
        "vault_domain": clean_vault,
        "vault_port": clean_port,
        "webroot": clean_webroot,
        "stream_conf_path": clean_stream,
        "vault_conf_path": clean_vconf,
        "vault_acme_conf_path": clean_vacme,
        "compose_path": clean_compose,
        "reload_hook_path": DEFAULT_RELOAD_HOOK,
        "https_port": 443,
        "verify_tls": True,
        "expected_stream_sha": inspected["stream_conf"]["sha256"],
        "expected_compose_sha": inspected["compose_file"]["sha256"],
        "new_stream_text": stream_plan["new_text"],
        "new_vault_conf_text": new_vault_conf,
        "new_compose_text": compose_plan["new_text"],
        "temp_acme_only_conf": render_temp_acme_only_conf(clean_vault, webroot=clean_webroot, ipv6=has_ipv6),
    }
    encoded = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    apply_cmd = shlex.join(["python3", "-B", "-", encoded])
    apply_proc = runner(host, known_hosts, apply_cmd, stdin_text=REMOTE_APPLY_SCRIPT, timeout=240)
    try:
        result = json.loads(apply_proc.stdout)
    except Exception:
        raise RuntimeError(f"远端切换输出无法解析 (rc={apply_proc.returncode}): {(apply_proc.stderr or apply_proc.stdout)[-300:]}")
    if apply_proc.returncode != 0 or not result.get("ok"):
        raise RuntimeError(
            f"远端去 Caddy 切换失败（rolled_back={result.get('rolled_back')}）: {result.get('error') or apply_proc.stderr}"
        )
    result["mode"] = "apply"
    result["host"] = plan_summary["host"]
    return result


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="零宕机、带自动回滚的去 Caddy 归并宿主机 Nginx + Certbot 切换脚本")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--dry-run", action="store_true", help="只读预检并输出变更计划与 diff（零远端写入）")
    group.add_argument("--apply", action="store_true", help="执行原子化安全切换（含自动回滚）")
    group.add_argument("--rollback", action="store_true", help="按指定迁移备份目录安全回滚")
    p.add_argument("--host-id", required=True, help="hosts.json 中的目标主机 ID（必填）")
    p.add_argument("--hosts", default=str(DEFAULT_HOSTS), help="hosts.json 路径")
    p.add_argument("--known-hosts", default=str(DEFAULT_KNOWN_HOSTS), help="固定 Ed25519 known_hosts 路径")
    p.add_argument("--domain", default=DEFAULT_DOMAIN, help="主站域名（例如 example.com）")
    p.add_argument("--vault-domain", default=DEFAULT_VAULT_DOMAIN, help="密码库域名（例如 vault.example.com）")
    p.add_argument("--vault-port", type=int, default=DEFAULT_VAULT_PORT, help="Vaultwarden 本机回环端口（默认 18000）")
    p.add_argument("--backup-dir", default=None, help="--rollback 模式下要恢复的备份目录（/root/vps-caddy-migration-...）")
    p.add_argument("--json", action="store_true", help="输出 JSON")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mode = "dry-run" if args.dry_run else ("apply" if args.apply else "rollback")
    host = load_host(args.host_id, Path(args.hosts))
    result = run_migrate(
        host,
        mode=mode,
        domain=args.domain,
        vault_domain=args.vault_domain,
        vault_port=args.vault_port,
        known_hosts=Path(args.known_hosts),
        backup_dir=args.backup_dir,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
