#!/usr/bin/env python3
"""Activate certbot.timer solely on the confirmed new primary after DNS cutover.

Safety workflow (6 steps, fail-closed):
1. Multi-resolver DNS convergence verification (unique match to target IP, zero old-primary residue).
2. Target primary health verification via pinned SSH (nginx/vps-web/vps-xray active + local HTTPS 443 OK).
3. --dry-run preview exits cleanly with planned actions and zero remote mutation.
4. Enable and verify certbot.timer on target primary (is-enabled == enabled && is-active == active).
5. Optional old-source certbot.timer deactivation (unreachable old source warns but never blocks/rolls back target).
6. Finalize /etc/vps-control/staged-website.json (remove or mark activated) and print sanitized JSON report.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_HOSTS = LOCAL_DIR / "hosts.json"
DEFAULT_KNOWN_HOSTS = LOCAL_DIR / "known_hosts"
STAGED_MARKER_PATH = "/etc/vps-control/staged-website.json"
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")

DEFAULT_RESOLVERS = ("google", "cloudflare")
DOH_ENDPOINTS = {
    "google": "https://dns.google/resolve?{query}",
    "cloudflare": "https://cloudflare-dns.com/dns-query?{query}",
}

REMOTE_HEALTH_SCRIPT = r"""
import http.client, json, pathlib, re, socket, subprocess, sys

domain = sys.argv[1]
marker_path = pathlib.Path(sys.argv[2])
explicit_vault = sys.argv[3].strip().lower() if len(sys.argv) > 3 else ""
explicit_apps_raw = sys.argv[4].strip().lower() if len(sys.argv) > 4 else ""
explicit_apps = [d.strip().rstrip(".") for d in explicit_apps_raw.split(",") if d.strip()]
services = {}
for svc in ("nginx", "vps-web", "vps-xray"):
    res = subprocess.run(["systemctl", "is-active", svc], text=True, capture_output=True, timeout=10)
    services[svc] = res.stdout.strip() or f"rc_{res.returncode}"

https_ok = False
https_status = 0
https_error = None
conn = http.client.HTTPSConnection(domain, timeout=6)
conn._create_connection = lambda _addr, *a: socket.create_connection(("127.0.0.1", 443), *a)
try:
    conn.request("GET", "/", headers={"Host": domain, "Accept": "*/*"})
    resp = conn.getresponse()
    https_status = resp.status
    resp.read(4096)
    https_ok = (https_status == 200)
except Exception as exc:
    https_error = f"{type(exc).__name__}: {exc}"
finally:
    conn.close()

marker_present = False
marker_state = None
marker_target_host = None
marker_infra = None
marker_error = None
if marker_path.is_symlink():
    marker_error = "staged_marker_is_symlink"
elif marker_path.is_file():
    marker_present = True
    try:
        parsed = json.loads(marker_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            marker_state = parsed.get("state")
            tgt = parsed.get("target") or {}
            if isinstance(tgt, dict):
                marker_target_host = tgt.get("host")
            if isinstance(parsed.get("infra"), dict):
                marker_infra = parsed.get("infra")
        else:
            marker_error = "staged_marker_not_object"
    except Exception as exc:
        marker_error = f"staged_marker_invalid:{type(exc).__name__}"

def _parse_compose(compose_file):
    if not compose_file.is_file():
        return "nginx", []
    text = compose_file.read_text(encoding="utf-8", errors="replace")
    names = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        m = re.match(r'^container_name\s*:\s*["\']?([A-Za-z0-9._-]+)["\']?$', line)
        if m and m.group(1) not in names:
            names.append(m.group(1))
    has_caddy = any("caddy" in n.lower() for n in names) or bool(re.search(r"(?m)^\s{2}caddy\s*:", text))
    if not names:
        names = ["infra-caddy", "infra-vaultwarden"] if has_caddy else ["infra-vaultwarden"]
    return ("caddy" if has_caddy else "nginx"), names

def _discover_app_domains():
    conf_d = pathlib.Path("/etc/nginx/conf.d")
    found = []
    if conf_d.is_dir():
        for app_conf in sorted(conf_d.glob("apps-*.conf")):
            if not app_conf.is_file() or app_conf.is_symlink():
                continue
            txt = app_conf.read_text(encoding="utf-8", errors="replace")
            sm = re.search(r"\bserver_name\s+([^;]+);", txt)
            if sm:
                for tok in sm.group(1).split():
                    cand = tok.strip().lower().rstrip(".")
                    if "." in cand and cand not in found:
                        found.append(cand)
                        break
    return found

def _app_health_spec(app_dom):
    low = app_dom.lower()
    if low.startswith("notify.") or "ntfy" in low:
        return "/v1/health", True
    if low.startswith("stats.") or "goatcounter" in low:
        return "/status", False
    return "/", False

vault_domain = explicit_vault or (
    str((marker_infra or {}).get("vault_domain") or "").strip().lower()
)
compose_file = pathlib.Path("/opt/infra/docker-compose.yml")
compose_present = compose_file.is_file()
infra_report = None
if vault_domain or explicit_apps or compose_present:
    infra_mode, required_containers = _parse_compose(compose_file)
    vault_https_port = 18443 if infra_mode == "caddy" else 443
    docker_active = subprocess.run(["systemctl", "is-active", "docker"], text=True, capture_output=True, timeout=10).returncode == 0
    containers = []
    if compose_present and docker_active:
        for cname in required_containers:
            cproc = subprocess.run(
                ["docker", "inspect", "--format",
                 "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                 cname],
                text=True, capture_output=True, timeout=8,
            )
            if cproc.returncode != 0:
                containers.append({"name": cname, "state": "missing", "health": "none", "ok": False})
            else:
                parts = (cproc.stdout.strip() or "unknown|none").split("|", 1)
                c_state = parts[0].strip()
                c_health = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "none"
                containers.append({"name": cname, "state": c_state, "health": c_health, "ok": c_state == "running" and c_health != "unhealthy"})
    containers_ok = bool(containers) and all(c["ok"] for c in containers)
    vault_https_ok = False
    vault_https_status = 0
    vault_https_error = None
    if vault_domain and containers_ok:
        vconn = http.client.HTTPSConnection(vault_domain, timeout=6)
        vconn._create_connection = lambda _addr, *a: socket.create_connection(("127.0.0.1", vault_https_port), *a)
        try:
            vconn.request("GET", "/alive", headers={"Host": vault_domain, "Accept": "application/json"})
            vresp = vconn.getresponse()
            vault_https_status = vresp.status
            vbody = vresp.read(4096)
            if vault_https_status == 200:
                json.loads(vbody.decode("utf-8"))
                vault_https_ok = True
            else:
                vault_https_error = f"http_{vault_https_status}"
        except Exception as exc:
            vault_https_error = f"{type(exc).__name__}: {exc}"
        finally:
            vconn.close()
    app_domains = list(dict.fromkeys([*_discover_app_domains(), *explicit_apps]))
    app_https_checks = {}
    if app_domains and containers_ok:
        for adom in app_domains:
            apath, expect_healthy = _app_health_spec(adom)
            a_ok = False
            a_status = 0
            a_err = None
            aconn = http.client.HTTPSConnection(adom, timeout=6)
            aconn._create_connection = lambda _addr, *a: socket.create_connection(("127.0.0.1", 443), *a)
            try:
                aconn.request("GET", apath, headers={"Host": adom, "Accept": "*/*"})
                aresp = aconn.getresponse()
                a_status = aresp.status
                abody = aresp.read(4096)
                if expect_healthy:
                    try:
                        aparsed = json.loads(abody.decode("utf-8"))
                    except Exception:
                        aparsed = None
                    if a_status == 200 and isinstance(aparsed, dict) and aparsed.get("healthy") is True:
                        a_ok = True
                    else:
                        a_err = f"http_{a_status}"
                elif apath == "/status":
                    if a_status == 200:
                        a_ok = True
                    else:
                        a_err = f"http_{a_status}"
                elif a_status in (200, 302, 303):
                    a_ok = True
                else:
                    a_err = f"http_{a_status}"
            except Exception as exc:
                a_err = f"{type(exc).__name__}: {exc}"
            finally:
                aconn.close()
            app_https_checks[adom] = {"path": apath, "ok": a_ok, "status": a_status, "error": a_err}
    apps_https_ok = (bool(app_https_checks) and all(item["ok"] for item in app_https_checks.values())) if app_domains else True
    bt_en = subprocess.run(["systemctl", "is-enabled", "infra-backup.timer"], text=True, capture_output=True, timeout=10).stdout.strip()
    bt_ac = subprocess.run(["systemctl", "is-active", "infra-backup.timer"], text=True, capture_output=True, timeout=10).stdout.strip()
    infra_report = {
        "compose_present": compose_present,
        "mode": infra_mode,
        "docker_active": docker_active,
        "containers": containers,
        "containers_ok": containers_ok,
        "infra_active": bool(compose_present and docker_active and containers_ok),
        "vault_domain": vault_domain or None,
        "vault_https_port": vault_https_port,
        "vault_https_ok": vault_https_ok,
        "vault_https_status": vault_https_status,
        "vault_https_error": vault_https_error,
        "app_domains": app_domains,
        "app_https_checks": app_https_checks,
        "apps_https_ok": apps_https_ok,
        "backup_timer_before": {"enabled": bt_en, "active": bt_ac},
    }

cb_en = subprocess.run(["systemctl", "is-enabled", "certbot.timer"], text=True, capture_output=True, timeout=10).stdout.strip()
cb_ac = subprocess.run(["systemctl", "is-active", "certbot.timer"], text=True, capture_output=True, timeout=10).stdout.strip()

out = {
    "services": services,
    "services_active": all(v == "active" for v in services.values()),
    "https_ok": https_ok,
    "https_status": https_status,
    "https_error": https_error,
    "certbot_before": {"enabled": cb_en, "active": cb_ac},
    "staged_marker": {
        "present": marker_present,
        "state": marker_state,
        "target_host": marker_target_host,
        "infra": marker_infra,
        "error": marker_error,
    },
}
if infra_report is not None:
    out["infra"] = infra_report
print(json.dumps(out, ensure_ascii=False))
"""

REMOTE_INFRA_ACTIVATE_SCRIPT = r"""
import http.client, json, pathlib, re, shutil, socket, subprocess, sys, time

vault_domain = sys.argv[1].strip().lower() if len(sys.argv) > 1 else ""
explicit_apps = [
    d.strip().lower()
    for d in (sys.argv[2].split(",") if len(sys.argv) > 2 and sys.argv[2].strip() else [])
    if d.strip()
]
compose = pathlib.Path("/opt/infra/docker-compose.yml")
if not compose.is_file():
    raise RuntimeError("目标机缺少 /opt/infra/docker-compose.yml")

text = compose.read_text(encoding="utf-8", errors="replace")
required_containers = []
for raw_line in text.splitlines():
    line = raw_line.split("#", 1)[0].strip()
    m = re.match(r'^container_name\s*:\s*["\']?([A-Za-z0-9._-]+)["\']?$', line)
    if m and m.group(1) not in required_containers:
        required_containers.append(m.group(1))
has_caddy = any("caddy" in n.lower() for n in required_containers) or bool(re.search(r"(?m)^\s{2}caddy\s*:", text))
if not required_containers:
    required_containers = ["infra-caddy", "infra-vaultwarden"] if has_caddy else ["infra-vaultwarden"]
infra_mode = "caddy" if has_caddy else "nginx"
def _extract_vaultwarden_port(compose_text):
    in_vw = False
    vw_indent = None
    vw_lines = []
    for raw_l in compose_text.splitlines():
        cleaned = raw_l.split("#", 1)[0].rstrip()
        if not cleaned.strip():
            continue
        ind = len(cleaned) - len(cleaned.lstrip(" "))
        st = cleaned.lstrip(" ")
        if in_vw:
            if ind <= vw_indent:
                break
            vw_lines.append(cleaned)
        elif re.fullmatch(r"vaultwarden\s*:", st) and ind > 0:
            in_vw = True
            vw_indent = ind
    m = re.search(r"127\.0\.0\.1:(\d{4,5}):\d{2,5}", "\n".join(vw_lines))
    if not m:
        m = re.search(r"127\.0\.0\.1:(\d{4,5}):\d{2,5}", compose_text)
    return int(m.group(1)) if m else 18000
backend_port = _extract_vaultwarden_port(text) if not has_caddy else 18000
vault_https_port = 18443 if has_caddy else 443

subprocess.run(["systemctl", "enable", "--now", "docker"], check=True, capture_output=True, text=True, timeout=60)

def _compose_cmd():
    if subprocess.run(["docker", "compose", "version"], capture_output=True, text=True, timeout=15).returncode == 0:
        return ["docker", "compose"]
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    raise RuntimeError("未检测到可用的 Docker Compose")

def _inspect_containers():
    rows = []
    for cname in required_containers:
        proc = subprocess.run(
            ["docker", "inspect", "--format",
             "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
             cname],
            capture_output=True, text=True, timeout=10,
        )
        if proc.returncode != 0:
            rows.append({"name": cname, "state": "missing", "health": "none", "ok": False})
        else:
            parts = (proc.stdout.strip() or "unknown|none").split("|", 1)
            st = parts[0].strip()
            hl = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "none"
            rows.append({"name": cname, "state": st, "health": hl, "ok": st == "running" and hl != "unhealthy"})
    return rows

containers = _inspect_containers()
started_now = False
if not all(c["ok"] for c in containers):
    ccmd = _compose_cmd()
    subprocess.run([*ccmd, "-f", str(compose), "config", "-q"], check=True, capture_output=True, text=True, timeout=30)
    subprocess.run([*ccmd, "-f", str(compose), "up", "-d"], check=True, capture_output=True, text=True, timeout=180)
    started_now = True
    if has_caddy:
        for port in (18080, 18443):
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), 0.5):
                        break
                except OSError:
                    time.sleep(0.5)
            else:
                raise RuntimeError(f"Infra Caddy 127.0.0.1:{port} 启动超时")
    else:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            hconn = http.client.HTTPConnection("127.0.0.1", port=backend_port, timeout=2)
            try:
                hconn.request("GET", "/alive")
                hresp = hconn.getresponse()
                hresp.read(1024)
                if hresp.status == 200:
                    break
            except Exception:
                pass
            finally:
                hconn.close()
            time.sleep(0.5)
        else:
            raise RuntimeError(f"Infra Vaultwarden 127.0.0.1:{backend_port}/alive 启动超时")
    containers = _inspect_containers()
    if not all(c["ok"] for c in containers):
        raise RuntimeError("Infra 容器启动后未全部健康运行")

vault_https_ok = True if not vault_domain else False
last_err = None
if vault_domain:
    for _ in range(6):
        conn = http.client.HTTPSConnection(vault_domain, timeout=6)
        conn._create_connection = lambda _addr, *a: socket.create_connection(("127.0.0.1", vault_https_port), *a)
        try:
            conn.request("GET", "/alive", headers={"Host": vault_domain, "Accept": "application/json"})
            resp = conn.getresponse()
            body = resp.read(4096)
            if resp.status == 200:
                json.loads(body.decode("utf-8"))
                vault_https_ok = True
                break
            last_err = f"http_{resp.status}"
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        finally:
            conn.close()
        time.sleep(1)

def _discover_app_domains():
    conf_d = pathlib.Path("/etc/nginx/conf.d")
    found = []
    if conf_d.is_dir():
        for app_conf in sorted(conf_d.glob("apps-*.conf")):
            if not app_conf.is_file() or app_conf.is_symlink():
                continue
            txt = app_conf.read_text(encoding="utf-8", errors="replace")
            sm = re.search(r"\bserver_name\s+([^;]+);", txt)
            if sm:
                for tok in sm.group(1).split():
                    cand = tok.strip().lower().rstrip(".")
                    if "." in cand and cand not in found:
                        found.append(cand)
                        break
    return found

def _app_health_spec(app_dom):
    low = app_dom.lower()
    if low.startswith("notify.") or "ntfy" in low:
        return "/v1/health", True
    if low.startswith("stats.") or "goatcounter" in low:
        return "/status", False
    return "/", False

if vault_domain and not vault_https_ok:
    raise RuntimeError(f"目标机 Vault HTTPS /alive ({vault_domain}) 未就绪: {last_err}")

app_https_results = {}
for adom in list(dict.fromkeys([*_discover_app_domains(), *explicit_apps])):
    apath, expect_healthy = _app_health_spec(adom)
    a_ok = False
    a_err = None
    for _ in range(6):
        aconn = http.client.HTTPSConnection(adom, timeout=6)
        aconn._create_connection = lambda _addr, *a: socket.create_connection(("127.0.0.1", 443), *a)
        try:
            aconn.request("GET", apath, headers={"Host": adom, "Accept": "*/*"})
            aresp = aconn.getresponse()
            abody = aresp.read(4096)
            if expect_healthy:
                try:
                    aparsed = json.loads(abody.decode("utf-8"))
                except Exception:
                    aparsed = None
                if aresp.status == 200 and isinstance(aparsed, dict) and aparsed.get("healthy") is True:
                    a_ok = True
                    break
                a_err = f"http_{aresp.status}"
            elif apath == "/status":
                if aresp.status == 200:
                    a_ok = True
                    break
                a_err = f"http_{aresp.status}"
            elif aresp.status in (200, 302, 303):
                a_ok = True
                break
            else:
                a_err = f"http_{aresp.status}"
        except Exception as exc:
            a_err = f"{type(exc).__name__}: {exc}"
        finally:
            aconn.close()
        time.sleep(1)
    if not a_ok:
        raise RuntimeError(f"目标机应用 HTTPS ({adom}{apath}) 未就绪: {a_err}")
    app_https_results[adom] = {"path": apath, "ok": True}

backup_timer = {"present": False, "enabled": False, "active": False}
if pathlib.Path("/etc/systemd/system/infra-backup.timer").is_file():
    backup_timer["present"] = True
    subprocess.run(["systemctl", "enable", "--now", "infra-backup.timer"], check=True, capture_output=True, text=True, timeout=20)
    en = subprocess.run(["systemctl", "is-enabled", "infra-backup.timer"], capture_output=True, text=True, timeout=10).stdout.strip()
    ac = subprocess.run(["systemctl", "is-active", "infra-backup.timer"], capture_output=True, text=True, timeout=10).stdout.strip()
    if en != "enabled" or ac != "active":
        raise RuntimeError(f"infra-backup.timer 启用复验未通过: enabled={en} active={ac}")
    backup_timer.update(enabled=True, active=True)

print(json.dumps({
    "ok": True,
    "mode": infra_mode,
    "vault_domain": vault_domain,
    "vault_https_port": vault_https_port,
    "started_now": started_now,
    "containers": containers,
    "vault_https_ok": vault_https_ok,
    "app_https_results": app_https_results,
    "infra_backup_timer": backup_timer,
}, ensure_ascii=False))
"""

REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT = r"""
import json, subprocess, sys

stop_caddy = (sys.argv[1] == "1") if len(sys.argv) > 1 else True
subprocess.run(["systemctl", "disable", "--now", "infra-backup.timer"], capture_output=True, text=True, timeout=20)
bt_en = subprocess.run(["systemctl", "is-enabled", "infra-backup.timer"], capture_output=True, text=True, timeout=10).stdout.strip() or "disabled"
bt_ac = subprocess.run(["systemctl", "is-active", "infra-backup.timer"], capture_output=True, text=True, timeout=10).stdout.strip() or "inactive"
caddy_stopped = False
caddy_detail = "skipped"
if stop_caddy:
    probe = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}}", "infra-caddy"], capture_output=True, text=True, timeout=10)
    if probe.returncode != 0:
        caddy_detail = "not_present"
    else:
        res = subprocess.run(["docker", "stop", "infra-caddy"], capture_output=True, text=True, timeout=25)
        caddy_stopped = (res.returncode == 0)
        caddy_detail = "stopped" if caddy_stopped else (res.stderr.strip() or f"rc_{res.returncode}")[-160:]
print(json.dumps({
    "infra_backup_timer_disabled": (bt_en != "enabled" and bt_ac != "active"),
    "infra_backup_timer": {"is_enabled": bt_en, "is_active": bt_ac},
    "old_caddy_stop_requested": stop_caddy,
    "old_caddy_stopped": caddy_stopped,
    "old_caddy_detail": caddy_detail,
}, ensure_ascii=False))
"""

REMOTE_FINALIZE_MARKER_SCRIPT = r"""
import json, os, pathlib, sys, tempfile, time

action = sys.argv[1]
marker_path = pathlib.Path(sys.argv[2])
target_host = sys.argv[3]

if marker_path.is_symlink():
    raise ValueError("staged-website.json 不能是符号链接")
if not marker_path.exists():
    print(json.dumps({"present": False, "action": "noop"}, ensure_ascii=False))
    sys.exit(0)

if action == "remove":
    marker_path.unlink()
    print(json.dumps({"present": False, "action": "removed"}, ensure_ascii=False))
elif action == "mark":
    data = json.loads(marker_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("staged-website.json 内容无效")
    data["state"] = "certbot_activated"
    data["renewal"] = "active"
    data["certbot_activated_at"] = int(time.time())
    data["certbot_activated_host"] = target_host
    fd, tmp_name = tempfile.mkstemp(prefix=".staged-website.", suffix=".tmp", dir=str(marker_path.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, marker_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    print(json.dumps({"present": True, "action": "marked", "state": "certbot_activated"}, ensure_ascii=False))
else:
    raise ValueError("未知 staged-action: " + action)
"""


def validate_domain(raw_domain: str) -> str:
    if not isinstance(raw_domain, str):
        raise ValueError("域名必须为字符串")
    clean = raw_domain.strip().lower().rstrip(".")
    if not clean or len(clean) > 253 or not DOMAIN_RE.fullmatch(clean):
        raise ValueError(f"非法域名格式: {raw_domain!r}")
    return clean


def load_host(hosts_file: Path, host_id: str) -> dict:
    data = json.loads(Path(hosts_file).read_text(encoding="utf-8"))
    matches = [h for h in data.get("hosts", []) if isinstance(h, dict) and h.get("id") == host_id]
    if not host_id or len(matches) != 1:
        raise ValueError(f"在清单中未找到唯一主机记录: {host_id}")
    host = matches[0]
    if not host.get("host") or host.get("revocation") or host.get("retirement"):
        raise ValueError(f"主机缺少地址或处于退役状态: {host_id}")
    if not host.get("host_key_alias"):
        raise ValueError(f"主机 {host_id} 缺少固定 SSH 指纹 (host_key_alias)，拒绝执行")
    return host


def build_ssh_command(host: dict, known_hosts: Path) -> list[str]:
    if not host.get("host_key_alias"):
        raise ValueError("目标主机缺少固定 SSH 指纹 (host_key_alias)，拒绝连接")
    if not host.get("identity"):
        raise ValueError("目标主机缺少私钥路径 (identity)")
    cmd = [
        "ssh", "-T",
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
    return cmd


def _default_ssh_run(
    host: dict,
    known_hosts: Path,
    remote_cmd: str,
    *,
    stdin_text: str | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    cmd = build_ssh_command(host, known_hosts) + [remote_cmd]
    return subprocess.run(cmd, input=stdin_text, text=True, capture_output=True, timeout=timeout)


def _query_doh_records(resolver: str, domain: str, qtype: str, timeout: int = 8) -> dict:
    if resolver == "authoritative_dnspod":
        proc = subprocess.run(
            ["dig", "+noall", "+comments", "+answer", "+time=5", "+tries=1",
             "@bartender.dnspod.net", domain, qtype],
            text=True, capture_output=True, timeout=timeout,
        )
        status = re.search(r"\bstatus: (NOERROR|NXDOMAIN),", proc.stdout)
        auth = re.search(r";; flags:[^;]*\baa\b", proc.stdout)
        if proc.returncode != 0 or not status or not auth:
            return {"ok": False, "ips": [], "error": "no_authoritative_answer"}
        if qtype == "A":
            raw = re.findall(r"^\S+\s+\d+\s+IN\s+A\s+([0-9.]+)\s*$", proc.stdout, re.M)
            ips = sorted({str(ipaddress.IPv4Address(a)) for a in raw})
        else:
            raw = re.findall(r"^\S+\s+\d+\s+IN\s+AAAA\s+([0-9a-fA-F:]+)\s*$", proc.stdout, re.M)
            ips = sorted({str(ipaddress.IPv6Address(a)) for a in raw})
        return {"ok": True, "ips": ips, "error": None}

    tmpl = DOH_ENDPOINTS.get(resolver)
    if not tmpl:
        raise ValueError(f"不支持的解析器: {resolver}")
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


def verify_dns_convergence(
    domains: Sequence[str],
    expected_ipv4: str,
    *,
    expected_ipv6: str | None = None,
    old_source_ip: str | None = None,
    resolvers: Sequence[str] = DEFAULT_RESOLVERS,
    dns_query: Callable[[str, str, str], dict] | None = None,
) -> dict:
    """Verify every domain uniquely resolves to target IP across all specified resolvers."""
    if not domains:
        raise ValueError("至少需要指定一个域名")
    if not resolvers:
        raise ValueError("至少需要指定一个 DNS 解析器")
    norm_v4 = str(ipaddress.IPv4Address(expected_ipv4.strip()))
    norm_v6 = str(ipaddress.IPv6Address(expected_ipv6.strip())) if expected_ipv6 else None
    norm_old = str(ipaddress.ip_address(old_source_ip.strip())) if old_source_ip else None
    query_fn = dns_query or _query_doh_records

    per_domain: dict[str, dict] = {}
    errors: list[str] = []

    for raw_domain in domains:
        domain = validate_domain(raw_domain)
        resolver_results: dict[str, dict] = {}
        observed_sets: list[tuple[tuple[str, ...], tuple[str, ...]]] = []

        for resolver in resolvers:
            try:
                res_a = query_fn(resolver, domain, "A")
                res_aaaa = query_fn(resolver, domain, "AAAA")
            except Exception as exc:
                resolver_results[resolver] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                errors.append(f"{domain}@{resolver}:query_failed")
                continue

            if not res_a.get("ok") or not res_aaaa.get("ok"):
                err = res_a.get("error") or res_aaaa.get("error") or "dns_query_failed"
                resolver_results[resolver] = {"ok": False, "a": res_a.get("ips", []), "aaaa": res_aaaa.get("ips", []), "error": err}
                errors.append(f"{domain}@{resolver}:{err}")
                continue

            a_ips = sorted(str(ipaddress.IPv4Address(ip)) for ip in res_a.get("ips", []))
            aaaa_ips = sorted(str(ipaddress.IPv6Address(ip)) for ip in res_aaaa.get("ips", []))
            observed_sets.append((tuple(a_ips), tuple(aaaa_ips)))

            expected_a = [norm_v4]
            expected_aaaa = [norm_v6] if norm_v6 else []
            item_errors: list[str] = []
            if norm_old and (norm_old in a_ips or norm_old in aaaa_ips):
                item_errors.append("old_primary_ip_present")
            if a_ips != expected_a:
                item_errors.append(f"a_mismatch:{a_ips}!={expected_a}")
            if aaaa_ips != expected_aaaa:
                item_errors.append(f"aaaa_mismatch:{aaaa_ips}!={expected_aaaa}")

            ok_item = len(item_errors) == 0
            resolver_results[resolver] = {
                "ok": ok_item,
                "a": a_ips,
                "aaaa": aaaa_ips,
                "errors": item_errors,
            }
            if not ok_item:
                errors.extend(f"{domain}@{resolver}:{e}" for e in item_errors)

        consistent = len(set(observed_sets)) == 1 and len(observed_sets) == len(resolvers)
        if not consistent and len(observed_sets) > 1:
            errors.append(f"{domain}:resolver_disagreement")

        domain_ok = consistent and all(r.get("ok") is True for r in resolver_results.values())
        per_domain[domain] = {
            "ok": domain_ok,
            "consistent": consistent,
            "resolvers": resolver_results,
        }

    return {
        "ok": all(d["ok"] for d in per_domain.values()) and not errors,
        "expected_ipv4": norm_v4,
        "expected_ipv6": norm_v6,
        "domains": per_domain,
        "errors": errors,
    }


def activate_certbot_for_primary(
    target: dict,
    *,
    domains: Sequence[str] = ("example.com",),
    vault_domain: str | None = None,
    app_domains: Sequence[str] = (),
    stop_old_caddy: bool = True,
    known_hosts: Path = DEFAULT_KNOWN_HOSTS,
    expected_ipv6: str | None = None,
    old_source: dict | None = None,
    resolvers: Sequence[str] = DEFAULT_RESOLVERS,
    dry_run: bool = False,
    staged_action: str = "remove",
    dns_query: Callable[[str, str, str], dict] | None = None,
    ssh_runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict:
    """Execute the 6-step fail-closed certbot.timer + optional Caddy/infra activation workflow."""
    if staged_action not in ("remove", "mark"):
        raise ValueError("staged_action 必须为 remove 或 mark")
    if old_source is not None:
        if old_source.get("id") == target.get("id") or old_source.get("host") == target.get("host"):
            raise ValueError("旧主与新主不能为同一台服务器")

    runner = ssh_runner or _default_ssh_run
    clean_domains = tuple(validate_domain(d) for d in domains)
    clean_vault = validate_domain(vault_domain) if vault_domain else None
    clean_apps = tuple(validate_domain(d) for d in app_domains)
    primary_domain = clean_domains[0]
    clean_target_host = str(ipaddress.ip_address(str(target["host"]).strip()))

    check_domains = tuple(dict.fromkeys((*clean_domains, *((clean_vault,) if clean_vault else ()), *clean_apps)))

    # Step 1: Multi-resolver DNS convergence check
    dns_report = verify_dns_convergence(
        check_domains,
        clean_target_host,
        expected_ipv6=expected_ipv6,
        old_source_ip=old_source["host"] if old_source else None,
        resolvers=resolvers,
        dns_query=dns_query,
    )
    if not dns_report["ok"]:
        return {
            "ok": False,
            "stage": "dns_convergence_blocked",
            "dry_run": dry_run,
            "target": {"id": target.get("id"), "host": clean_target_host},
            "dns": dns_report,
            "error": "DNS 尚未在全部解析器中唯一收敛至新主，拒绝激活 certbot.timer",
        }

    # Step 2: Target health & staged-website.json check via pinned SSH
    health_argv = ["python3", "-B", "-", primary_domain, STAGED_MARKER_PATH]
    if clean_vault or clean_apps:
        health_argv.append(clean_vault or "")
    if clean_apps:
        health_argv.append(",".join(clean_apps))
    try:
        health_proc = runner(
            target,
            known_hosts,
            shlex.join(health_argv),
            stdin_text=REMOTE_HEALTH_SCRIPT,
            timeout=25,
        )
    except Exception as exc:
        return {
            "ok": False,
            "stage": "target_ssh_error",
            "dry_run": dry_run,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "error": f"新主健康检查 SSH 异常: {type(exc).__name__}: {exc}",
        }

    if health_proc.returncode != 0:
        return {
            "ok": False,
            "stage": "target_health_failed",
            "dry_run": dry_run,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "error": f"新主健康检查失败 (rc={health_proc.returncode}): {(health_proc.stderr or health_proc.stdout)[-300:]}",
        }

    try:
        health = json.loads(health_proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "stage": "target_health_parse_error",
            "dry_run": dry_run,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "error": f"新主健康检查输出非合法 JSON: {exc}",
        }

    marker_info = health.get("staged_marker") or {}
    marker_infra = marker_info.get("infra") if isinstance(marker_info.get("infra"), dict) else {}
    effective_vault = clean_vault
    if not effective_vault and marker_infra.get("vault_domain"):
        effective_vault = validate_domain(str(marker_infra["vault_domain"]))
        if effective_vault not in dns_report["domains"]:
            vault_dns = verify_dns_convergence(
                (effective_vault,),
                clean_target_host,
                expected_ipv6=expected_ipv6,
                old_source_ip=old_source["host"] if old_source else None,
                resolvers=resolvers,
                dns_query=dns_query,
            )
            dns_report["domains"].update(vault_dns["domains"])
            dns_report["errors"].extend(vault_dns["errors"])
            dns_report["ok"] = dns_report["ok"] and vault_dns["ok"]
            if not vault_dns["ok"]:
                return {
                    "ok": False,
                    "stage": "dns_convergence_blocked",
                    "dry_run": dry_run,
                    "target": {"id": target.get("id"), "host": clean_target_host},
                    "dns": dns_report,
                    "target_health": health,
                    "error": f"密码库域名 {effective_vault} 尚未在全部解析器中唯一收敛至新主，拒绝激活",
                }

    if not health.get("services_active") or not health.get("https_ok") or marker_info.get("error"):
        return {
            "ok": False,
            "stage": "target_unhealthy",
            "dry_run": dry_run,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "target_health": health,
            "error": "新主核心服务（nginx/vps-web/vps-xray）、本地 HTTPS 443 或 staged 标记未通过健康复验，拒绝激活",
        }

    if marker_info.get("present") and marker_info.get("target_host") and marker_info["target_host"] != target["host"]:
        return {
            "ok": False,
            "stage": "staged_marker_mismatch",
            "dry_run": dry_run,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "target_health": health,
            "error": "staged-website.json 记录的目标地址与所选新主不一致，拒绝继续",
        }

    health_infra = health.get("infra") if isinstance(health.get("infra"), dict) else None
    discovered_apps = [
        validate_domain(str(d))
        for d in ((health_infra or {}).get("app_domains") or ())
        if isinstance(d, str) and d.strip()
    ]
    extra_app_dns = [d for d in discovered_apps if d not in dns_report["domains"]]
    if extra_app_dns:
        apps_dns = verify_dns_convergence(
            extra_app_dns,
            clean_target_host,
            expected_ipv6=expected_ipv6,
            old_source_ip=old_source["host"] if old_source else None,
            resolvers=resolvers,
            dns_query=dns_query,
        )
        dns_report["domains"].update(apps_dns["domains"])
        dns_report["errors"].extend(apps_dns["errors"])
        dns_report["ok"] = dns_report["ok"] and apps_dns["ok"]
        if not apps_dns["ok"]:
            return {
                "ok": False,
                "stage": "dns_convergence_blocked",
                "dry_run": dry_run,
                "target": {"id": target.get("id"), "host": clean_target_host},
                "dns": dns_report,
                "target_health": health,
                "error": f"应用子域名 {', '.join(extra_app_dns)} 尚未在全部解析器中唯一收敛至新主，拒绝激活",
            }
    infra_deferred = bool(marker_infra.get("deferred"))
    needs_infra_gate = bool(effective_vault or discovered_apps or clean_apps)
    if needs_infra_gate:
        if not health_infra or not health_infra.get("compose_present"):
            return {
                "ok": False,
                "stage": "target_unhealthy",
                "dry_run": dry_run,
                "target": {"id": target.get("id"), "host": target.get("host")},
                "dns": dns_report,
                "target_health": health,
                "error": "新主缺少 /opt/infra/docker-compose.yml，无法联动激活基础设施与应用定时器",
            }
        vault_fail = bool(effective_vault and not health_infra.get("vault_https_ok"))
        apps_fail = bool(
            health_infra.get("apps_https_ok") is False
            or ((clean_apps or discovered_apps) and health_infra.get("apps_https_ok") is not True)
        )
        if not infra_deferred and (not health_infra.get("infra_active") or vault_fail or apps_fail):
            label = effective_vault or ", ".join(clean_apps or discovered_apps)
            return {
                "ok": False,
                "stage": "target_unhealthy",
                "dry_run": dry_run,
                "target": {"id": target.get("id"), "host": target.get("host")},
                "dns": dns_report,
                "target_health": health,
                "error": f"新主基础设施容器（含 {label} 及应用子域，宿主机 Nginx 8443 或 Caddy 18443）本地 HTTPS 验活未就绪，拒绝激活",
            }

    # Step 3: Dry-run short circuit (zero remote mutations)
    if dry_run:
        planned = [
            f"target({target['host']}): systemctl enable --now certbot.timer && verify is-enabled/is-active",
        ]
        if effective_vault:
            if infra_deferred:
                planned.append(
                    f"target({target['host']}): docker compose up -d (/opt/infra) && verify {effective_vault} /alive && enable infra-backup.timer"
                )
            else:
                planned.append(
                    f"target({target['host']}): verify infra containers & {effective_vault} /alive && systemctl enable --now infra-backup.timer"
                )
        if old_source is not None:
            planned.append(f"old_source({old_source['host']}): systemctl disable --now certbot.timer (best-effort)")
            if effective_vault:
                extra_old = " && docker stop infra-caddy" if stop_old_caddy else ""
                planned.append(
                    f"old_source({old_source['host']}): systemctl disable --now infra-backup.timer{extra_old} (best-effort)"
                )
        if marker_info.get("present"):
            planned.append(f"target({target['host']}): finalize {STAGED_MARKER_PATH} ({staged_action})")
        return {
            "ok": True,
            "stage": "dry_run_ready",
            "dry_run": True,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "target_health": health,
            **({"vault_domain": effective_vault} if effective_vault else {}),
            "planned_actions": planned,
        }

    # Step 4: Enable and verify certbot.timer strictly on target primary
    try:
        enable_proc = runner(
            target,
            known_hosts,
            "systemctl enable --now certbot.timer && systemctl is-enabled certbot.timer && systemctl is-active certbot.timer",
            timeout=30,
        )
    except Exception as exc:
        return {
            "ok": False,
            "stage": "target_activate_ssh_error",
            "dry_run": False,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "target_health": health,
            "error": f"启用新主 certbot.timer 时 SSH 异常: {type(exc).__name__}: {exc}",
        }

    out_lines = [line.strip() for line in (enable_proc.stdout or "").splitlines() if line.strip()]
    if enable_proc.returncode != 0 or len(out_lines) < 2 or out_lines[-2:] != ["enabled", "active"]:
        return {
            "ok": False,
            "stage": "target_activate_failed",
            "dry_run": False,
            "target": {"id": target.get("id"), "host": target.get("host")},
            "dns": dns_report,
            "target_health": health,
            "error": f"新主 certbot.timer 启用或复验未通过: stdout={out_lines[-3:]} stderr={(enable_proc.stderr or '')[-200:]}",
        }

    target_activation = {"enabled": True, "active": True, "verified": True}

    infra_activation: dict | None = None
    if needs_infra_gate:
        infra_act_argv = ["python3", "-B", "-", effective_vault or ""]
        if clean_apps:
            infra_act_argv.append(",".join(clean_apps))
        try:
            infra_proc = runner(
                target,
                known_hosts,
                shlex.join(infra_act_argv),
                stdin_text=REMOTE_INFRA_ACTIVATE_SCRIPT,
                timeout=220,
            )
        except Exception as exc:
            return {
                "ok": False,
                "stage": "target_infra_activate_ssh_error",
                "dry_run": False,
                "target": {"id": target.get("id"), "host": target.get("host")},
                "dns": dns_report,
                "target_health": health,
                "certbot_activation": target_activation,
                "error": f"激活新主 Caddy/Vaultwarden 与 infra-backup.timer 时 SSH 异常: {type(exc).__name__}: {exc}",
            }
        if infra_proc.returncode != 0:
            return {
                "ok": False,
                "stage": "target_infra_activate_failed",
                "dry_run": False,
                "target": {"id": target.get("id"), "host": target.get("host")},
                "dns": dns_report,
                "target_health": health,
                "certbot_activation": target_activation,
                "error": f"新主基础设施激活或复验失败: {(infra_proc.stderr or infra_proc.stdout)[-300:]}",
            }
        try:
            infra_activation = json.loads(infra_proc.stdout)
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "stage": "target_infra_activate_parse_error",
                "dry_run": False,
                "target": {"id": target.get("id"), "host": target.get("host")},
                "dns": dns_report,
                "target_health": health,
                "certbot_activation": target_activation,
                "error": f"新主基础设施激活输出非合法 JSON: {exc}",
            }
        if not infra_activation.get("ok"):
            return {
                "ok": False,
                "stage": "target_infra_activate_failed",
                "dry_run": False,
                "target": {"id": target.get("id"), "host": target.get("host")},
                "dns": dns_report,
                "target_health": health,
                "certbot_activation": target_activation,
                "infra_activation": infra_activation,
                "error": "新主基础设施激活未返回 ok",
            }

    # Step 5: Optional old-source deactivation (unreachable warns, never blocks/rolls back target)
    warnings: list[str] = []
    old_source_report: dict | None = None
    if old_source is not None:
        try:
            old_proc = runner(
                old_source,
                known_hosts,
                "systemctl disable --now certbot.timer >/dev/null 2>&1 || true; "
                "echo EN=$(systemctl is-enabled certbot.timer 2>/dev/null || echo disabled); "
                "echo AC=$(systemctl is-active certbot.timer 2>/dev/null || echo inactive)",
                timeout=20,
            )
            if old_proc.returncode != 0:
                warnings.append("old_source_unreachable")
                old_source_report = {
                    "id": old_source.get("id"),
                    "host": old_source.get("host"),
                    "status": "old_source_unreachable",
                    "disabled": False,
                    "detail": (old_proc.stderr or old_proc.stdout or f"rc={old_proc.returncode}")[-200:],
                    "manual_followup": "旧主当前不可达；恢复上线后请第一时间执行 systemctl disable --now certbot.timer"
                    + (" infra-backup.timer && docker stop infra-caddy" if effective_vault else ""),
                }
            else:
                kv = {}
                for line in (old_proc.stdout or "").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        kv[k.strip()] = v.strip()
                en_state = kv.get("EN", "")
                ac_state = kv.get("AC", "")
                disabled_ok = (en_state != "enabled" and ac_state != "active")
                if not disabled_ok:
                    warnings.append("old_source_disable_unconfirmed")
                old_source_report = {
                    "id": old_source.get("id"),
                    "host": old_source.get("host"),
                    "status": "disabled" if disabled_ok else "disable_unconfirmed",
                    "disabled": disabled_ok,
                    "is_enabled": en_state,
                    "is_active": ac_state,
                }
                if effective_vault:
                    try:
                        old_infra_proc = runner(
                            old_source,
                            known_hosts,
                            shlex.join(["python3", "-B", "-", "1" if stop_old_caddy else "0"]),
                            stdin_text=REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT,
                            timeout=30,
                        )
                        if old_infra_proc.returncode == 0:
                            old_infra = json.loads(old_infra_proc.stdout)
                            old_source_report["infra"] = old_infra
                            if not old_infra.get("infra_backup_timer_disabled"):
                                warnings.append("old_source_infra_backup_disable_unconfirmed")
                            if stop_old_caddy and old_infra.get("old_caddy_detail") != "not_present" and not old_infra.get("old_caddy_stopped"):
                                warnings.append("old_source_caddy_stop_unconfirmed")
                        else:
                            warnings.append("old_source_infra_deactivate_failed")
                            old_source_report["infra"] = {
                                "error": (old_infra_proc.stderr or old_infra_proc.stdout or f"rc={old_infra_proc.returncode}")[-200:]
                            }
                    except Exception as exc:
                        warnings.append("old_source_infra_deactivate_failed")
                        old_source_report["infra"] = {"error": f"{type(exc).__name__}: {exc}"}
        except Exception as exc:
            warnings.append("old_source_unreachable")
            old_source_report = {
                "id": old_source.get("id"),
                "host": old_source.get("host"),
                "status": "old_source_unreachable",
                "disabled": False,
                "detail": f"{type(exc).__name__}: {exc}",
                "manual_followup": "旧主当前不可达；恢复上线后请第一时间执行 systemctl disable --now certbot.timer"
                + (" infra-backup.timer && docker stop infra-caddy" if effective_vault else ""),
            }

    # Step 6: Finalize staged-website.json
    staged_result: dict = {"present": False, "action": "noop"}
    if marker_info.get("present"):
        try:
            fin_proc = runner(
                target,
                known_hosts,
                shlex.join(["python3", "-B", "-", staged_action, STAGED_MARKER_PATH, clean_target_host]),
                stdin_text=REMOTE_FINALIZE_MARKER_SCRIPT,
                timeout=20,
            )
            if fin_proc.returncode == 0:
                staged_result = json.loads(fin_proc.stdout)
            else:
                warnings.append("staged_marker_finalize_failed")
                staged_result = {
                    "present": True,
                    "action": "failed",
                    "error": (fin_proc.stderr or fin_proc.stdout)[-200:],
                }
        except Exception as exc:
            warnings.append("staged_marker_finalize_failed")
            staged_result = {"present": True, "action": "failed", "error": f"{type(exc).__name__}: {exc}"}

    return {
        "ok": True,
        "stage": "completed",
        "dry_run": False,
        "completed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": {"id": target.get("id"), "host": target.get("host")},
        "dns": dns_report,
        "target_health": health,
        "certbot_activation": target_activation,
        **({"infra_activation": infra_activation} if infra_activation is not None else {}),
        "old_source": old_source_report,
        "staged_marker": staged_result,
        "warnings": warnings,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DNS 切流后仅在新主安全激活 certbot.timer 及 Caddy/infra 的一键命令")
    parser.add_argument("--target", required=True, help="新主站主机 ID")
    parser.add_argument("--old-source", default=None, help="可选：旧主站主机 ID（可达时联动停用其 certbot.timer / infra 定时任务）")
    parser.add_argument("--domain", action="append", default=None, help="需要验证收敛的域名（可多次指定，例如 example.com；留空时读取 site.json / VPS_CONTROL_ORIGIN）")
    parser.add_argument("--vault-domain", default=None, help="可选：联动校验并激活的密码库域名（留空时自动读取 staged-website.json）")
    parser.add_argument("--app-domain", action="append", default=None, help="可选：需额外核验收敛与 HTTPS 的应用子域名（可多次指定，如 notify.example.com）")
    parser.add_argument("--keep-old-caddy", action="store_true", help="停用旧主时仅停用定时器，不停止旧主 infra-caddy 容器")
    parser.add_argument("--expected-ipv6", default=None, help="可选：若域名存在预期 AAAA 记录时指定")
    parser.add_argument("--resolver", action="append", default=None,
                        choices=["google", "cloudflare", "authoritative_dnspod"],
                        help="指定 DNS 解析器（可多次指定，默认 google + cloudflare）")
    parser.add_argument("--hosts-file", type=Path, default=DEFAULT_HOSTS)
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    parser.add_argument("--staged-action", choices=["remove", "mark"], default="remove",
                        help="激活后对 /etc/vps-control/staged-website.json 的处理方式（默认 remove）")
    parser.add_argument("--dry-run", action="store_true", help="仅执行只读校验并打印计划动作，不修改任何远端状态")
    args = parser.parse_args(argv)

    try:
        target = load_host(args.hosts_file, args.target)
        old_source = load_host(args.hosts_file, args.old_source) if args.old_source else None
        if args.domain:
            domains = tuple(args.domain)
        else:
            import runtime_env
            inferred_dom = runtime_env.site_domain(data_dir=LOCAL_DIR)
            if not inferred_dom:
                raise ValueError("必须通过 --domain 指定主域名，或先在本地配置 site.json / VPS_CONTROL_ORIGIN")
            domains = (inferred_dom,)
        resolvers = tuple(args.resolver) if args.resolver else DEFAULT_RESOLVERS
        result = activate_certbot_for_primary(
            target,
            domains=domains,
            vault_domain=args.vault_domain,
            app_domains=tuple(args.app_domain or ()),
            stop_old_caddy=not args.keep_old_caddy,
            known_hosts=args.known_hosts,
            expected_ipv6=args.expected_ipv6,
            old_source=old_source,
            resolvers=resolvers,
            dry_run=args.dry_run,
            staged_action=args.staged_action,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
