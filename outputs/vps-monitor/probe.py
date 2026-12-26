#!/usr/bin/env python3
"""External multi-path probe for DNS, HTTPS/TLS, SSH 22, and optional VLESS proxy exit."""
import argparse
import datetime as dt
import fcntl
import inspect
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_LOG = LOCAL_DIR / "probe-history.jsonl"

TARGET_IP = os.environ.get("VPS_PROBE_IPV4", "")
TARGET_IPV6 = os.environ.get("VPS_PROBE_IPV6", "")
WEB_HOST = os.environ.get("VPS_PROBE_WEB_HOST", "example.com")
NODE_HOST = os.environ.get("VPS_PROBE_NODE_HOST", f"node.{WEB_HOST}")
V6_HOST = os.environ.get("VPS_PROBE_V6_HOST", f"v6.{WEB_HOST}")
SSH_PORT = 22
CERT_WARN_DAYS = 21
DEFAULT_VAULT_CERT_WARN_DAYS = 14
OUTAGE_THRESHOLD = 3
MAX_ROUND_GAP = 300
FAKE_IP_RANGE = ipaddress.IPv4Network("198.18.0.0/15")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")
CST = dt.timezone(dt.timedelta(hours=8))


def validate_domain(raw_domain: str) -> str:
    if not isinstance(raw_domain, str):
        raise ValueError("域名必须为字符串")
    clean = raw_domain.strip().lower().rstrip(".")
    if not clean or len(clean) > 253 or not DOMAIN_RE.fullmatch(clean):
        raise ValueError(f"非法域名格式: {raw_domain!r}")
    return clean


def now_cst_iso() -> str:
    return dt.datetime.now(CST).isoformat(timespec="seconds")


def resolve_target(
    target_ip: str | None = None,
    target_ipv6: str | None = None,
    *,
    web_host: str | None = None,
    node_host: str | None = None,
    v6_host: str | None = None,
    hosts_file: Path | None = None,
    host_id: str | None = None,
    require_ipv6: bool = False,
) -> dict:
    """Resolve probe targets dynamically from CLI args, env vars, or an explicit hosts file."""
    ip4 = (target_ip if target_ip is not None else (os.environ.get("VPS_PROBE_IPV4") or TARGET_IP)).strip()
    ip6 = (target_ipv6 if target_ipv6 is not None else (os.environ.get("VPS_PROBE_IPV6") or TARGET_IPV6)).strip()
    site_json_domain = ""
    if hosts_file is not None and not web_host and not (os.environ.get("VPS_PROBE_WEB_HOST") or "").strip():
        site_json_path = Path(hosts_file).parent / "site.json"
        if site_json_path.is_file() and not site_json_path.is_symlink():
            try:
                raw_site = json.loads(site_json_path.read_text(encoding="utf-8"))
                if isinstance(raw_site, dict) and isinstance(raw_site.get("domain"), str):
                    cand_dom = raw_site["domain"].strip().lower().rstrip(".")
                    if cand_dom and DOMAIN_RE.fullmatch(cand_dom):
                        site_json_domain = cand_dom
            except (OSError, ValueError):
                site_json_domain = ""
    effective_web = (web_host or os.environ.get("VPS_PROBE_WEB_HOST") or site_json_domain).strip()
    w_host = (effective_web or WEB_HOST).strip()
    n_host = (node_host or os.environ.get("VPS_PROBE_NODE_HOST") or (f"node.{w_host}" if effective_web else NODE_HOST)).strip()
    v_host = (v6_host or os.environ.get("VPS_PROBE_V6_HOST") or (f"v6.{w_host}" if effective_web else V6_HOST)).strip()

    if hosts_file is not None and Path(hosts_file).is_file():
        data = json.loads(Path(hosts_file).read_text(encoding="utf-8"))
        rows = [h for h in data.get("hosts", []) if isinstance(h, dict) and not h.get("revocation") and not h.get("retirement")]
        chosen = None
        if host_id:
            chosen = next((h for h in rows if h.get("id") == host_id), None)
            if chosen is None:
                raise ValueError(f"在清单中未找到现役主机: {host_id}")
        elif len(rows) == 1:
            chosen = rows[0]
        elif rows:
            chosen = next((h for h in rows if h.get("local") is True), None)
        if chosen:
            if not ip4 and isinstance(chosen.get("host"), str):
                ip4 = chosen["host"].strip()
            if not ip6 and isinstance(chosen.get("public_ipv6"), str):
                ip6 = chosen["public_ipv6"].strip()

    if not ip4:
        raise ValueError("缺少目标 IPv4 地址，请通过 --target-ip、VPS_PROBE_IPV4 或 --hosts-file 指定")
    try:
        ip4 = str(ipaddress.IPv4Address(ip4))
    except ValueError as exc:
        raise ValueError(f"目标 IPv4 地址无效: {ip4}") from exc

    if ip6:
        try:
            ip6 = str(ipaddress.IPv6Address(ip6))
        except ValueError as exc:
            raise ValueError(f"目标 IPv6 地址无效: {ip6}") from exc
    elif require_ipv6:
        raise ValueError("启用 --with-ipv6 时缺少目标 IPv6 地址，请通过 --target-ipv6 或 VPS_PROBE_IPV6 指定")

    return {
        "target_ip": ip4,
        "target_ipv6": ip6,
        "web_host": w_host,
        "node_host": n_host,
        "v6_host": v_host,
    }


def _expected_exit_set(app_mod, node: dict, expected_ip: str, expected_ipv6: str = "") -> set[str]:
    client_export = getattr(app_mod, "client_export", None) if app_mod is not None else None
    seeds = [ip for ip in (expected_ip, expected_ipv6) if ip]
    fn = getattr(client_export, "expected_exit_ips", None) if client_export is not None else None
    if inspect.isfunction(fn):
        return set(fn(node, seeds))
    exits = set()
    for raw in (*seeds, (node or {}).get("public_ipv4"), (node or {}).get("public_ipv6")):
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            addr = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        exits.add(str(addr))
    return exits


def _exit_matches(app_mod, exit_ip: str, expected_exits: set[str]) -> bool:
    client_export = getattr(app_mod, "client_export", None) if app_mod is not None else None
    fn = getattr(client_export, "exit_ip_matches", None) if client_export is not None else None
    if inspect.isfunction(fn):
        return bool(fn(exit_ip, expected_exits))
    try:
        actual = ipaddress.ip_address(str(exit_ip).strip())
    except ValueError:
        return False
    if isinstance(actual, ipaddress.IPv6Address) and actual.ipv4_mapped:
        actual = actual.ipv4_mapped
    return str(actual) in expected_exits


def check_dns(expected_ip: str | None = None, *, hosts: tuple[str, ...] | None = None) -> dict:
    """Verify A records match expected_ip AND AAAA records are absent on primary hosts."""
    target_ip = str(ipaddress.IPv4Address((expected_ip if expected_ip is not None else TARGET_IP).strip()))
    check_hosts = hosts or (WEB_HOST, NODE_HOST)
    doh_urls = {
        "google": "https://dns.google/resolve?name={host}&type={qtype}",
        "cloudflare": "https://cloudflare-dns.com/dns-query?name={host}&type={qtype}",
    }
    details = {}
    aaaa_checks = []
    for host in check_hosts:
        host_res = {}
        for provider, tmpl in doh_urls.items():
            entry: dict = {}
            try:
                req_a = urllib.request.Request(tmpl.format(host=host, qtype="A"), headers={"Accept": "application/dns-json"})
                with urllib.request.urlopen(req_a, timeout=8) as resp:
                    data_a = json.loads(resp.read(65536))
                if data_a.get("Status") not in (0, 3) or data_a.get("TC"):
                    host_res[provider] = {"ok": None, "error": "dns_response_incomplete"}
                    continue
                ips = sorted({str(ipaddress.IPv4Address(a["data"])) for a in data_a.get("Answer", [])
                              if a.get("type") == 1})
                a_ok = data_a["Status"] == 0 and ips == [target_ip]
                entry["ips"] = ips
                if not a_ok:
                    entry.update(ok=False, error="a_mismatch")
                    host_res[provider] = entry
                    continue
                req_aaaa = urllib.request.Request(tmpl.format(host=host, qtype="AAAA"), headers={"Accept": "application/dns-json"})
                with urllib.request.urlopen(req_aaaa, timeout=8) as resp:
                    data_aaaa = json.loads(resp.read(65536))
                if data_aaaa.get("Status") not in (0, 3) or data_aaaa.get("TC"):
                    entry.update(ok=None, aaaa_absent=None, error="aaaa_response_incomplete")
                    host_res[provider] = entry
                    continue
                aaaa_ips = sorted({str(ipaddress.IPv6Address(a["data"])) for a in data_aaaa.get("Answer", [])
                                   if a.get("type") == 28})
                aaaa_absent = len(aaaa_ips) == 0
                entry["aaaa_ips"] = aaaa_ips
                entry["aaaa_absent"] = aaaa_absent
                entry["ok"] = a_ok and aaaa_absent
                if not aaaa_absent:
                    entry["error"] = "unexpected_aaaa"
                host_res[provider] = entry
            except Exception as exc:
                host_res[provider] = {"ok": None, "error": type(exc).__name__}
        try:
            dig_a = subprocess.run(
                ["dig", "+noall", "+comments", "+answer", "+time=5", "+tries=1",
                 "@bartender.dnspod.net", host, "A"],
                text=True, capture_output=True, timeout=8,
            )
            status_a = re.search(r"\bstatus: (NOERROR|NXDOMAIN),", dig_a.stdout)
            auth_a = re.search(r";; flags:[^;]*\baa\b", dig_a.stdout)
            if dig_a.returncode or not status_a or not auth_a:
                host_res["authoritative_dnspod"] = {"ok": None, "error": "no_authoritative_answer"}
            else:
                addresses = re.findall(r"^\S+\s+\d+\s+IN\s+A\s+([0-9.]+)\s*$", dig_a.stdout, re.M)
                ips = sorted({str(ipaddress.IPv4Address(address)) for address in addresses})
                a_ok = status_a[1] == "NOERROR" and ips == [target_ip]
                dig_aaaa = subprocess.run(
                    ["dig", "+noall", "+comments", "+answer", "+time=5", "+tries=1",
                     "@bartender.dnspod.net", host, "AAAA"],
                    text=True, capture_output=True, timeout=8,
                )
                status_aaaa = re.search(r"\bstatus: (NOERROR|NXDOMAIN),", dig_aaaa.stdout)
                auth_aaaa = re.search(r";; flags:[^;]*\baa\b", dig_aaaa.stdout)
                if dig_aaaa.returncode or not status_aaaa or not auth_aaaa:
                    host_res["authoritative_dnspod"] = {"ok": False if not a_ok else None, "ips": ips, "aaaa_absent": None, "error": "no_authoritative_aaaa_answer"}
                else:
                    aaaa_raw = re.findall(r"^\S+\s+\d+\s+IN\s+AAAA\s+([0-9a-fA-F:]+)\s*$", dig_aaaa.stdout, re.M)
                    aaaa_ips = sorted({str(ipaddress.IPv6Address(a)) for a in aaaa_raw})
                    aaaa_absent = len(aaaa_ips) == 0
                    auth_entry = {"ok": a_ok and aaaa_absent, "ips": ips, "aaaa_ips": aaaa_ips, "aaaa_absent": aaaa_absent}
                    if not aaaa_absent:
                        auth_entry["error"] = "unexpected_aaaa"
                    host_res["authoritative_dnspod"] = auth_entry
        except FileNotFoundError:
            host_res["authoritative_dnspod"] = {"ok": None, "skipped": "dig not installed"}
        except Exception as exc:
            host_res["authoritative_dnspod"] = {"ok": None, "error": type(exc).__name__}
        details[host] = host_res
        aaaa_vals = [r.get("aaaa_absent") for r in host_res.values() if "aaaa_absent" in r]
        aaaa_checks.append(aaaa_vals)
    checks = [[r["ok"] for r in results.values()] for results in details.values()]
    ok = False if any(False in group for group in checks) else (True if all(True in group for group in checks) else None)
    aaaa_absent_ok = (
        False if any(False in g for g in aaaa_checks)
        else (True if aaaa_checks and all(True in g for g in aaaa_checks) else None)
    )
    return {"ok": ok, "expected_ip": target_ip, "aaaa_absent_ok": aaaa_absent_ok, "hosts": details}


def connection_failure(exc: Exception) -> bool | None:
    # Local routing, permissions and resource errors cannot establish a remote outage.
    return False if isinstance(exc, (TimeoutError, ConnectionRefusedError)) else None


def check_https(host: str | None = None, ip: str | None = None) -> dict:
    """Connect directly to ip:443 with TLS SNI host and check /, /panel/login, and certificate expiry."""
    host = host if host is not None else WEB_HOST
    ip = str(ipaddress.IPv4Address((ip if ip is not None else TARGET_IP).strip()))
    started = time.monotonic()
    reachable = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=8) as sock:
            reachable = True
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                not_after_raw = cert["notAfter"]
                not_after = dt.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=dt.timezone.utc
                )
                days_left = round((not_after - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400, 1)
    except Exception as exc:
        return {
            "ok": False,
            "tls_ok": False,
            "reachable": True if reachable else connection_failure(exc),
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "error": type(exc).__name__,
        }

    pages = {}
    for path in ("/", "/panel/login"):
        p_start = time.monotonic()
        code = 0
        try:
            r = subprocess.run(
                ["curl", "-q", "--silent", "--noproxy", "*", "--max-time", "12",
                 "--resolve", f"{host}:443:{ip}", "-o", "/dev/null", "-w", "%{http_code}",
                 f"https://{host}{path}"],
                text=True, capture_output=True, timeout=15,
            )
            code = int(r.stdout.strip()) if r.stdout.strip().isdigit() else 0
            if r.returncode == 0:
                ok, error = code == 200, None
            else:
                ok = False if r.returncode in (7, 28, 35, 52, 56, 60) else None
                error = f"curl_exit_{r.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            ok, error = None, type(exc).__name__
        pages[path] = {
            "ok": ok,
            "http_code": code,
            "elapsed_ms": round((time.monotonic() - p_start) * 1000),
            **({"error": error} if error else {}),
        }

    outcomes = [page["ok"] for page in pages.values()]
    return {
        "ok": False if False in outcomes else (True if all(outcomes) else None),
        "reachable": True,
        "tls_ok": True,
        "tls_version": tls_version,
        "cert_not_after_utc": not_after.isoformat(),
        "cert_days_left": days_left,
        "cert_renew_warning": days_left < CERT_WARN_DAYS,
        "pages": pages,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def check_vault(
    vault_host: str,
    ip: str | None = None,
    *,
    cert_warn_days: float = DEFAULT_VAULT_CERT_WARN_DAYS,
) -> dict:
    """Verify Vaultwarden/Caddy DNS (A only, no AAAA), TLS cert expiry, and https://<host>/alive JSON."""
    host = validate_domain(vault_host)
    target_ip = str(ipaddress.IPv4Address((ip if ip is not None else TARGET_IP).strip()))
    if isinstance(cert_warn_days, bool) or not isinstance(cert_warn_days, (int, float)) or cert_warn_days <= 0:
        raise ValueError("--cert-warn-days 必须 > 0")
    started = time.monotonic()

    dns_res = check_dns(target_ip, hosts=(host,))

    reachable = None
    tls_ok = False
    tls_version = None
    not_after_iso = None
    days_left = None
    cert_expiring = False
    tls_error = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target_ip, 443), timeout=8) as sock:
            reachable = True
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                not_after_raw = cert["notAfter"]
                not_after = dt.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=dt.timezone.utc
                )
                days_left = round((not_after - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400, 1)
                not_after_iso = not_after.isoformat()
                cert_expiring = days_left <= float(cert_warn_days)
                tls_ok = True
    except Exception as exc:
        reachable = True if reachable else connection_failure(exc)
        tls_error = type(exc).__name__

    alive: dict
    if not tls_ok:
        alive = {"ok": False, "http_code": 0, "json_ok": False, "error": tls_error or "tls_failed"}
    else:
        p_start = time.monotonic()
        code = 0
        json_ok = False
        error = None
        try:
            r = subprocess.run(
                ["curl", "-q", "--silent", "--noproxy", "*", "--max-time", "12",
                 "--resolve", f"{host}:443:{target_ip}", "-w", "\n%{http_code}",
                 f"https://{host}/alive"],
                text=True, capture_output=True, timeout=15,
            )
            if r.returncode == 0:
                raw_out = r.stdout or ""
                if "\n" in raw_out:
                    body_text, code_str = raw_out.rsplit("\n", 1)
                else:
                    body_text, code_str = "", raw_out
                code = int(code_str.strip()) if code_str.strip().isdigit() else 0
                if code == 200:
                    try:
                        json.loads(body_text.strip())
                        json_ok = True
                    except (ValueError, json.JSONDecodeError):
                        json_ok = False
                        error = "invalid_json"
                else:
                    error = f"http_{code}"
                ok_alive = (code == 200 and json_ok)
            else:
                ok_alive = False if r.returncode in (7, 28, 35, 52, 56, 60) else None
                error = f"curl_exit_{r.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            ok_alive = None
            error = type(exc).__name__
        alive = {
            "ok": ok_alive,
            "http_code": code,
            "json_ok": json_ok,
            "elapsed_ms": round((time.monotonic() - p_start) * 1000),
            **({"error": error} if error else {}),
        }

    checks = [dns_res.get("ok"), tls_ok, alive.get("ok")]
    overall_ok = False if False in checks else (True if all(c is True for c in checks) else None)
    return {
        "ok": overall_ok,
        "host": host,
        "reachable": reachable,
        "dns": dns_res,
        "tls_ok": tls_ok,
        **({"tls_version": tls_version} if tls_version else {}),
        **({"cert_not_after_utc": not_after_iso} if not_after_iso else {}),
        **({"cert_days_left": days_left} if days_left is not None else {}),
        "cert_warn_days": float(cert_warn_days),
        "cert_expiring": cert_expiring,
        **({"tls_error": tls_error} if tls_error else {}),
        "alive": alive,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


NTFY_TOPIC_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
APP_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,127}$")


def parse_app_endpoint_spec(raw_spec: str) -> tuple[str, str]:
    """Parse 'notify.example.com/v1/health' or 'stats.example.com' into (domain, path)."""
    if not isinstance(raw_spec, str) or not raw_spec.strip():
        raise ValueError(f"非法应用探活目标: {raw_spec!r}")
    cleaned = raw_spec.strip()
    for pfx in ("https://", "http://"):
        if cleaned.lower().startswith(pfx):
            cleaned = cleaned[len(pfx):]
    if "/" in cleaned:
        host_part, path_part = cleaned.split("/", 1)
        path = "/" + path_part.lstrip("/")
    else:
        host_part = cleaned
        low = host_part.lower()
        if low.startswith("notify.") or "ntfy" in low:
            path = "/v1/health"
        elif low.startswith("stats.") or "goatcounter" in low:
            path = "/status"
        else:
            path = "/"
    host = validate_domain(host_part)
    if ".." in path or not APP_PATH_RE.fullmatch(path):
        raise ValueError(f"非法应用探活路径: {path!r}")
    return host, path


def check_app_endpoint(
    app_spec: str,
    ip: str | None = None,
    *,
    cert_warn_days: float = DEFAULT_VAULT_CERT_WARN_DAYS,
) -> dict:
    """Verify a hosted app subdomain: DNS (A only, no AAAA), TLS cert expiry, and HTTPS health path."""
    host, path = parse_app_endpoint_spec(app_spec)
    target_ip = str(ipaddress.IPv4Address((ip if ip is not None else TARGET_IP).strip()))
    if isinstance(cert_warn_days, bool) or not isinstance(cert_warn_days, (int, float)) or cert_warn_days <= 0:
        raise ValueError("--cert-warn-days 必须 > 0")
    started = time.monotonic()

    dns_res = check_dns(target_ip, hosts=(host,))

    reachable = None
    tls_ok = False
    tls_version = None
    not_after_iso = None
    days_left = None
    cert_expiring = False
    tls_error = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target_ip, 443), timeout=8) as sock:
            reachable = True
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                not_after_raw = cert["notAfter"]
                not_after = dt.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=dt.timezone.utc
                )
                days_left = round((not_after - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400, 1)
                not_after_iso = not_after.isoformat()
                cert_expiring = days_left <= float(cert_warn_days)
                tls_ok = True
    except Exception as exc:
        reachable = True if reachable else connection_failure(exc)
        tls_error = type(exc).__name__

    expect_ntfy_json = (path == "/v1/health")
    health: dict
    if not tls_ok:
        health = {"ok": False, "path": path, "http_code": 0, "error": tls_error or "tls_failed"}
    else:
        p_start = time.monotonic()
        code = 0
        error = None
        ok_http = False
        try:
            r = subprocess.run(
                ["curl", "-q", "--silent", "--noproxy", "*", "--max-time", "12",
                 "--resolve", f"{host}:443:{target_ip}", "-w", "\n%{http_code}",
                 f"https://{host}{path}"],
                text=True, capture_output=True, timeout=15,
            )
            if r.returncode == 0:
                raw_out = r.stdout or ""
                if "\n" in raw_out:
                    body_text, code_str = raw_out.rsplit("\n", 1)
                else:
                    body_text, code_str = "", raw_out
                code = int(code_str.strip()) if code_str.strip().isdigit() else 0
                if expect_ntfy_json:
                    if code == 200:
                        try:
                            payload = json.loads(body_text.strip())
                            ok_http = isinstance(payload, dict) and payload.get("healthy") is True
                            if not ok_http:
                                error = "not_healthy"
                        except (ValueError, json.JSONDecodeError):
                            ok_http = False
                            error = "invalid_json"
                    else:
                        error = f"http_{code}"
                elif path == "/status":
                    ok_http = (code == 200)
                    if not ok_http:
                        error = f"http_{code}"
                else:
                    ok_http = code in (200, 302, 303)
                    if not ok_http:
                        error = f"http_{code}"
            else:
                ok_http = False if r.returncode in (7, 28, 35, 52, 56, 60) else None
                error = f"curl_exit_{r.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            ok_http = None
            error = type(exc).__name__
        health = {
            "ok": ok_http,
            "path": path,
            "http_code": code,
            "elapsed_ms": round((time.monotonic() - p_start) * 1000),
            **({"error": error} if error else {}),
        }

    checks = [dns_res.get("ok"), tls_ok, health.get("ok")]
    overall_ok = False if False in checks else (True if all(c is True for c in checks) else None)
    return {
        "ok": overall_ok,
        "host": host,
        "path": path,
        "reachable": reachable,
        "dns": dns_res,
        "tls_ok": tls_ok,
        **({"tls_version": tls_version} if tls_version else {}),
        **({"cert_not_after_utc": not_after_iso} if not_after_iso else {}),
        **({"cert_days_left": days_left} if days_left is not None else {}),
        "cert_warn_days": float(cert_warn_days),
        "cert_expiring": cert_expiring,
        **({"tls_error": tls_error} if tls_error else {}),
        "health": health,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def _validate_ntfy_config(ntfy_url: str | None, ntfy_topic: str | None) -> tuple[str, str] | None:
    url = (ntfy_url or "").strip().rstrip("/")
    topic = (ntfy_topic or "").strip().strip("/")
    if not url and not topic:
        return None
    if not url or not topic:
        raise ValueError("启用 ntfy 告警推送时必须同时提供 ntfy_url 与 ntfy_topic")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("ntfy_url 禁止在 URL 中内嵌用户名或密码，请使用 --ntfy-token / VPS_PROBE_NTFY_TOKEN")
    if parsed.query or parsed.fragment:
        raise ValueError("ntfy_url 禁止包含查询参数或锚点")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("ntfy_url 缺少合法主机名")
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http" and host in ("127.0.0.1", "localhost") and parsed.port is not None:
        pass
    else:
        raise ValueError("ntfy_url 必须使用 https:// 协议（仅回环测试允许 http://127.0.0.1:<port> 或 http://localhost:<port>）")
    if not NTFY_TOPIC_RE.fullmatch(topic):
        raise ValueError(f"非法 ntfy_topic 格式: {topic!r}")
    return url, topic


def send_ntfy_alert(
    ntfy_url: str,
    ntfy_topic: str,
    *,
    title: str,
    message: str,
    priority: str = "default",
    tags: str = "",
    ntfy_token: str | None = None,
    timeout: int = 10,
) -> dict:
    """Push a concise Chinese alert via self-hosted ntfy (Bearer auth supported; never leaks token)."""
    validated = _validate_ntfy_config(ntfy_url, ntfy_topic)
    assert validated is not None
    base_url, topic = validated
    endpoint = f"{base_url}/{topic}"
    headers = {
        "Content-Type": "text/plain; charset=utf-8",
        "X-Title": title.encode("utf-8").decode("latin-1", "ignore") if all(ord(c) < 128 for c in title) else "VPS Alert",
        "X-Priority": priority,
    }
    if tags:
        headers["X-Tags"] = tags
    token = (ntfy_token or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body_text = f"{title}\n{message}".strip()
    req = urllib.request.Request(endpoint, data=body_text.encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            resp.read(1024)
        return {"sent": 200 <= status < 300, "http_code": status, "topic": topic}
    except Exception as exc:
        return {"sent": False, "topic": topic, "error": type(exc).__name__}


def _diag_is_healthy(diag: dict | None) -> bool:
    if not isinstance(diag, dict):
        return True
    if diag.get("cert_expiring") is True:
        return False
    code = str(diag.get("code") or "")
    return code in ("all_healthy", "ok_local_dns_fakeip")


def maybe_notify_ntfy(
    report: dict,
    previous_state: dict | None,
    *,
    ntfy_url: str | None = None,
    ntfy_topic: str | None = None,
    ntfy_token: str | None = None,
) -> dict | None:
    """Send ntfy alert on fault/recovery state transitions; silent no-op when unconfigured."""
    cfg = _validate_ntfy_config(ntfy_url, ntfy_topic)
    if cfg is None:
        return None
    base_url, topic = cfg
    diag = report.get("diagnosis") or {}
    cur_code = str(diag.get("code") or "unknown")
    cur_healthy = _diag_is_healthy(diag)
    prev_diag = (previous_state or {}).get("diagnosis") if isinstance(previous_state, dict) else None
    prev_code = str(prev_diag.get("code") or "") if isinstance(prev_diag, dict) else ""
    prev_healthy = _diag_is_healthy(prev_diag) if isinstance(prev_diag, dict) else True

    if cur_healthy:
        if prev_diag is not None and not prev_healthy:
            return send_ntfy_alert(
                base_url,
                topic,
                title="VPS 监控已恢复",
                message=f"[{report.get('checked_at_cst', '')}] 状态恢复正常（前态：{prev_code}）。{diag.get('summary', '')}",
                priority="default",
                tags="white_check_mark",
                ntfy_token=ntfy_token,
            )
        return {"sent": False, "skipped": "steady_healthy", "topic": topic}

    if prev_diag is not None and not prev_healthy and prev_code == cur_code:
        return {"sent": False, "skipped": "duplicate_fault", "topic": topic}

    priority = "urgent" if cur_code == "vps_unreachable" else "high"
    tags = "rotating_light" if cur_code == "vps_unreachable" else "warning"
    return send_ntfy_alert(
        base_url,
        topic,
        title=f"VPS 监控告警：{cur_code}",
        message=f"[{report.get('checked_at_cst', '')}] {diag.get('summary', '')}",
        priority=priority,
        tags=tags,
        ntfy_token=ntfy_token,
    )


def check_ssh(ip: str | None = None, port: int = SSH_PORT) -> dict:
    """Check TCP reachability and SSH-2.0 banner without attempting authentication."""
    ip = str(ipaddress.IPv4Address((ip if ip is not None else TARGET_IP).strip()))
    started = time.monotonic()
    reachable = None
    try:
        with socket.create_connection((ip, port), timeout=6) as sock:
            reachable = True
            deadline = time.monotonic() + 5
            received = b""
            while len(received) < 1024 and (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                piece = sock.recv(128)
                if not piece:
                    break
                received += piece
                if any(line.startswith(b"SSH-2.0-") and len(line.strip()) > 8
                       for line in received.split(b"\n")[:-1]):
                    return {"ok": True, "reachable": True,
                            "elapsed_ms": round((time.monotonic() - started) * 1000)}
            return {"ok": False, "reachable": True, "error": "no_ssh_banner",
                    "elapsed_ms": round((time.monotonic() - started) * 1000)}
    except Exception as exc:
        return {
            "ok": False,
            "reachable": True if reachable else connection_failure(exc),
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "error": type(exc).__name__,
        }


def check_ipv6_dns(host: str | None = None, expected_ipv6: str | None = None) -> dict:
    """The node needs exactly the expected AAAA and no public IPv4 fallback."""
    host = host if host is not None else V6_HOST
    norm_expected = str(ipaddress.IPv6Address((expected_ipv6 if expected_ipv6 is not None else TARGET_IPV6).strip()))
    doh_urls = {
        "google": f"https://dns.google/resolve?name={host}&type=",
        "cloudflare": f"https://cloudflare-dns.com/dns-query?name={host}&type=",
    }
    res = {}
    for provider, url in doh_urls.items():
        item = res[provider] = {"ok": True}
        for kind, number, field, expected in (("AAAA", 28, "ips", [norm_expected]), ("A", 1, "ipv4", [])):
            try:
                req = urllib.request.Request(url + kind, headers={"Accept": "application/dns-json"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    data = json.loads(resp.read(65536))
                if data.get("Status") not in (0, 3) or data.get("TC"):
                    item.update(ok=None, error="dns_response_incomplete")
                    break
                ips = sorted({str(ipaddress.ip_address(a["data"])) for a in data.get("Answer", [])
                              if a.get("type") == number})
                item[field] = ips
                if data["Status"] != 0 or ips != expected:
                    item["ok"] = False
                    break
            except Exception as exc:
                item.update(ok=None, error=type(exc).__name__)
                break
    vals = [r["ok"] for r in res.values()]
    ok = False if False in vals else (True if True in vals else None)
    return {"ok": ok, "host": host, "expected_ipv6": norm_expected, "providers": res}


def check_https_ipv6(host: str | None = None, ipv6: str | None = None) -> dict:
    """Connect to the IPv6 literal but select the website, not REALITY, by SNI."""
    host = host if host is not None else WEB_HOST
    ipv6 = str(ipaddress.IPv6Address((ipv6 if ipv6 is not None else TARGET_IPV6).strip()))
    started = time.monotonic()
    result = {"sni": host, "reachable": None, "tls_ok": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ipv6, 443), timeout=8) as sock:
            result.update(reachable=True, tcp_ms=round((time.monotonic() - started) * 1000))
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result.update(ok=True, tls_ok=True, tls_version=ssock.version())
    except OSError as exc:
        if result["reachable"]:
            result.update(ok=False, tls_ok=False)
        else:
            result["ok"] = result["reachable"] = connection_failure(exc)
        result["error"] = type(exc).__name__
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result


def _proxy_path(app, node, endpoint, expected_exits):
    try:
        trace = app.probe(dict(node, endpoint=endpoint))
        exit_ip = str(ipaddress.ip_address(trace["exit_ip"]))
        matches = _exit_matches(app, exit_ip, expected_exits)
        return {"ok": matches, "trace_received": True, "exit_matches": matches, "exit_ip": exit_ip,
                "elapsed_ms": int(trace["elapsed_ms"]), **({} if matches else {"error": "unexpected_exit"})}
    except Exception as exc:
        return {"ok": False, "trace_received": False, "exit_matches": None, "error": type(exc).__name__}


def _ipv6_proxy(app, node, expected_ip, ipv6_https, *, expected_ipv6: str | None = None, v6_host: str | None = None):
    # Never pass an unverified subscription endpoint to Xray or the local resolver.
    target_v6 = str(ipaddress.IPv6Address((expected_ipv6 if expected_ipv6 is not None else TARGET_IPV6).strip()))
    host_v6 = (v6_host if v6_host is not None else V6_HOST).strip().lower()
    endpoint = str(node.get("ipv6_endpoint") or "").strip().lower()
    if endpoint not in (host_v6, target_v6) or node.get("port") != 443:
        return {"ok": False, "endpoint_ok": False, "direct_ip_ok": None, "domain_ok": None,
                "error": "unexpected_ipv6_endpoint" if endpoint else "missing_ipv6_endpoint"}
    if ipv6_https.get("reachable") is not True:
        return {"ok": None, "endpoint_ok": True, "error": "ipv6_tcp_unavailable",
                "direct_ip_ok": None, "domain_ok": None}

    expected_exits = _expected_exit_set(app, node, expected_ip, target_v6)
    direct = _proxy_path(app, node, target_v6, expected_exits)
    try:
        rows = socket.getaddrinfo(host_v6, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        addresses = {ipaddress.ip_address(row[4][0]) for row in rows}
    except (OSError, ValueError):
        addresses = set()
    if addresses == {ipaddress.IPv6Address(target_v6)}:
        domain = _proxy_path(app, node, host_v6, expected_exits)
    else:
        # A synthetic or additional IPv4 reply would invalidate an IPv6-only comparison.
        v4 = (ip.ipv4_mapped if ip.version == 6 else ip for ip in addresses)
        fake = any(ip is not None and ip in FAKE_IP_RANGE for ip in v4)
        domain = {"ok": None, "error": "local_fake_ip" if fake else "local_aaaa_unverified"}
    return {"ok": direct["ok"] and domain["ok"], "endpoint_ok": True,
            "direct_ip_ok": direct["ok"], "domain_ok": domain["ok"],
            "paths": {"direct_ip_443": direct, "domain_node_443": domain}}


def check_proxy_via_local_xray(
    expected_ip: str | None = None,
    *,
    expected_ipv6: str | None = None,
    ipv6_https: dict | None = None,
    node_host: str | None = None,
    v6_host: str | None = None,
) -> dict:
    """Fetch live node state in memory via pinned SSH and test both direct-IP and domain REALITY paths."""
    target_ip = str(ipaddress.IPv4Address((expected_ip if expected_ip is not None else TARGET_IP).strip()))
    raw_v6 = (expected_ipv6 if expected_ipv6 is not None else TARGET_IPV6).strip()
    target_v6 = str(ipaddress.IPv6Address(raw_v6)) if raw_v6 else ""
    n_host = (node_host if node_host is not None else NODE_HOST).strip()
    sys.path.insert(0, str(CONTROL_DIR))
    try:
        import app

        rows = json.loads((app.DATA / "hosts.json").read_text())["hosts"]
        host = next((h for h in rows if h.get("host") == target_ip), None)
        if host is None or not host.get("host_key_alias"):
            return {"ok": None, "error": "missing_target_pin"}
        cmd = app.ssh_command(host)
        cmd[1:1] = ["-F", "/dev/null", "-o", "ClearAllForwardings=yes"]
        read_config = """
import json
from pathlib import Path
state = json.loads(Path('/etc/vps-control/state.json').read_text())
node = {k: state[k] for k in ('port', 'sni', 'public_key', 'short_id', 'version')}
node['ipv6_endpoint'] = state.get('ipv6_endpoint')
for extra in ('public_ipv4', 'public_ipv6'):
    if state.get(extra):
        node[extra] = state[extra]
node['users'] = [{'id': u['id'], 'enabled': True} for u in state['users'] if u['enabled']][:1]
print(json.dumps(node))
"""
        res = subprocess.run(cmd + ["python3 -B -c " + shlex.quote(read_config)],
                             capture_output=True, text=True, timeout=20)
        if res.returncode != 0:
            return {"ok": None, "error": f"ssh_exit_{res.returncode}"}
        node = json.loads(res.stdout)
        if not isinstance(node, dict):
            return {"ok": None, "error": "invalid_node_state"}
        if not any(user["enabled"] for user in node["users"]):
            return {"ok": None, "error": "no_enabled_user"}
        app.client_binary(node["version"])
    except Exception as exc:
        return {"ok": None, "error": type(exc).__name__}

    expected_exits = _expected_exit_set(app, node, target_ip, target_v6)
    # Test IP endpoint (isolates Xray REALITY from local fake-IP DNS) and domain endpoint separately.
    results = {
        "direct_ip_443": _proxy_path(app, node, target_ip, expected_exits),
        "domain_node_443": _proxy_path(app, node, n_host, expected_exits),
    }
    local_fake_ip = False
    if results["direct_ip_443"]["ok"] and not results["domain_node_443"]["ok"]:
        try:
            addresses = socket.getaddrinfo(n_host, 443, socket.AF_INET, socket.SOCK_STREAM)
            local_fake_ip = any(ipaddress.IPv4Address(row[4][0]) in FAKE_IP_RANGE for row in addresses)
        except OSError:
            pass
    report = {
        "ok": results["direct_ip_443"]["ok"] and results["domain_node_443"]["ok"],
        "direct_ip_ok": results["direct_ip_443"]["ok"],
        "domain_ok": results["domain_node_443"]["ok"],
        "local_fake_ip": local_fake_ip,
        "expected_exits": sorted(expected_exits),
        "paths": results,
    }
    if ipv6_https is not None:
        report["ipv6"] = _ipv6_proxy(app, node, target_ip, ipv6_https, expected_ipv6=target_v6, v6_host=v6_host)
    return report


def diagnose(
    dns: dict,
    https: dict,
    ssh: dict,
    proxy: dict | None = None,
    ipv6: dict | None = None,
    vault: dict | None = None,
    apps: list[dict] | None = None,
) -> dict:
    """Classify observable path failures; only confirmed TCP failures count toward recovery."""
    dns_ok, https_ok, tls_ok, ssh_ok = dns.get("ok"), https.get("ok"), https.get("tls_ok"), ssh.get("ok")
    direct_proxy_ok = None if proxy is None else proxy.get("direct_ip_ok")
    domain_proxy_ok = None if proxy is None else proxy.get("domain_ok")
    https_reachable, ssh_reachable = https.get("reachable"), ssh.get("reachable")
    dual_failure = (
        https_reachable is False and ssh_reachable is False and
        direct_proxy_ok is not True and domain_proxy_ok is not True and
        (ipv6 is None or ipv6["https"].get("reachable") is False)
    )

    if dual_failure:
        code = "vps_unreachable"
        summary = "本轮 TCP 443 与 SSH 22 均不可达，可能是整机或观测端到 VPS 的网络中断。"
    elif ssh_ok and not tls_ok and direct_proxy_ok is False and domain_proxy_ok is False:
        code = "nginx_443_down"
        summary = "网站 TLS 与两条节点路径同时失败，SSH 正常，优先检查共用的公网 443 入口。"
    elif ssh_ok and tls_ok and https_ok is False and direct_proxy_ok is not False:
        code = "web_backend_down"
        summary = "HTTPS 页面检查失败，TLS 与 SSH 正常。"
    elif ssh_ok and https_ok and direct_proxy_ok is False and domain_proxy_ok is False:
        code = "xray_down"
        summary = "两条节点路径都未验证到预期出口，网站 HTTPS 与 SSH 正常。"
    elif dns_ok is False and https_ok and ssh_ok:
        code = "dns_mismatch"
        summary = (
            "主域或主节点存在不应出现的 AAAA 记录，请清理主域/主节点 AAAA，直连 IP 的网站与 SSH 正常。"
            if dns.get("aaaa_absent_ok") is False
            else "公网 DNS 返回的 A 记录与预期不一致，直连 IP 的网站与 SSH 正常。"
        )
    elif dns_ok and https_ok and ssh_ok:
        if proxy is None or (direct_proxy_ok and domain_proxy_ok):
            code = "all_healthy"
            summary = "DNS、网站 HTTPS、TLS 与 SSH 正常。" if proxy is None else "DNS、HTTPS、SSH 和两条节点路径均正常。"
        elif direct_proxy_ok and domain_proxy_ok is False and proxy.get("local_fake_ip"):
            code = "ok_local_dns_fakeip"
            summary = "节点直连 IP 出口正确，域名路径失败，系统 DNS 返回了 Fake-IP 地址。"
        else:
            code = "partial_degradation"
            summary = "DNS、HTTPS 和 SSH 正常，节点路径存在失败或未完成。"
    else:
        code = "partial_degradation"
        summary = "部分探测项失败或未完成，请结合分项结果定位。"

    warnings = []
    if ipv6 is not None:
        summary = "IPv4 " + summary
        stages = {"节点 DNS（仅 AAAA）": ipv6["dns"]["ok"], "TCP 443": ipv6["https"].get("reachable"),
                  "网站 TLS": ipv6["https"].get("tls_ok")}
        if "proxy" in ipv6:
            tunnel = ipv6["proxy"]
            if tunnel.get("endpoint_ok") is False:
                stages["订阅入口核对"] = False
            elif "paths" in tunnel:
                for key, label in (("direct_ip_443", "字面地址"), ("domain_node_443", "域名")):
                    path = tunnel["paths"][key]
                    check = "的出口校验" if path.get("trace_received") else "的 REALITY 隧道请求"
                    stages[label + check] = path["ok"]
            else:
                stages["REALITY 隧道及出口"] = tunnel["ok"]
        issues = [label + ("失败" if ok is False else "未确认") for label, ok in stages.items() if ok is not True]
        if issues:
            detail = "IPv6 " + "、".join(issues) + "。"
            if code in ("all_healthy", "ok_local_dns_fakeip"):
                code = "partial_degradation"
            summary += detail
            warnings.append(detail)
        else:
            summary += ("IPv6 节点 DNS、TCP、网站 TLS 和两条 REALITY 隧道出口均已验证。"
                        if "proxy" in ipv6 else "IPv6 节点 DNS、TCP 和网站 TLS 已验证，未测试 REALITY 隧道。")
    cert_expiring = False
    if https.get("cert_renew_warning"):
        warnings.append(f"TLS 证书剩余 {https.get('cert_days_left')} 天，低于 {CERT_WARN_DAYS} 天阈值。")
    if vault is not None:
        v_host = vault.get("host") or "vault"
        v_ok = vault.get("ok")
        if v_ok is False:
            if code in ("all_healthy", "ok_local_dns_fakeip"):
                code = "vault_down"
            v_dns_ok = (vault.get("dns") or {}).get("ok")
            if v_dns_ok is False:
                detail = f"密码库 {v_host} DNS 异常（A 记录不匹配或存在 AAAA）。"
            elif not vault.get("tls_ok"):
                detail = f"密码库 {v_host} TLS 握手失败（请检查宿主机 Nginx 8443 或 Caddy 18443 与证书）。"
            else:
                detail = f"密码库 {v_host} /alive 探活失败（请检查宿主机 Nginx 8443 或 Caddy 18443 及 infra-vaultwarden）。"
            summary = f"{summary}{detail}"
            warnings.append(detail)
        elif v_ok is None:
            if code in ("all_healthy", "ok_local_dns_fakeip"):
                code = "partial_degradation"
            detail = f"密码库 {v_host} 状态未确认。"
            summary = f"{summary}{detail}"
            warnings.append(detail)
        if vault.get("cert_expiring") is True:
            cert_expiring = True
            days_left = vault.get("cert_days_left")
            warn_days = vault.get("cert_warn_days", DEFAULT_VAULT_CERT_WARN_DAYS)
            warn_msg = f"cert_expiring: {v_host} TLS 证书剩余 {days_left} 天，低于或等于 {warn_days} 天阈值。"
            warnings.append(warn_msg)
            if code == "all_healthy":
                code = "cert_expiring"
                summary = f"{summary}{warn_msg}"
    if apps:
        for app_item in apps:
            a_host = app_item.get("host") or "app"
            a_path = app_item.get("path") or "/"
            a_ok = app_item.get("ok")
            if a_ok is False:
                if code in ("all_healthy", "ok_local_dns_fakeip", "cert_expiring"):
                    code = "app_down"
                a_dns_ok = (app_item.get("dns") or {}).get("ok")
                if a_dns_ok is False:
                    detail = f"应用 {a_host} DNS 异常（A 记录不匹配或存在 AAAA）。"
                elif not app_item.get("tls_ok"):
                    detail = f"应用 {a_host} TLS 握手失败。"
                else:
                    detail = f"应用 {a_host}{a_path} 探活失败。"
                summary = f"{summary}{detail}"
                warnings.append(detail)
            elif a_ok is None:
                if code in ("all_healthy", "ok_local_dns_fakeip"):
                    code = "partial_degradation"
                detail = f"应用 {a_host} 状态未确认。"
                summary = f"{summary}{detail}"
                warnings.append(detail)
            if app_item.get("cert_expiring") is True:
                cert_expiring = True
                days_left = app_item.get("cert_days_left")
                warn_days = app_item.get("cert_warn_days", DEFAULT_VAULT_CERT_WARN_DAYS)
                warn_msg = f"cert_expiring: {a_host} TLS 证书剩余 {days_left} 天，低于或等于 {warn_days} 天阈值。"
                warnings.append(warn_msg)
                if code == "all_healthy":
                    code = "cert_expiring"
                    summary = f"{summary}{warn_msg}"
    result = {
        "code": code,
        "all_healthy": code == "all_healthy" and not cert_expiring,
        "summary": summary,
        "warnings": warnings,
        "dual_port_failure": dual_failure,
    }
    if vault is not None or apps:
        result["cert_expiring"] = cert_expiring
    return result


def outage_status(record: dict, previous: dict | None = None) -> dict:
    failures = 0
    if record["diagnosis"]["dual_port_failure"]:
        failures = 1
        if previous and isinstance(previous.get("outage"), dict):
            try:
                previous_time = dt.datetime.fromisoformat(previous["checked_at_cst"])
                current_time = dt.datetime.fromisoformat(record["checked_at_cst"])
                gap = (current_time - previous_time).total_seconds()
                count = previous["outage"]["consecutive_failures"]
                if 0 < gap <= MAX_ROUND_GAP and type(count) is int and count > 0:
                    failures = min(count + 1, OUTAGE_THRESHOLD)
            except (KeyError, TypeError, ValueError):
                pass
    return {"consecutive_failures": failures, "threshold": OUTAGE_THRESHOLD,
            "threshold_reached": failures == OUTAGE_THRESHOLD}


def atomic_write_json(path: Path, data: dict, *, mode: int = 0o600) -> None:
    """Persist a JSON state file atomically with fsync, 0600 permissions, and symlink protection."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"拒绝覆盖符号链接状态文件: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def append_jsonl(path: Path, record: dict, *, state_file: Path | None = None) -> None:
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"拒绝写入符号链接日志文件: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o600), "a+b") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            os.chmod(path, 0o600)
            end = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, end - 65536))
            tail = fh.read()
            lines = tail.splitlines()
            try:
                previous = json.loads(lines[-1]) if lines else None
            except ValueError:
                previous = None
            record["outage"] = outage_status(record, previous if isinstance(previous, dict) else None)
            if tail and not tail.endswith(b"\n"):
                fh.write(b"\n")
            fh.write((json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
            if state_file is not None:
                snapshot = {
                    "checked_at_cst": record.get("checked_at_cst"),
                    "target_ip": record.get("target_ip"),
                    **({"target_ipv6": record["target_ipv6"]} if record.get("target_ipv6") else {}),
                    "diagnosis": record.get("diagnosis"),
                    "outage": record.get("outage"),
                }
                atomic_write_json(state_file, snapshot)
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def main() -> int:
    parser = argparse.ArgumentParser(description="VPS 外部多路探测工具")
    parser.add_argument("--target-ip", default=None, help="目标 VPS 公网 IPv4（也可通过环境变量 VPS_PROBE_IPV4 指定）")
    parser.add_argument("--target-ipv6", default=None, help="目标 VPS 公网 IPv6（也可通过环境变量 VPS_PROBE_IPV6 指定）")
    parser.add_argument("--web-host", default=None, help="网站主域名，例如 example.com（也可通过 VPS_PROBE_WEB_HOST 指定）")
    parser.add_argument("--node-host", default=None, help="主节点域名，默认 node.<web-host>")
    parser.add_argument("--v6-host", default=None, help="独立 IPv6 入口域名，默认 v6.<web-host>")
    parser.add_argument("--vault-domain", default=None, help="可选：探活 Vaultwarden 域名（如 vault.example.com）")
    parser.add_argument("--app-endpoint", action="append", default=None,
                        help="可选：额外探活的托管应用端点（可多次指定，如 notify.example.com/v1/health、stats.example.com/status）")
    parser.add_argument("--cert-warn-days", type=float, default=DEFAULT_VAULT_CERT_WARN_DAYS,
                        help="密码库及托管应用 TLS 证书临期告警阈值（天），默认 14")
    parser.add_argument("--ntfy-url", default=None, help="可选：自托管 ntfy 服务地址（如 https://notify.example.com）")
    parser.add_argument("--ntfy-topic", default=None, help="可选：ntfy 告警主题名")
    parser.add_argument("--ntfy-token", default=None, help="可选：ntfy Bearer 访问令牌（建议通过环境变量 VPS_PROBE_NTFY_TOKEN 传入）")
    parser.add_argument("--hosts-file", type=Path, default=None, help="可选：显式指定主机清单 JSON 路径以解析目标 IP")
    parser.add_argument("--host-id", default=None, help="配合 --hosts-file 指定目标主机 ID")
    parser.add_argument("--with-proxy", action="store_true", help="附加本机 Xray 真实代理出口探测")
    parser.add_argument("--with-ipv6", action="store_true", help="检查独立节点 AAAA、IPv6 TCP 443 和网站 TLS，搭配 --with-proxy 检查 IPv6 隧道")
    parser.add_argument("--append-log", action="store_true", help="追加脱敏结果到 .local/probe-history.jsonl")
    parser.add_argument("--log-file", type=Path, default=DEFAULT_LOG)
    parser.add_argument("--state-file", type=Path, default=None, help="可选：原子保存最新探测状态摘要 JSON（0600）")
    args = parser.parse_args()

    cfg = resolve_target(
        args.target_ip,
        args.target_ipv6,
        web_host=args.web_host,
        node_host=args.node_host,
        v6_host=args.v6_host,
        hosts_file=args.hosts_file,
        host_id=args.host_id,
        require_ipv6=args.with_ipv6,
    )
    target_ip = cfg["target_ip"]
    target_ipv6 = cfg["target_ipv6"]
    web_host = cfg["web_host"]
    node_host = cfg["node_host"]
    v6_host = cfg["v6_host"]
    vault_host = validate_domain(args.vault_domain) if args.vault_domain else None
    raw_app_specs: list[str] = list(args.app_endpoint or [])
    if not raw_app_specs and os.environ.get("VPS_PROBE_APP_ENDPOINTS"):
        raw_app_specs = [x.strip() for x in os.environ["VPS_PROBE_APP_ENDPOINTS"].split(",") if x.strip()]
    app_specs = [f"{h}{p}" for h, p in (parse_app_endpoint_spec(s) for s in raw_app_specs)]

    ntfy_url = args.ntfy_url if args.ntfy_url is not None else os.environ.get("VPS_PROBE_NTFY_URL")
    ntfy_topic = args.ntfy_topic if args.ntfy_topic is not None else os.environ.get("VPS_PROBE_NTFY_TOPIC")
    ntfy_token = args.ntfy_token if args.ntfy_token is not None else os.environ.get("VPS_PROBE_NTFY_TOKEN")
    _validate_ntfy_config(ntfy_url, ntfy_topic)

    previous_state = None
    if args.state_file is not None and Path(args.state_file).is_file() and not Path(args.state_file).is_symlink():
        try:
            previous_state = json.loads(Path(args.state_file).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous_state = None
    elif args.state_file is None and args.append_log and Path(args.log_file).is_file() and not Path(args.log_file).is_symlink():
        try:
            with Path(args.log_file).open("rb") as lf:
                end = lf.seek(0, os.SEEK_END)
                lf.seek(max(0, end - 65536))
                tail_lines = lf.read().splitlines()
            for raw_line in reversed(tail_lines):
                if not raw_line.strip():
                    continue
                parsed_prev = json.loads(raw_line.decode("utf-8"))
                if isinstance(parsed_prev, dict):
                    previous_state = parsed_prev
                    break
        except (OSError, ValueError):
            previous_state = None

    with ThreadPoolExecutor(max_workers=max(7, 4 + len(app_specs))) as pool:
        dns = pool.submit(check_dns, target_ip, hosts=(web_host, node_host))
        https = pool.submit(check_https, web_host, target_ip)
        ssh = pool.submit(check_ssh, target_ip)
        vault_fut = (
            pool.submit(check_vault, vault_host, target_ip, cert_warn_days=args.cert_warn_days)
            if vault_host
            else None
        )
        app_futs = [
            pool.submit(check_app_endpoint, spec, target_ip, cert_warn_days=args.cert_warn_days)
            for spec in app_specs
        ]
        v6_dns = pool.submit(check_ipv6_dns, v6_host, target_ipv6) if args.with_ipv6 else None
        v6_site = check_https_ipv6(web_host, target_ipv6) if args.with_ipv6 else None
        proxy = (
            pool.submit(
                check_proxy_via_local_xray,
                target_ip,
                expected_ipv6=target_ipv6,
                ipv6_https=v6_site,
                node_host=node_host,
                v6_host=v6_host,
            )
            if args.with_proxy
            else None
        )
        dns_res, https_res, ssh_res = dns.result(), https.result(), ssh.result()
        vault_res = vault_fut.result() if vault_fut else None
        apps_res = [f.result() for f in app_futs] if app_futs else None
        proxy_res = proxy.result() if proxy else None
        v6_res = {"dns": v6_dns.result(), "https": v6_site} if args.with_ipv6 else None
    if v6_res is not None:
        if args.with_proxy:
            v6_res["proxy"] = proxy_res.pop("ipv6", {"ok": None, "error": proxy_res.get("error", "not_run")})
        checks = [result["ok"] for result in v6_res.values()]
        v6_res["ok"] = False if False in checks else (True if all(checks) else None)
    diag = diagnose(dns_res, https_res, ssh_res, proxy_res, v6_res, vault=vault_res, apps=apps_res)

    report = {
        "checked_at_cst": now_cst_iso(),
        "target_ip": target_ip,
        **({"target_ipv6": target_ipv6} if target_ipv6 else {}),
        "diagnosis": diag,
        "dns": dns_res,
        "https": https_res,
        "ssh": ssh_res,
    }
    if vault_res is not None:
        report["vault"] = vault_res
    if apps_res:
        report["apps"] = apps_res
    if proxy_res is not None:
        report["proxy"] = proxy_res
    if v6_res is not None:
        report["ipv6"] = v6_res

    notify_res = maybe_notify_ntfy(
        report,
        previous_state,
        ntfy_url=ntfy_url,
        ntfy_topic=ntfy_topic,
        ntfy_token=ntfy_token,
    )
    if notify_res is not None:
        report["ntfy_alert"] = notify_res

    if args.append_log:
        append_jsonl(args.log_file, report, state_file=args.state_file)
    else:
        report["outage"] = outage_status(report)
        if args.state_file is not None:
            atomic_write_json(args.state_file, {
                "checked_at_cst": report.get("checked_at_cst"),
                "target_ip": report.get("target_ip"),
                **({"target_ipv6": report["target_ipv6"]} if report.get("target_ipv6") else {}),
                "diagnosis": report.get("diagnosis"),
                "outage": report.get("outage"),
            })

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if diag["code"] in ("all_healthy", "ok_local_dns_fakeip") else 2


if __name__ == "__main__":
    sys.exit(main())
