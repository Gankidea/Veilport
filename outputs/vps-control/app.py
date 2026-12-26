#!/usr/bin/env python3
"""Local browser UI and SSH controller. Python 3.10+, OpenSSH, no pip dependencies."""
import base64
import hashlib
import hmac
import http.client
import importlib.util
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from statistics import median
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import alert_config
import audit_log
import client_export
import dnspod
import home_ui
import host_store
import measurements_store
import migration_ops
import panel_prefs
import remote
import retirement
import runtime_env
import terminal_session

from client_export import (
    DOMESTIC,
    client_config,
    client_name,
    proxy_trace,
    rate_mbps,
    shadowrocket_rules,
    share_uri,
    subscription_userinfo_header,
    transfer,
)
from host_store import (
    CITY_NAMES,
    COUNTRY_NAMES,
    SSHPasswordUnavailable,
    detect_host_region,
    extract_host_fingerprint,
    key_name_for,
    parse_vps_text,
    ssh_address,
    validate_host,
)
from runtime_env import (
    BASE,
    atomic_write_json,
    hosted_origin,
    is_hosted_mode,
    local_static_paths,
    require_local_mode,
)
from terminal_session import (
    TERMINAL,
    TERMINAL_LOCK,
    _terminal_cleanup,
    _terminal_process_alive,
    terminal_input,
    terminal_poll,
    terminal_stop,
)

DATA = Path(os.environ.get("VPS_CONTROL_DATA", str(BASE / ".local")))
TOKEN = secrets.token_urlsafe(32)
LOCK = threading.Lock()
PREFS_LOCK = threading.Lock()
_CTX = sys.modules[__name__]
MIGRATION_THREADS = migration_ops.MIGRATION_THREADS
STATUS_READONLY_CACHE_TTL_SEC = 10.0
_STATUS_READONLY_CACHE = runtime_env.TTLCache(default_ttl=STATUS_READONLY_CACHE_TTL_SEC, max_entries=64)


def invalidate_host_caches(host_id=None):
    """Invalidate short-TTL read-only status & subscription caches after mutations or forced refresh."""
    if host_id:
        _STATUS_READONLY_CACHE.invalidate_matching(
            lambda k: isinstance(k, tuple) and len(k) >= 2 and k[1] == host_id
        )
    else:
        _STATUS_READONLY_CACHE.clear()
    sub_mod = sys.modules.get("subscription_routes")
    if sub_mod is not None and hasattr(sub_mod, "invalidate_resolve_cache"):
        sub_mod.invalidate_resolve_cache()


def load_hosts():
    return host_store.load_hosts(_CTX)


def save_hosts(value):
    return host_store.save_hosts(_CTX, value)


def host_by_id(host_id):
    return host_store.host_by_id(_CTX, host_id)


def managed_key_path(host):
    return host_store.managed_key_path(_CTX, host)


def generate_host_key(address=None):
    return host_store.generate_host_key(_CTX, address)


def scan_host_fingerprint(host):
    return host_store.scan_host_fingerprint(_CTX, host)


def verify_host_fingerprint(host, expected):
    return host_store.verify_host_fingerprint(_CTX, host, expected)


def ssh_host_options(host):
    return host_store.ssh_host_options(_CTX, host)


def prepare_host(raw):
    return host_store.prepare_host(_CTX, raw)


def ssh_command(host):
    return host_store.ssh_command(_CTX, host)


def local_private_keys():
    return host_store.local_private_keys(_CTX)


def find_working_key(host):
    return host_store.find_working_key(_CTX, host)


def auto_locate_key(host, fingerprint):
    return host_store.auto_locate_key(_CTX, host, fingerprint)


def revoke_managed_key(host, identity):
    return host_store.revoke_managed_key(_CTX, host, identity)


def revoke_public_key(host, public_key):
    return host_store.revoke_public_key(_CTX, host, public_key)


def ssh_run(host, request):
    return host_store.ssh_run(_CTX, host, request)


def close_ssh_mux(host, *, force=True):
    return host_store.close_ssh_mux(_CTX, host, force=force)


_binary_lock = threading.Lock()


def client_binary(version):
    with _binary_lock:
        return client_export.client_binary(version, data_dir=DATA)


def proxy_client(node):
    return client_export.proxy_client(node, client_binary_fn=client_binary)


def probe(node, expected_exit=None):
    return client_export.probe(
        node,
        expected_exit=expected_exit,
        proxy_client_fn=proxy_client,
        proxy_trace_fn=proxy_trace,
    )


def probe_entries(node, expected_exit):
    """Compare published addresses from one vantage point and report partial failure."""
    rocket = client_export.numeric_node(node, data_dir=DATA)
    paths = {}
    for label, address in (("主入口", node["endpoint"]), ("IPv6 入口", node.get("ipv6_endpoint")),
                           ("主入口 IP", rocket["endpoint"]),
                           ("IPv6 入口 IP", rocket.get("ipv6_endpoint"))):
        if address:
            paths.setdefault(address, label)
    exits = client_export.expected_exit_ips(node, expected_exit)

    def check(address):
        result = {"label": paths[address], "address": address}
        try:
            trace = probe(dict(node, endpoint=address))
            matches = client_export.exit_ip_matches(trace["exit_ip"], exits)
            return {**trace, **result, "ok": matches, "exit_matches": matches}
        except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError):
            return dict(result, ok=False, exit_matches=False, error="代理请求未完成")

    with ThreadPoolExecutor(max_workers=len(paths)) as pool:
        results = list(pool.map(check, paths))
    return dict(results[0], expected_exit=expected_exit, paths=results, ok=all(r["ok"] for r in results))


def speed_measurement(host, stack="auto"):
    return client_export.speed_measurement(
        host,
        ssh_run_fn=ssh_run,
        data_dir=DATA,
        proxy_client_fn=proxy_client,
        proxy_trace_fn=proxy_trace,
        transfer_fn=transfer,
        stack=stack,
    )


def mihomo_profile(node, user, *, routing_prefs=None):
    rp = panel_prefs.load_prefs(DATA)["routing_prefs"] if routing_prefs is None else routing_prefs
    return client_export.mihomo_profile(node, user, base_dir=BASE, routing_prefs=rp)


def singbox_profile(node, user, *, routing_prefs=None):
    rp = panel_prefs.load_prefs(DATA)["routing_prefs"] if routing_prefs is None else routing_prefs
    return client_export.singbox_profile(node, user, base_dir=BASE, routing_prefs=rp)


def manage_prefs(body):
    op = body.get("op")
    prefs = panel_prefs.load_prefs(DATA)
    if op in (None, "", "get"):
        return prefs
    if op == "save_subscription_ui":
        prefs["subscription_ui"] = panel_prefs.validate_subscription_ui(body.get("subscription_ui"))
        saved = panel_prefs.save_prefs(DATA, prefs)
        invalidate_host_caches()
        return saved
    if op == "save_routing_prefs":
        prefs["routing_prefs"] = panel_prefs.validate_routing_prefs(body.get("routing_prefs"))
        saved = panel_prefs.save_prefs(DATA, prefs)
        invalidate_host_caches()
        return saved
    if op == "save_billing_plan":
        hid = panel_prefs.validate_host_id(body.get("host_id"))
        plan = panel_prefs.validate_billing_plan(body.get("billing_plan"))
        plans = dict(prefs.get("billing_plans") or {})
        if hid not in plans and len(plans) >= panel_prefs.MAX_BILLING_PLANS:
            raise ValueError(f"账单套餐最多保存 {panel_prefs.MAX_BILLING_PLANS} 条，请先清理无用套餐")
        plans[hid] = plan
        prefs["billing_plans"] = plans
        saved = panel_prefs.save_prefs(DATA, prefs)
        invalidate_host_caches(hid)
        return saved
    if op == "delete_billing_plan":
        hid = panel_prefs.validate_host_id(body.get("host_id"))
        plans = dict(prefs.get("billing_plans") or {})
        plans.pop(hid, None)
        prefs["billing_plans"] = plans
        saved = panel_prefs.save_prefs(DATA, prefs)
        invalidate_host_caches(hid)
        return saved
    if op == "save_sni_candidates":
        prefs["sni_candidates"] = panel_prefs.validate_sni_candidates(body.get("sni_candidates"))
        saved = panel_prefs.save_prefs(DATA, prefs)
        invalidate_host_caches()
        return saved
    raise ValueError("不支持的偏好设置操作")


def manage_home_ui(body):
    op = body.get("op")
    if op in (None, "", "get"):
        return home_ui.load_home_ui(DATA)
    if op == "save":
        return home_ui.save_home_ui(DATA, body.get("home_ui"))
    if op == "reset":
        return home_ui.reset_home_ui(DATA)
    raise ValueError("不支持的主页配置操作")


def manage_alerts(body):
    op = body.get("op")
    if op in (None, "", "get"):
        return alert_config.load_alert_config(DATA)
    if op == "save":
        return alert_config.save_alert_config(DATA, body.get("alert_config"))
    if op == "simulate":
        return alert_config.simulate_alert(DATA, body.get("scenario") or "node_down")
    raise ValueError("不支持的告警配置操作")


def enrollment_verifier(host, hosts):
    pin = host.get('host_key_alias')
    if not pin:
        return None
    return next((saved for saved in hosts if not saved.get('local') and saved.get('identity')
                 and saved.get('host_key_alias') == pin and saved['host'] == host['host']
                 and int(saved['port']) == int(host['port']) and saved['user'] == host['user']), None)


def registered_enrollment(host, hosts):
    saved = enrollment_verifier(host, hosts)
    if (saved and not saved.get('revocation') and not saved.get('retirement')
            and managed_key_path(saved) == managed_key_path(host) and managed_key_path(host)):
        return saved['id']
    return None


def _resolve_active_site_id(hosts, sites):
    site_set = set(sites)
    site_hosts = [h for h in hosts if h["id"] in site_set]
    active_ips = set()
    domain = runtime_env.site_domain(data_dir=DATA)
    cfg = None if is_hosted_mode() else dnspod.load_config(DATA)
    if cfg:
        domain = domain or (cfg.get("domain") or "")
        if domain:
            try:
                listed = dnspod.list_records(
                    cfg["secret_id"], cfg["secret_key"],
                    domain=domain, subdomains=("@",),
                    endpoint=cfg.get("endpoint", dnspod.DEFAULT_ENDPOINT),
                )
                for rec in listed.get("records", []):
                    if rec.get("subdomain") == "@":
                        active_ips.update(rec.get("addresses") or [])
            except (OSError, RuntimeError, ValueError):
                pass
    if not active_ips and domain:
        try:
            active_ips = set(public_addresses(domain))
        except (OSError, RuntimeError, ValueError):
            active_ips = set()
    if active_ips:
        matched = [h["id"] for h in site_hosts if h.get("host") in active_ips]
        if matched:
            return matched[0]
    best = None
    best_ts = -1
    for mig_file in DATA.glob("website-migration-*.json"):
        try:
            rec = json.loads(mig_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(rec, dict) and rec.get("state") == "completed" and rec.get("target_id") in site_set:
            ts = int(rec.get("cutover_at") or rec.get("updated_at") or 0)
            if ts >= best_ts:
                best_ts = ts
                best = rec["target_id"]
    return best


def enrollment_sites():
    def inspect(host):
        if not host.get("host_key_alias"):
            return "unknown"
        for attempt in range(2):
            try:
                return ssh_run(host, {"action": "website_presence"})["presence"]
            except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
                if attempt == 0:
                    time.sleep(1.0)
        return "unknown"

    hosts = load_hosts()["hosts"]
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(hosts)))) as pool:
        states = list(pool.map(inspect, hosts))
    sites = [h["id"] for h, state in zip(hosts, states) if state == "installed"]
    if len(sites) > 1:
        primary_id = _resolve_active_site_id(hosts, sites)
        if primary_id and primary_id in sites:
            sites = [primary_id] + [sid for sid in sites if sid != primary_id]
    role = "add" if sites else "unknown" if "unknown" in states else "first"
    result = {"role": role, "sites": sites}
    if len(sites) > 1 and not is_hosted_mode():
        target = next(h for h in hosts if h["id"] == sites[0])
        for source in hosts:
            if source["id"] not in sites[1:]:
                continue
            try:
                report = migration_report(source, target)
            except (OSError, ValueError):
                continue
            if report and report.get("state") == "completed" and report.get("handover", {}).get("ok") is False:
                result["pending_handover"] = {"source_id": source["id"], "target_id": target["id"]}
                break
    return result


def manage_hosts(body):
    value = load_hosts()
    op = body.get("op")
    if op == 'scan_fingerprint':
        return scan_host_fingerprint(body)
    if op == 'enrollment_dismiss':
        target = next((h for h in value["hosts"] if h["id"] == body.get("host_id")), None)
        if target and target.pop("enrollment", None) is not None:
            save_hosts(value)
            invalidate_host_caches()
        return manage_hosts({})
    if op in {'resume_enrollment', 'revoke_enrollment'}:
        name = body.get('journal', '')
        if not isinstance(name, str) or not re.fullmatch(r'enrollment-key-[A-Za-z0-9_-]+\.json', name):
            raise ValueError('接入记录标识错误')
        path = DATA / name
        journal = retirement.enrollment_record(_CTX, path)
        host = journal['host']; identity = managed_key_path(host)
        registered = registered_enrollment(host, value['hosts'])
        if registered and journal['state'] == 'revoked' and op == 'revoke_enrollment':
            if (body.get('registered_id') != registered or load_hosts() != value
                    or retirement.enrollment_record(_CTX, path) != journal):
                raise ValueError('登记信息已变化，请刷新后再清理重复记录')
            path.unlink()
            invalidate_host_caches()
            return manage_hosts({})
        if op == 'resume_enrollment':
            if journal['state'] == 'revoked':
                raise ValueError('接入授权已撤销，请清理记录')
            if body.get('registered_id') != registered:
                raise ValueError('接入记录已变化，请刷新后核对已登记的主机')
            if registered:
                ssh_run(host_by_id(registered), {'action': 'status'})
                if load_hosts() != value or retirement.enrollment_record(_CTX, path) != journal:
                    raise ValueError('主机或待确认记录已变化，已保留记录')
                path.unlink()
                invalidate_host_caches()
                return manage_hosts({})
            if any(Path(h.get('identity', '')).resolve() == identity for h in value['hosts']):
                raise ValueError('这把密钥仍被已登记主机使用，已保留')
            if any(h['host']==host['host'] and h['port']==host['port'] for h in value['hosts']):
                raise ValueError('主机已在清单中，请使用现有连接核对并清理这条待确认记录')
            ssh_run(host, {'action':'status'})
            host.update(id=secrets.token_hex(8), managed_identity=True)
            value['hosts'].append(host); save_hosts(value)
        else:
            if any(Path(saved.get('identity', '')).resolve() == identity for saved in value['hosts']):
                raise ValueError('这把密钥仍被已登记主机使用，已保留')
            saved = enrollment_verifier(host, value['hosts'])
            verifier = dict(saved or host)
            alternative = body.get('verification_identity')
            if alternative:
                require_local_mode('独立密钥复核请在 Mac 本地执行')
                verifier['identity'] = str(Path(alternative).expanduser().resolve())
            if journal['state'] != 'revoked':
                try:
                    revoke_managed_key(verifier, identity)
                except RuntimeError as error:
                    if not saved and not alternative and 'Permission denied' in str(error):
                        raise RuntimeError('待确认密钥无法登录。请先用 Mac 的已授权密钥接入这台 VPS，再用已登记连接核对并清理；记录仍保留。') from error
                    raise
                finally:
                    close_ssh_mux(host, force=True)
                    if verifier.get('identity') != host.get('identity'):
                        close_ssh_mux(verifier, force=True)
                atomic_write_json(path, dict(journal, state='revoked'))
            close_ssh_mux(host, force=True)
            identity.unlink(missing_ok=True);identity.with_suffix('.pub').unlink(missing_ok=True)
        path.unlink()
        invalidate_host_caches()
        return manage_hosts({})
    if op == "generate_key":
        require_local_mode("请在管理电脑上的本地面板生成密钥")
        return generate_host_key(body.get("host") or None)
    if op == "update":
        target = next((h for h in value["hosts"] if h["id"] == body.get("host_id")), None)
        if target is None:
            raise ValueError("主机不存在")
        target["name"] = remote.text(body.get("name", ""), "主机名称")
        if not target.get("local"):
            host_addr = ssh_address(body.get("host", target["host"]))
            port = int(body.get("port", target["port"]))
            user = remote.text(body.get("user", target["user"]), "SSH 用户", 32)
            if not re.fullmatch(r"[a-z_][a-z0-9_-]*", user):
                raise ValueError("SSH 用户格式错误")
            if not 1 <= port <= 65535:
                raise ValueError("SSH 端口应为 1 到 65535")
            if (managed_key_path(target) or target.get("host_key_alias")) and (host_addr, port, user) != (
                    target["host"], int(target["port"]), target["user"]):
                raise ValueError("请先移除这台主机并撤销其专用密钥，再用新连接信息添加")
            if any(h["id"] != target["id"] and h["host"] == host_addr and int(h["port"]) == port
                   for h in value["hosts"]):
                raise ValueError("已存在相同地址和端口的主机")
            if (host_addr, port, user) != (target["host"], int(target["port"]), target["user"]):
                close_ssh_mux(dict(target))
            target["host"] = host_addr
            target["port"] = port
            target["user"] = user
        save_hosts(value)
        invalidate_host_caches()
        if not is_hosted_mode() and not target.get("local"):
            panels_to_sync = []
            seen_panel_ids = set()

            def _queue_panel(candidate):
                if candidate and candidate.get("host_key_alias") and candidate["id"] not in seen_panel_ids:
                    seen_panel_ids.add(candidate["id"])
                    panels_to_sync.append(candidate)

            if target.get("web_access", {}).get("state") == "authorized":
                panel_id = target["web_access"].get("panel_id")
                _queue_panel(next((h for h in value["hosts"] if h["id"] == panel_id), None))
            if any(h.get("web_access", {}).get("panel_id") == target["id"] for h in value["hosts"]):
                _queue_panel(target)
            sync_panel_id = body.get("sync_panel_id")
            if sync_panel_id:
                sp = next((h for h in value["hosts"] if h["id"] == sync_panel_id), None)
                if sp and (sp["id"] == target["id"] or target.get("web_access", {}).get("panel_id") == sp["id"]):
                    _queue_panel(sp)

            if panels_to_sync:
                import web_access
                synced_panels = []
                sync_errors = []
                for panel in panels_to_sync:
                    try:
                        res = web_access.sync_host_metadata(panel, target)
                        if res.get("synced"):
                            synced_panels.append(panel["id"])
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
                        sync_errors.append(f"{panel.get('name') or panel['id']}: {err}")
                return dict(
                    value,
                    web_sync={
                        "synced": bool(synced_panels) and not sync_errors,
                        "panels": synced_panels,
                        "error": "；".join(sync_errors) if sync_errors else None,
                    },
                )
        return value
    if op == "delete":
        try:
            return retirement.retire(_CTX, value, body)
        finally:
            invalidate_host_caches()
    if body.get("host"):
        candidate = body["host"]
        if not isinstance(candidate, dict):
            raise ValueError("主机配置格式错误")
        panel_id = body.get("grant_panel_id")
        panel = None
        if panel_id:
            require_local_mode("请在持有原管理密钥的 Mac 本地面板授权")
            panel = host_by_id(panel_id)
            if not panel.get("host_key_alias") or panel["host"] == ssh_address(candidate.get("host", "")):
                raise ValueError("请选择已固定指纹且与目标不同的公网面板主机")
            try:
                presence = ssh_run(panel, {"action": "website_presence"})["presence"]
            except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
                presence = "unknown"
            if presence != "installed":
                raise ValueError("授权来源必须是已检测到网站的主机；请先核实该网站状态，或仅保存本机连接")
        if any(h["host"] == candidate.get("host") and
               int(h["port"]) == int(candidate.get("port", 22)) for h in value["hosts"]):
            raise ValueError("该主机已存在")
        if candidate.get('password') and not str(candidate.get('identity', '')).strip():
            endpoint = ssh_address(candidate.get('host', '')), int(candidate.get('port', 22)), candidate.get('user', 'root')
            for path in DATA.glob('enrollment-key-*.json'):
                journal = retirement.enrollment_record(_CTX, path)
                previous = journal['host']
                if journal['state'] != 'revoked' and (previous['host'], int(previous['port']), previous['user']) == endpoint:
                    raise ValueError('这台主机已有一次待确认接入。请先重连或核对清理该记录；也可使用另一把已授权密钥接入。')
        host = prepare_host(candidate)
        identity = managed_key_path(host)
        if identity and any(Path(h.get("identity", "")).resolve() == identity for h in value["hosts"]):
            raise ValueError("面板生成的密钥只能分配给一台主机")
        host["id"] = secrets.token_hex(8)
        role = body.get("enrollment_role")
        host["enrollment"] = {"active": True, "role": role if role in ("first", "add") else "add"}
        value["hosts"].append(host)
        save_hosts(value)
        invalidate_host_caches()
        if identity:
            (DATA / ("enrollment-" + identity.name + ".json")).unlink(missing_ok=True)
        if panel:
            import web_access
            try:
                grant_result = web_access.grant(panel, host)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                grant_result = {"authorized": False, "error": str(error)}
            value = dict(load_hosts(), grant_result=grant_result)
    pending = []
    for path in DATA.glob('enrollment-key-*.json'):
        journal = retirement.enrollment_record(_CTX, path)
        host = journal['host']
        pending.append({'journal': path.name, 'name': host['name'], 'host': host['host'], 'port': host['port'],
                        'registered_id': registered_enrollment(host, value['hosts']),
                        'has_verifier': bool(enrollment_verifier(host, value['hosts'])), 'state': journal['state']})
    if pending:
        value = dict(value, pending_enrollments=pending)
    return value


def verified_offsite_backup(host):
    return migration_ops.verified_offsite_backup(_CTX, host)


def website_rehearsal(source, target):
    return migration_ops.website_rehearsal(_CTX, source, target)


def public_addresses(name):
    return migration_ops.public_addresses(name)


def manage_dnspod(body):
    return migration_ops.manage_dnspod(_CTX, body)


def check_cutover_dns(target, domain=None, node_domain=None):
    return migration_ops.check_cutover_dns(_CTX, target, domain=domain, node_domain=node_domain)


def confirm_website_cutover(source, target):
    return migration_ops.confirm_website_cutover(_CTX, source, target)


def cleanup_target_after_cutover(source, target):
    return migration_ops.cleanup_target_after_cutover(_CTX, source, target)


def demote_source_to_clean_node(source):
    return migration_ops.demote_source_to_clean_node(_CTX, source)


def transfer_node_grants_after_cutover(source, target):
    return migration_ops.transfer_node_grants_after_cutover(_CTX, source, target)


def handover_after_cutover(source, target):
    return migration_ops.handover_after_cutover(_CTX, source, target)


def target_website_https(address, *, domain=None, vault_domain=None, app_domains=None):
    resolved_domain = domain or runtime_env.site_domain(data_dir=DATA) or "example.com"
    return migration_ops.target_website_https(address, domain=resolved_domain, vault_domain=vault_domain, app_domains=app_domains)


def retirement_check(source, target):
    return migration_ops.retirement_check(_CTX, source, target)


def encrypted_key_copies():
    return migration_ops.encrypted_key_copies(_CTX)


def original_admin_password(host_id, record):
    return migration_ops.original_admin_password(_CTX, host_id, record)


def retirement_workflow(source, target, *, revoke=False, copies_confirmed=False, verification_identity=None):
    return migration_ops.retirement_workflow(
        _CTX, source, target, revoke=revoke, copies_confirmed=copies_confirmed,
        verification_identity=verification_identity,
    )


def migration_path(source, target):
    return migration_ops.migration_path(_CTX, source, target)


def migration_report(source, target):
    return migration_ops.migration_report(_CTX, source, target)


def start_website_migration(source, target):
    return migration_ops.start_website_migration(_CTX, source, target)


def backup_tool():
    require_local_mode("项目内节点备份仅限本地面板使用")
    script = BASE.parent / "vps-backup" / "backup_offsite.py"
    if not script.is_file():
        raise ValueError("找不到备份工具，请从完整项目目录启动本地面板")
    spec = importlib.util.spec_from_file_location("backup_offsite", script)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


def project_node_backup(host, *, save, endpoint=None):
    tool = backup_tool()
    tag = hashlib.sha256(host["id"].encode()).hexdigest()[:16]
    archive = DATA / f"node-{tag}-current.json.enc"
    if not save and not archive.is_file():
        raise ValueError("当前主机还没有项目内节点备份，请选择 JSON 文件")
    passfile = tool.ensure_passfile(DATA / "backup-passphrase.txt", save and not archive.exists())
    if save:
        state = ssh_run(host, {"action": "backup"})
        plain = json.dumps({"host_id": host["id"], "backup": state}).encode()
    else:
        plain = tool.decrypt_bytes(archive, passfile, require_authenticated=True)
    record = json.loads(plain)
    if record.get("host_id") != host["id"]:
        raise ValueError("备份与所选主机不匹配")
    backup = record["backup"]
    remote.validate(backup)
    if "usage" in backup:
        remote.sanitize_usage_snapshot(backup["usage"], [u["id"] for u in backup["users"]])
    if not save:
        return ssh_run(host, {"action": "restore", "backup": backup,
                              "endpoint": endpoint or backup["endpoint"]})
    tool.save_current(plain, passfile, archive, authenticated=True)
    return {"archive": str(archive)}


def action(body):
    host = host_by_id(body["host_id"])
    operation = body["action"]
    args = body.get("args", {})
    if operation == 'bootstrap_website':
        require_local_mode('首次建站请在 Mac 本地面板执行')
        script = BASE.parent.parent / 'work/bootstrap_website.py'
        try:
            result = subprocess.run([sys.executable, '-B', str(script), '--target', host['id']],
                                    env=dict(os.environ, VPS_CONTROL_DATA=str(DATA)), capture_output=True, text=True, timeout=1050)
            if result.returncode:
                raise RuntimeError(result.stderr.strip()[-1500:])
            return json.loads(result.stdout)
        finally:
            invalidate_host_caches()
    if operation in {'grant_web_access', 'revoke_web_access'}:
        require_local_mode('请在持有原管理密钥的 Mac 本地面板授权')
        import web_access
        target = host_by_id(args['target_id'])
        try:
            return (web_access.grant(host, target) if operation == 'grant_web_access'
                    else web_access.revoke(host, target))
        finally:
            invalidate_host_caches()
    allowed = {"status", "status_readonly", "install", "add_user", "update_user", "delete_user", "toggle_user",
               "configure", "restore", "restart", "logs", "tls", "optimize",
               "revert_network", "subscription", "subscription_reset", "set_monitoring",
               "set_automation_policy", "reset_usage", "online_ips",
               "xray_version_info", "upgrade_xray", "rollback_xray", "set_outbound_routing"}
    if operation in {"retirement_workflow", "retirement_revoke"}:
        target = host_by_id(args["target_id"])
        try:
            return retirement_workflow(host, target, revoke=operation == "retirement_revoke",
                                       copies_confirmed=args.get("copies_confirmed") is True,
                                       verification_identity=args.get("verification_identity"))
        finally:
            invalidate_host_caches()
    if operation in {"website_migration", "website_migration_status"}:
        target = host_by_id(args["target_id"])
        return (start_website_migration(host, target) if operation == "website_migration"
                else {"migration": migration_report(host, target)})
    if operation == "website_migration_cutover_check":
        target = host_by_id(args["target_id"])
        return {"dns": check_cutover_dns(target), "migration": migration_report(host, target)}
    if operation == "website_migration_confirm_cutover":
        target = host_by_id(args["target_id"])
        try:
            return confirm_website_cutover(host, target)
        finally:
            invalidate_host_caches()
    if operation == "speed":
        return speed_measurement(host, stack=args.get("stack", "auto"))
    if operation in {"save_node_backup", "restore_node_backup"}:
        try:
            return project_node_backup(host, save=operation == "save_node_backup", endpoint=args.get("endpoint"))
        finally:
            if operation == "restore_node_backup":
                invalidate_host_caches()
    if operation == "offsite_backup":
        # Migration and rehearsal keep their own immutable snapshot paths.
        result = verified_offsite_backup(host)
        tag = hashlib.sha256(host["id"].encode()).hexdigest()[:16]
        current = DATA / f"offsite-{tag}-current.tar.gz.enc"
        Path(result["archive"]).replace(current)
        return {**result, "archive": str(current)}
    if operation in {"website_rehearsal", "retirement_check"}:
        target = host_by_id(args["target_id"])
        return (website_rehearsal(host, target) if operation == "website_rehearsal"
                else retirement_check(host, target))
    if operation == "measurements":
        return measurements_store.list_measurements(DATA, host["id"])
    if operation == "delete_measurement":
        return measurements_store.delete_measurement(DATA, host["id"], args.get("measurement_id"))
    if operation == "clear_measurements":
        return measurements_store.clear_measurements(DATA, host["id"])
    if operation == "probe":
        return probe_entries(ssh_run(host, {"action": "status"})["node"], host["host"])
    if operation == "export":
        import subscription_routes
        uid = args["user_id"]
        row = subscription_routes.routes().get(uid) if is_hosted_mode() else None
        if row and host["id"] in (row["source_id"], row["host_id"]):
            source = host_by_id(row["source_id"])
            original = next((u for u in ssh_run(source, {"action": "backup"})["users"]
                             if u["id"] == uid and u["enabled"]), None)
            if not original or not original.get("subscription_token"):
                raise ValueError("原订阅已停用或不存在")
            node = subscription_routes.resolve(original["subscription_token"])
        else:
            node = ssh_run(host, {"action": "status"})["node"]
            if is_hosted_mode():
                node = subscription_routes.published_default(node, host)
            node = dict(node, subscription_name=host.get("name") or node["name"])
        u = next((u for u in node["users"] if u["id"] == uid), None)
        if not u or not u["enabled"]:
            raise ValueError("用户已停用或不存在")
        info = {k: node[k] for k in ("endpoint", "port", "sni", "subscription_name")}
        info["ipv6_endpoint"] = client_export.ipv6_endpoint_of(node) or ""
        if is_hosted_mode():
            rocket = client_export.numeric_node(node, data_dir=DATA)
            info["rocket_endpoint"] = rocket["endpoint"]
            info["rocket_ipv6_endpoint"] = client_export.ipv6_endpoint_of(rocket) or ""
        info["monitor_enabled"] = bool(node.get("monitor_enabled"))
        prefs = panel_prefs.load_prefs(DATA)
        rp = prefs["routing_prefs"]
        return {"uri": share_uri(node, u), "mihomo": mihomo_profile(node, u, routing_prefs=rp),
                "singbox": singbox_profile(node, u, routing_prefs=rp),
                "rules": shadowrocket_rules(node, routing_prefs=rp), "node": info,
                "subscription_ui": prefs["subscription_ui"]}
    if operation in {"migration_preflight", "migrate"}:
        target = host_by_id(args["target_id"])
        if target["id"] == host["id"]:
            raise ValueError("请选择另一台主机")
        target_info = ssh_run(target, {"action": "inspect_migration"})
        if target_info["installed"]:
            raise ValueError("目标主机已有节点，未覆盖。请选择全新主机。")
        source_info = ssh_run(host, {"action": "inspect_migration"})
        if not source_info["installed"] or not source_info["active"]:
            raise ValueError("源主机没有正在运行的节点，请先确认源主机")
        if operation == "migration_preflight":
            result = {"source": source_info, "target": target_info}
            last = DATA / "last-website-rehearsal.json"
            if last.is_file() and not is_hosted_mode():
                report = json.loads(last.read_text())
                if (report["source_id"], report["target_id"]) == (host["id"], target["id"]):
                    result["website_rehearsal"] = report
            return result
        try:
            backup = dict(ssh_run(host, {"action": "backup"}))
            # Node-only migration doesn't transfer DNS or verify an IPv6 address on the new VPS.
            backup.pop("ipv6_endpoint", None)
            ssh_run(target, {"action": "install", "endpoint": target["host"],
                             "name": backup["name"]})
            result = ssh_run(target, {"action": "restore", "backup": backup,
                                      "endpoint": target["host"]})
            test = probe(result["node"], expected_exit=target["host"])
            return {"target_id": target["id"], "status": result, "test": test}
        finally:
            invalidate_host_caches()
    if operation == "publish_subscription":
        import subscription_routes
        if args.get('user_id') and not args.get('target_id') and not args.get('inherit'):
            raise ValueError('请选择订阅 VPS')
        target = (host_by_id(args['target_id']) if args.get('target_id') else
                  subscription_routes.default_source() if args.get('inherit') else host)
        try:
            return subscription_routes.publish(target, host, args.get('user_id'), args.get('inherit') is True)
        finally:
            invalidate_host_caches()
    if operation == 'subscription_sources':
        import subscription_routes
        return subscription_routes.settings()
    if operation not in allowed:
        raise ValueError("不支持的操作")
    if operation == "status_readonly":
        force = bool(args.get("force"))
        cache_key = ("status_readonly", host["id"], str(DATA))
        if force:
            invalidate_host_caches(host["id"])
        else:
            cached = _STATUS_READONLY_CACHE.get(cache_key)
            if cached is not None:
                return cached
        gen = _STATUS_READONLY_CACHE.generation()
        result = ssh_run(host, {"action": "status_readonly"})
        if isinstance(result, dict):
            _STATUS_READONLY_CACHE.set(cache_key, result, ttl=STATUS_READONLY_CACHE_TTL_SEC, expected_gen=gen)
        return result
    if operation == "status":
        invalidate_host_caches(host["id"])
        return ssh_run(host, {"action": "status"})
    request = dict(args, action=operation)
    import subscription_routes
    if operation in {'toggle_user', 'update_user', 'delete_user', 'subscription_reset'}:
        try:
            return subscription_routes.change_user(host, request)
        finally:
            invalidate_host_caches()
    if operation == "install":
        request.setdefault("endpoint", host["host"])
        request.setdefault("name", host["name"])
    mutating = operation not in {"logs", "tls", "online_ips", "xray_version_info"}
    try:
        return ssh_run(host, request)
    finally:
        if mutating:
            invalidate_host_caches(host["id"])


def terminal_start():
    return terminal_session.terminal_start(base_dir=BASE)


class Handler(BaseHTTPRequestHandler):
    local_enrollment = True

    def log_message(self, *args):
        pass

    def send(self, code, data, content_type="application/json; charset=utf-8", extra_headers=None):
        raw = json.dumps(data, ensure_ascii=False).encode() if isinstance(data, dict) else data
        self.send_response(code)
        if code != 304:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
        has_cache_control = any(hk.lower() == "cache-control" for hk in (extra_headers or {}))
        if not has_cache_control:
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        has_csp = any(hk.lower() == "content-security-policy" for hk in (extra_headers or {}))
        if not has_csp:
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                             "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.end_headers()
        if code != 304 and self.command != "HEAD":
            self.wfile.write(raw)

    def do_HEAD(self):
        return self.do_GET()

    def trusted(self):
        return self.headers.get("Host") in {
            "127.0.0.1:" + str(self.server.server_port),
            "localhost:" + str(self.server.server_port),
        }

    def authorized(self):
        return hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + TOKEN)

    def valid_origin(self, origin):
        return not origin or origin == "http://" + self.headers["Host"]

    def do_GET(self):
        if not self.trusted():
            return self.send(403, {"error": "访问地址不受支持"})
        parsed_url = urllib.parse.urlsplit(self.path)
        req_path = parsed_url.path
        if req_path == "/api/public/home-ui":
            return self.send(200, {"ok": True, "data": home_ui.public_home_ui(DATA)})
        if req_path == "/api/audit":
            if not self.authorized():
                return self.send(403, {"error": "请使用启动面板时打开的地址"})
            qs = urllib.parse.parse_qs(parsed_url.query)
            raw_limit = qs.get("limit", ["50"])[0]
            event_prefix = qs.get("event", [""])[0]
            q = qs.get("q", [""])[0]
            try:
                events = audit_log.query_events(DATA, limit=raw_limit, event_prefix=event_prefix, q=q)
            except (ValueError, OSError) as err:
                return self.send(400, {"ok": False, "error": str(err)})
            return self.send(200, {"ok": True, "data": {"events": events}})
        paths = local_static_paths(BASE / "web")
        item = paths.get(req_path)
        if not item:
            return self.send(404, {"error": "页面不存在"})
        content = (BASE / "web" / item[0]).read_bytes()
        if item[0] == "index.html" and platform.system() == "Windows":
            content = content.replace(b'<body>', b'<body data-controller-system="windows">', 1)
        self.send(200, content, item[1])

    def do_POST(self):
        if not self.trusted() or not self.authorized():
            return self.send(403, {"error": "请使用启动面板时打开的地址"})
        origin = self.headers.get("Origin")
        if not self.valid_origin(origin):
            return self.send(403, {"error": "来源不受支持"})
        locked = False
        prefs_locked = False
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 512000:
                raise ValueError("请求大小不合法")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError("请求格式错误")
            if not self.local_enrollment:
                allowed = {"op", "host_id", "name"} if body.get("op") == "update" else {"op", "host_id"}
                if self.path == "/api/parse-host" or (self.path == "/api/hosts" and body and
                        (body.get("op") not in ("update", "delete") or not body.keys() <= allowed)):
                    return self.send(403, {"error": "请在管理电脑的本地面板接入 VPS"})
            if self.path == "/api/dnspod":
                if not self.local_enrollment:
                    return self.send(403, {"error": "DNSPod 自动解析凭据仅允许在管理电脑的本地面板配置与使用"})
            if self.path.startswith("/api/terminal/"):
                if not self.local_enrollment:
                    return self.send(403, {"error": "内嵌终端仅在管理电脑的本地面板提供"})
                op = self.path.rsplit("/", 1)[1]
                if op == "start":
                    result = terminal_start()
                elif op == "poll":
                    result = terminal_poll(body.get("offset", 0))
                elif op == "input":
                    result = terminal_input(body.get("data", ""))
                elif op == "stop":
                    result = terminal_stop()
                else:
                    return self.send(404, {"error": "接口不存在"})
                return self.send(200, {"ok": True, "data": result})
            read_only = (
                self.path in {"/api/parse-host", "/api/enrollment-sites"}
                or (self.path in {"/api/prefs", "/api/home-ui", "/api/alerts"} and body.get("op") in (None, "", "get"))
                or (self.path == "/api/dnspod" and body.get("op") in (None, "", "status", "test"))
                or (self.path == "/api/hosts" and not body.get("host") and not body.get("op"))
                or (self.path == "/api/action" and body.get("action") in
                    {"status", "status_readonly", "export", "logs", "tls", "measurements", "online_ips",
                     "xray_version_info", "migration_preflight", "retirement_check", "retirement_workflow",
                     "website_migration_status", "website_migration_cutover_check", "subscription_sources"})
            )
            fast_local_write = (
                not read_only and (
                    self.path in {"/api/prefs", "/api/home-ui", "/api/alerts"}
                    or (self.path == "/api/action" and body.get("action") in {"delete_measurement", "clear_measurements"})
                )
            )
            if fast_local_write:
                prefs_locked = PREFS_LOCK.acquire(timeout=5.0)
                if not prefs_locked:
                    return self.send(409, {"error": "偏好或配置写入忙碌，请稍后重试"})
            elif not read_only:
                locked = LOCK.acquire(blocking=False)
                if not locked:
                    return self.send(409, {"error": "上一项操作尚未完成，请稍候"})
            with retirement.inventory_lock(_CTX, write=not read_only and not fast_local_write):
                if self.path == "/api/parse-host":
                    result = parse_vps_text(body.get("raw", ""))
                elif self.path == "/api/enrollment-sites" and self.local_enrollment:
                    result = enrollment_sites()
                elif self.path == "/api/dnspod":
                    result = manage_dnspod(body)
                elif self.path == "/api/prefs":
                    result = manage_prefs(body)
                elif self.path == "/api/home-ui":
                    result = manage_home_ui(body)
                elif self.path == "/api/alerts":
                    result = manage_alerts(body)
                elif self.path == "/api/hosts":
                    result = manage_hosts(body)
                elif self.path == "/api/action":
                    result = action(body)
                else:
                    return self.send(404, {"error": "接口不存在"})
            audit_ok = True
            audit_detail = ""
            if isinstance(result, dict) and result.get("upgraded") is False:
                if result.get("already_current"):
                    audit_detail = "当前已是目标版本，未执行变更"
                else:
                    audit_ok = False
                    audit_detail = str(result.get("error") or "升级失败并已自动回滚")
            self._record_post_audit(body, ok=audit_ok, detail=audit_detail)
            self.send(200, {"ok": True, "data": result})
        except SSHPasswordUnavailable as error:
            self.send(400, {"ok": False, "error": str(error), "code": "ssh_password_unavailable"})
        except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError) as error:
            self._record_post_audit(locals().get("body"), ok=False, detail=str(error))
            self.send(400, {"ok": False, "error": str(error)})
        finally:
            if prefs_locked:
                PREFS_LOCK.release()
            if locked:
                LOCK.release()

    def _record_post_audit(self, body, *, ok: bool, detail: str = ""):
        if not isinstance(body, dict):
            return
        actor = "local" if self.local_enrollment else "admin"
        ip = self.headers.get("X-Real-IP") or (self.client_address[0] if getattr(self, "client_address", None) else "")
        event = ""
        target = ""
        summary = detail
        if self.path == "/api/prefs":
            op = str(body.get("op") or "")
            if op and op != "get":
                event = "prefs.save"
                target = op
                if not summary:
                    summary = f"更新面板偏好（{op}）"
        elif self.path == "/api/home-ui":
            op = str(body.get("op") or "")
            if op in ("save", "reset"):
                event = "home_ui.save"
                target = op
                if not summary:
                    summary = "保存公开主页配置" if op == "save" else "恢复公开主页默认配置"
        elif self.path == "/api/alerts":
            op = str(body.get("op") or "")
            if op == "save":
                event = "alert.save"
                target = "ntfy"
                if not summary:
                    summary = "保存 ntfy 告警配置"
        elif self.path == "/api/dnspod":
            op = str(body.get("op") or "")
            if op and op not in ("status", "test", "preview_aaaa"):
                event = "dnspod." + op
                target = str(body.get("domain") or body.get("fqdn") or body.get("host_id") or "dnspod")
                if not summary:
                    summary = f"执行 DNSPod 操作（{op}）"
        elif self.path == "/api/hosts":
            op = str(body.get("op") or "")
            if op == "update":
                event = "host.update"
                target = str(body.get("host_id") or "")
            elif op == "delete":
                event = "host.delete"
                target = str(body.get("host_id") or "")
            elif op in ("resume_enrollment", "revoke_enrollment", "enrollment_dismiss"):
                event = "host.enrollment"
                target = op
            elif body.get("host"):
                event = "host.add"
                target = str((body.get("host") or {}).get("name") or "")
        elif self.path == "/api/action":
            act = str(body.get("action") or "")
            action_map = {
                "install": "node.install",
                "restore": "node.restore",
                "restart": "node.restart",
                "optimize": "node.optimize",
                "revert_network": "node.revert_network",
                "website_migration_confirm_cutover": "node.cutover",
                "add_user": "user.add",
                "update_user": "user.update",
                "delete_user": "user.delete",
                "toggle_user": "user.toggle",
                "reset_usage": "user.reset_usage",
                "subscription_reset": "subscription.reset",
                "publish_subscription": "subscription.publish",
                "set_automation_policy": "node.automation",
                "set_monitoring": "node.monitoring",
                "set_outbound_routing": "node.outbound_routing",
                "xray_version_info": "",
                "upgrade_xray": "xray.upgrade",
                "rollback_xray": "xray.rollback",
                "configure": "node.configure",
                "restore_node_backup": "node.restore",
                "migrate": "node.migrate",
                "grant_web_access": "host.web_access",
                "revoke_web_access": "host.web_access",
                "retirement_revoke": "host.retire",
            }
            if act in action_map:
                event = action_map[act]
                args = body.get("args") if isinstance(body.get("args"), dict) else {}
                target = str(args.get("name") or args.get("user_id") or body.get("host_id") or "")
                if not summary:
                    summary = f"执行操作 {act}"
        if event:
            audit_log.record_event(DATA, event, actor=actor, ip=ip, target=target, ok=ok, detail=summary)


def main():
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    DATA.chmod(0o700)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = "http://127.0.0.1:" + str(server.server_port) + ("/?enroll=website" if "--from-website" in sys.argv else "/?enroll=1" if "--enroll" in sys.argv else "/") + "#token=" + TOKEN
    print("面板只监听本机；退出请按 Ctrl+C。\n" + url, flush=True)
    if "--no-open" not in __import__("sys").argv:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
