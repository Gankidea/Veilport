"""Full-site offsite backup, rehearsal, DNSPod cutover, post-cutover handover, and retirement orchestration.

Layer 1 module: depends only on Python standard library, dnspod, remote, and runtime_env.
Receives the runtime context (`ctx`, typically `app`) explicitly so all monkeypatches and
runtime dependency injections remain 100% transparent without circular imports.
"""
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import dnspod
import retirement
import runtime_env

MIGRATION_THREADS = set()


def verified_offsite_backup(ctx, host):
    runtime_env.require_local_mode("请在本地面板创建加密离机备份")
    script = ctx.BASE.parent / "vps-backup" / "backup_offsite.py"
    if not script.is_file():
        raise ValueError("找不到离机备份工具，请从完整项目目录启动本地面板")
    command = [sys.executable, "-B", str(script)]
    passfile = ["--passfile", str(ctx.DATA / "backup-passphrase.txt")]
    archive = ctx.DATA / (time.strftime("offsite-backup-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".tar.gz.enc")
    created = ctx.subprocess.run(
        command + ["create", "--host-id", host["id"], "--init-passphrase",
                   "--hosts-file", str(ctx.DATA / "hosts.json"),
                   "--known-hosts", str(ctx.DATA / "known_hosts"), "--out", str(archive)] + passfile,
        capture_output=True, text=True, timeout=120,
    )
    if created.returncode:
        raise RuntimeError("未能创建网站离机备份，请检查 SSH、OpenSSL 和源机的网站配置")
    try:
        checked = ctx.subprocess.run(
            command + ["verify", str(archive)] + passfile,
            capture_output=True, text=True, timeout=60,
        )
        if checked.returncode:
            raise RuntimeError("加密归档校验失败，请保留旧主机并检查备份")
        result = json.loads(checked.stdout)
        if not result["ok"]:
            raise RuntimeError("加密归档校验失败，请保留旧主机并检查备份")
    except Exception:
        archive.unlink(missing_ok=True)
        raise
    return {"archive": str(archive), "member_count": result["member_count"]}


def website_rehearsal(ctx, source, target):
    runtime_env.require_local_mode("请在本地面板运行整站恢复演练")
    script = ctx.BASE.parent / "vps-backup" / "rehearse_restore.py"
    if not script.is_file():
        raise ValueError("请从完整项目目录启动本地面板")
    if source["id"] == target["id"] or not target.get("host_key_alias") or target.get("local"):
        raise ValueError("请选择另一台已验证指纹的空白演练机")
    info = ctx.ssh_run(target, {"action": "inspect_migration"})
    if info["installed"] or info["active"]:
        raise ValueError("目标机已有节点，请选择空白演练机")
    path = ctx.DATA / "last-website-rehearsal.json"
    if path.is_symlink():
        raise ValueError("演练记录不可为符号链接")
    previous = json.loads(path.read_text()) if path.is_file() else None
    if previous:
        retirement.migration_files(ctx, lambda row: row == previous)
    existing = {p.name for p in ctx.DATA.glob("offsite-backup-*.tar.gz.enc")}
    archive = ctx.verified_offsite_backup(source)
    current = Path(archive["archive"])
    if current.parent.resolve() != ctx.DATA.resolve() or current.is_symlink() or not current.is_file():
        raise ValueError("无法核验本次演练快照路径")
    digest = hashlib.sha256(current.read_bytes()).hexdigest()
    try:
        result = ctx.subprocess.run(
            [sys.executable, "-B", str(script), "--source", source["id"],
             "--target", target["id"], "--archive", archive["archive"]],
            env=dict(os.environ, VPS_CONTROL_DATA=str(ctx.DATA)),
            capture_output=True, text=True, timeout=400,
        )
        if result.returncode:
            raise RuntimeError("整站演练失败，未替换上次演练记录。" + result.stderr.strip()[-600:])
        if current.is_symlink() or hashlib.sha256(current.read_bytes()).hexdigest() != digest:
            raise ValueError("演练期间快照内容发生变化，保留上次记录")
        report = {
            "source_id": source["id"],
            "target_id": target["id"],
            "verified_at": int(time.time()),
            "archive": archive["archive"],
            "archive_sha256": digest,
            "checks": json.loads(result.stdout)["checks"],
        }
        if path.is_symlink() or (json.loads(path.read_text()) if path.is_file() else None) != previous:
            raise ValueError("演练期间上次记录发生变化，保留原记录")
        obsolete = retirement.migration_files(ctx, lambda row: row == previous)[0] if previous else []
        runtime_env.atomic_write_json(path, report)
    except Exception:
        if (current.name not in existing and re.fullmatch(r"offsite-backup-\d{8}-\d{6}-[0-9a-f]{8}\.tar\.gz\.enc", current.name)
                and not current.is_symlink() and current.is_file() and current.stat().st_nlink == 1
                and hashlib.sha256(current.read_bytes()).hexdigest() == digest):
            records = [*ctx.DATA.glob("website-migration-*.json"), path]
            if not any(item.is_symlink() or (item.exists() and
                       Path(json.loads(item.read_text()).get("archive") or "").resolve() == current.resolve())
                       for item in records):
                current.unlink()
        raise
    for old in obsolete:
        if old.suffix == ".enc" and old != current.resolve():
            old.unlink(missing_ok=True)
    return report


def public_addresses(name):
    addresses = set()
    for record_type in (1, 28):
        endpoints = [
            ("https://dns.google/resolve?" + urllib.parse.urlencode({"name": name, "type": record_type}), {}),
            ("https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": record_type}),
             {"Accept": "application/dns-json"}),
        ]
        data = None
        last_err = None
        for url, headers in endpoints:
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=5) as answer:
                    candidate = json.load(answer)
                if candidate.get("Status") == 0 and not candidate.get("TC"):
                    data = candidate
                    break
                last_err = ValueError("未获得完整的公网 DNS 响应")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                last_err = exc
        if data is None:
            raise ValueError("未获得完整的公网 DNS 响应") from last_err
        addresses.update(
            str(ipaddress.ip_address(r["data"])) for r in data.get("Answer", [])
            if r.get("type") == record_type
        )
    return addresses


def manage_dnspod(ctx, body):
    runtime_env.require_local_mode("DNSPod 自动解析凭据仅允许在管理电脑的本地面板配置与使用")
    op = body.get("op") or "status"
    if op == "status":
        st = dnspod.status(ctx.DATA)
        st["site_domain"] = runtime_env.site_domain(data_dir=ctx.DATA)
        return st
    if op == "clear":
        st = dnspod.clear_config(ctx.DATA)
        st["site_domain"] = runtime_env.site_domain(data_dir=ctx.DATA)
        return {"status": st}
    if op in {"test", "preview_aaaa", "switch_aaaa"}:
        cfg = dnspod.load_config(ctx.DATA)
        if not cfg:
            raise ValueError("请先在「备份与迁移」中保存 DNSPod 密钥")
    if op in {"preview_aaaa", "switch_aaaa"}:
        host = ctx.host_by_id(body["host_id"])
        status = ctx.ssh_run(host, {"action": "inspect_retirement", "preview_aaaa": True})
        ip = status.get("public_ipv6")
        if not status.get("services_active") or not ip:
            raise ValueError("请选择网站和节点服务均运行、且具有唯一稳定公网 IPv6 的主机")
        fqdn = "v6." + cfg["domain"]
        if op == "preview_aaaa":
            return {"fqdn": fqdn, "target_ipv6": ip}
        if body.get("fqdn") != fqdn or body.get("target_ipv6") != ip:
            raise ValueError("域名或主机 IPv6 已变化，请重新确认")
        return dnspod.switch_aaaa_record(cfg["secret_id"], cfg["secret_key"], ip,
                                          domain=cfg["domain"], endpoint=cfg["endpoint"])
    if op == "test":
        listed = dnspod.list_records(
            cfg["secret_id"], cfg["secret_key"],
            domain=cfg["domain"], endpoint=cfg["endpoint"], subdomains=("@", "node", "v6", "vault"),
        )
        st = dnspod.status(ctx.DATA)
        st["site_domain"] = runtime_env.site_domain(data_dir=ctx.DATA)
        return {"status": st, "records": listed["records"]}
    if op == "save":
        domain = dnspod.normalize_domain(body.get("domain") or dnspod.DEFAULT_DOMAIN)
        endpoint = dnspod.normalize_endpoint(body.get("endpoint") or dnspod.DEFAULT_ENDPOINT)
        secret_id = (body.get("secret_id") or "").strip()
        secret_key = (body.get("secret_key") or "").strip()
        if not secret_id or not secret_key:
            raise ValueError("请填写完整的腾讯云 SecretId 和 SecretKey")
        listed = dnspod.list_records(secret_id, secret_key, domain=domain, endpoint=endpoint, subdomains=("@", "node", "v6", "vault"))
        saved = dnspod.save_config(ctx.DATA, secret_id, secret_key, domain=domain, endpoint=endpoint)
        saved["site_domain"] = runtime_env.site_domain(data_dir=ctx.DATA)
        return {"status": saved, "records": listed["records"]}
    raise ValueError("不支持的 DNSPod 配置操作")


def _a_subdomains_from_expected(expected, domain):
    subs = []
    v6 = f"v6.{domain}"
    for fqdn in expected:
        if fqdn == v6:
            continue
        if fqdn == domain:
            subs.append("@")
        elif fqdn.endswith("." + domain):
            subs.append(fqdn[:-(len(domain) + 1)])
    return tuple(dict.fromkeys(subs)) or ("@", "node")


def cutover_targets(info, domain, node_domain, target_ip):
    expected = {domain: target_ip, node_domain: target_ip}
    for sub in info.get("infra_subdomains") or ():
        clean = str(sub).strip().lower()
        if clean and clean not in ("@", "node", "v6"):
            expected[f"{clean}.{domain}"] = target_ip
    if info.get("ipv6_endpoint"):
        name = f"v6.{domain}"
        if info["ipv6_endpoint"].lower() != name:
            raise ValueError(f"整站迁移只支持独立 IPv6 入口 {name}，请先核对源站与目标站配置")
        if not info.get("public_ipv6"):
            raise ValueError("目标机没有唯一、稳定的公网 IPv6 地址，不能切换独立 AAAA 入口")
        expected[name] = dnspod._validate_target_ipv6(info["public_ipv6"])
    return expected


def dns_records(ctx, expected, auth_by_fqdn):
    records = []
    for name, address in expected.items():
        auth_addrs = auth_by_fqdn.get(name)
        error = None
        try:
            addrs = sorted(ctx.public_addresses(name))
        except (OSError, RuntimeError, ValueError) as exc:
            addrs, error = [], str(exc)
        records.append({
            "name": name, "addresses": addrs, "matched": addrs == [address],
            "authoritative_addresses": auth_addrs,
            "authoritative_matched": auth_addrs == [address] if auth_addrs is not None else None,
            "error": error,
        })
    return records


def _resolve_migration_domain(ctx, domain=None, *, fallback=""):
    if domain:
        return domain.strip().lower().rstrip(".")
    resolved = runtime_env.site_domain(data_dir=ctx.DATA)
    if resolved:
        return resolved
    cfg = None if runtime_env.is_hosted_mode() else dnspod.load_config(ctx.DATA)
    if cfg and cfg.get("domain"):
        return cfg["domain"].strip().lower().rstrip(".")
    return fallback


def check_cutover_dns(ctx, target, domain=None, node_domain=None, *, info=None):
    cfg = None if runtime_env.is_hosted_mode() else dnspod.load_config(ctx.DATA)
    resolved_domain = _resolve_migration_domain(ctx, domain)
    if not resolved_domain:
        raise ValueError("未配置主域名：请先通过 VPS_CONTROL_ORIGIN、site.json 或 DNSPod 配置主域名")
    domain = resolved_domain
    node_domain = node_domain or f"node.{domain}"
    if info is None:
        info = ctx.ssh_run(target, {"action": "inspect_retirement"})
    expected = cutover_targets(info, domain, node_domain, target["host"])
    auth_by_fqdn = {}
    auth_error = None
    if cfg:
        try:
            a_subs = _a_subdomains_from_expected(expected, domain)
            listed = dnspod.list_records(
                cfg["secret_id"], cfg["secret_key"], subdomains=(*a_subs, "v6"),
                domain=domain, endpoint=cfg.get("endpoint", dnspod.DEFAULT_ENDPOINT),
            )
            auth_by_fqdn = {item["fqdn"]: item["addresses"] + item.get("aaaa_addresses", []) for item in listed["records"]}
        except (OSError, RuntimeError, ValueError) as exc:
            auth_error = str(exc)

    records = dns_records(ctx, expected, auth_by_fqdn)
    return {
        "domain": domain,
        "node_domain": node_domain,
        "target_ip": target["host"],
        "target_ipv6": expected.get(f"v6.{domain}"),
        "records": records,
        "dns_ready": all(r["matched"] for r in records),
        "dnspod_configured": bool(cfg),
        "authoritative_ready": bool(cfg and not auth_error and all(r.get("authoritative_matched") for r in records)),
        "authoritative_error": auth_error,
    }


def verify_migration_network(ctx, source, target, domain):
    info = ctx.ssh_run(target, {"action": "inspect_retirement", "verify_ipv6": True})
    original = ctx.ssh_run(source, {"action": "inspect_retirement"})
    if (original.get("ipv6_endpoint") or "") != (info.get("ipv6_endpoint") or ""):
        raise ValueError("源站与目标站 IPv6 入口不一致，请重新核对迁移配置")
    if original.get("route_tuning_active"):
        if not (info.get("route_tuning_active") and info.get("route_tuning_sha256")
                and original.get("route_tuning_sha256") == info["route_tuning_sha256"]):
            raise RuntimeError("路由调优服务未运行或与源站不一致，已暂停切流")
    if original.get("infra_active") and not info.get("infra_active"):
        raise RuntimeError("目标机未运行 /opt/infra 基础设施服务（Docker 容器未全部健康运行），已暂停切流")
    orig_hardening = original.get("hardening_services") or {}
    tgt_hardening = info.get("hardening_services") or {}
    for key_name, label in (("nftables", "nftables 防火墙"), ("fail2ban", "fail2ban"), ("gai_conf", "/etc/gai.conf IPv4 优先")):
        if orig_hardening.get(key_name) and not tgt_hardening.get(key_name):
            raise RuntimeError(f"目标机安全加固项未就绪（{label}），已暂停切流")
    cutover_targets(info, domain, f"node.{domain}", target["host"])
    return info


def switch_site_dns(cfg, expected, domain):
    key = (cfg["secret_id"], cfg["secret_key"])
    a_subs = _a_subdomains_from_expected(expected, domain)
    options = {"domain": domain, "endpoint": cfg.get("endpoint", dnspod.DEFAULT_ENDPOINT)}
    v6 = f"v6.{domain}"
    ipv6 = dnspod.switch_aaaa_record(*key, expected[v6], **options) if v6 in expected else None
    try:
        a_options = dict(options, subdomains=a_subs) if a_subs != ("@", "node") else options
        result = dnspod.switch_a_records(*key, expected[domain], **a_options)
    except Exception as error:
        if ipv6 and ipv6["changed"]:
            try:
                dnspod.switch_aaaa_record(*key, next(iter(ipv6["previous"]), None), expected_current=expected[v6], **options)
            except Exception as rollback:
                raise RuntimeError(f"A 记录切换失败（{error}），{v6} AAAA 回退失败，请立即核对 DNS：{rollback}") from error
        raise
    if ipv6:
        result["previous"][v6] = next(iter(ipv6["previous"]), None)
    return result["previous"]


def confirm_website_cutover(ctx, source, target):
    runtime_env.require_local_mode("请在管理电脑的本地面板确认切换")
    path = ctx.migration_path(source, target)
    report = ctx.migration_report(source, target)
    if not report or report.get("state") not in ("awaiting_confirmation", "completed"):
        raise ValueError("当前尚未完成测试站全项验收，不能确认切换")
    if report["state"] == "completed":
        if report.get("handover", {}).get("ok"):
            return dict(report)
        info = ctx.ssh_run(target, {"action": "inspect_retirement", "verify_ipv6": True})
        infra_subs = list(info.get("infra_subdomains") or report.get("infra_subdomains") or ())
        has_infra = bool(infra_subs)
        has_vault = "vault" in infra_subs
        prev_domain = (report.get("dns") or {}).get("domain") or _resolve_migration_domain(ctx)
        if not prev_domain:
            raise ValueError("未找到站点主域名，请先配置 site.json 或 VPS_CONTROL_ORIGIN")
        extra_apps = _extra_app_domains(info, prev_domain) if has_infra else []
        https_ok = (
            _call_target_website_https(
                ctx, target["host"], domain=prev_domain,
                vault_domain=(f"vault.{prev_domain}" if has_vault else None),
                app_domains=extra_apps or None,
            )
            if has_infra
            else ctx.target_website_https(target["host"])
        )
        if not info.get("services_active") or not https_ok:
            raise RuntimeError("目标站服务复验失败，已暂停交接")
        if has_infra and not info.get("infra_active"):
            raise RuntimeError("目标站基础设施容器未全部健康运行，已暂停交接")
        if report.get("route_tuning_active") and not info.get("route_tuning_active"):
            raise RuntimeError("目标站路由调优已停止，已暂停交接")
        dns = check_cutover_dns(ctx, target, info=info)
        previous = report.get("dns") or {}
        if any(dns[k] != previous.get(k) for k in ("domain", "node_domain", "target_ip", "target_ipv6")):
            raise RuntimeError("迁移记录缺失或域名、目标地址已变化，请核对后再交接")
        if ((report.get("dns_auto_switched") or previous.get("dnspod_configured") or dns["dnspod_configured"])
                and not dns["authoritative_ready"]):
            raise RuntimeError("权威解析未通过复验，已暂停交接")
        report["dns"] = dns
        return finish_handover(ctx, source, target, report, path)
    cfg = dnspod.load_config(ctx.DATA)
    domain = _resolve_migration_domain(ctx)
    if not domain:
        raise ValueError("未配置主域名：请先配置 site.json、VPS_CONTROL_ORIGIN 或 DNSPod 主域名")
    node_domain = f"node.{domain}"
    info = verify_migration_network(ctx, source, target, domain)
    expected = cutover_targets(info, domain, node_domain, target["host"])
    if report.get("route_tuning_active") and not info.get("route_tuning_active"):
        raise RuntimeError("目标路由调优服务已停止，拒绝切换")
    if "target_ipv6" in report and report["target_ipv6"] != expected.get(f"v6.{domain}"):
        raise ValueError("目标 IPv6 在预验收后发生变化，请重新复验再切换")
    if not cfg:
        dns = check_cutover_dns(ctx, target, info=info)
        if not dns["dns_ready"]:
            detail = "；".join(
                f"{r['name']}→{', '.join(r['addresses']) or (r['error'] or '未解析')}"
                for r in dns["records"]
            )
            raise ValueError(f"生产 DNS 尚未全部指向新服务器（{detail}）。请核对 " +
                             "、".join(f"{name} → {ip}" for name, ip in expected.items()))
    infra_subs = list(info.get("infra_subdomains") or ())
    has_infra = bool(infra_subs)
    has_vault = "vault" in infra_subs
    extra_apps = _extra_app_domains(info, domain) if has_infra else []
    https_ok = (
        _call_target_website_https(
            ctx, target["host"], domain=domain,
            vault_domain=(f"vault.{domain}" if has_vault else None),
            app_domains=extra_apps or None,
        )
        if has_infra
        else ctx.target_website_https(target["host"])
    )
    if not https_ok or not info.get("services_active"):
        raise RuntimeError("新服务器 HTTPS（含密码库）或持久服务复验未通过，暂不修改 DNS")
    if has_infra and not info.get("infra_active"):
        raise RuntimeError("新服务器基础设施容器未全部健康运行，暂不修改 DNS")
    enabled = ctx.subprocess.run(
        ctx.ssh_command(target) + ["systemctl enable --now certbot.timer && systemctl is-enabled certbot.timer"],
        capture_output=True, text=True, timeout=30,
    )
    if enabled.returncode or enabled.stdout.strip() != "enabled":
        raise RuntimeError(
            "新服务器 HTTPS 域名证书自动续签（certbot.timer）启用失败："
            + (enabled.stderr.strip() or enabled.stdout.strip())[-300:]
        )
    previous = None
    if cfg:
        try:
            previous = switch_site_dns(cfg, expected, domain)
        except Exception as error:
            rollback = ctx.subprocess.run(
                ctx.ssh_command(target) + ["systemctl disable --now certbot.timer"],
                capture_output=True, text=True, timeout=20,
            )
            if rollback.returncode:
                raise RuntimeError(f"{error}；目标机 certbot.timer 回退失败，请人工核对") from error
            raise
        # The writes have verified authoritative records, not recursive caches.
        records = dns_records(ctx, expected, {name: [ip] for name, ip in expected.items()})
        dns = {
            "domain": domain, "node_domain": node_domain, "target_ip": target["host"],
            "target_ipv6": expected.get(f"v6.{domain}"), "records": records,
            "dns_ready": all(r["matched"] for r in records), "dnspod_configured": True,
            "authoritative_ready": True, "authoritative_error": None,
        }
    step_note = ("已通过 DNSPod API 切换 " if cfg else "已核验生产 DNS ") + "、".join(
        f"{name} → {ip}" for name, ip in expected.items()
    ) + "，并启用新站 HTTPS 域名证书自动续签（certbot.timer）"

    src_disable = ctx.subprocess.run(
        ctx.ssh_command(source) + ["systemctl disable --now certbot.timer"],
        capture_output=True, text=True, timeout=20,
    )
    report.update(
        state="completed",
        phase="completed",
        cutover_at=int(time.time()),
        updated_at=int(time.time()),
        dns=dns,
        dns_auto_switched=bool(cfg),
        dns_previous=previous,
        route_tuning_active=bool(info.get("route_tuning_active")),
        certbot_enabled=True,
        source_certbot_disabled=(src_disable.returncode == 0),
    )
    report.pop("error", None)
    report["steps"] = list(dict.fromkeys(report.get("steps", []) + [step_note]))
    runtime_env.atomic_write_json(path, report)
    return finish_handover(ctx, source, target, report, path)


def finish_handover(ctx, source, target, report, path):
    if report.get("dns", {}).get("dns_ready") is not True:
        report["handover"] = {"ok": False, "error": "公网解析尚未全部核验通过，保留旧站。请稍后复验并继续交接。"}
        runtime_env.atomic_write_json(path, report)
        return dict(report)
    try:
        handover = ctx.handover_after_cutover(source, target)
    except Exception as exc:
        handover = {"ok": False, "error": str(exc), "steps": []}
    report["handover"] = handover
    if handover.get("steps"):
        report["steps"] = list(dict.fromkeys(report.get("steps", []) + handover["steps"]))
    runtime_env.atomic_write_json(path, report)
    return dict(report)


def cleanup_target_after_cutover(ctx, source, target):
    """Remove staging markers, obsolete backup dirs on target, and obsolete source grant key."""
    clean_script = "target=" + repr({k: target[k] for k in ("id", "host")}) + "\n" + r"""
import json, pathlib, re, shutil
pathlib.Path('/etc/vps-control/staged-website.json').unlink(missing_ok=True)
root = pathlib.Path('/root')
removed = []
def backups(prefix):
    for item in root.glob(prefix + '*'):
        if not re.fullmatch(r'[a-z0-9_]{8}', item.name[len(prefix):]):
            continue
        if item.is_symlink() or not item.is_dir():
            raise ValueError('备份目录异常 ' + item.name)
        yield item
for item in backups('vps-before-restore-'):
    manifest = item / 'manifest.json'
    if manifest.is_symlink() or not manifest.is_file():
        continue
    owner = json.loads(manifest.read_text()).get('target') or {}
    if all(owner.get(k) == v for k, v in target.items()):
        shutil.rmtree(item)
        removed.append(item.name)
updates = sorted((p for p in backups('vps-panel-update-')
                  if (p/'source/hosted.py').is_file() and (p/'data/hosts.json').is_file()),
                 key=lambda p: p.stat().st_mtime, reverse=True)
for old in updates[1:]:
    shutil.rmtree(old)
    removed.append(old.name)
for directory, pattern in ((root / '.ssh', 'authorized_keys.before-web-grant-*'),
                           (pathlib.Path('/var/lib/vps-web'), '*.before-*')):
    if directory.is_symlink():
        raise ValueError('历史备份目录不可为符号链接')
    for item in directory.glob(pattern):
        if not re.fullmatch(r'(?:authorized_keys|known_hosts)\.before-web-grant-\d+|hosts\.before-(?:meta-sync|web-grant|web-revoke)-\d+\.json', item.name):
            continue
        if item.is_symlink() or not item.is_file() or item.stat().st_nlink != 1:
            raise ValueError('历史备份路径异常 ' + item.name)
        item.unlink()
        removed.append(item.name)
print(json.dumps({'removed_count': len(removed), 'kept_panel_backups': [p.name for p in updates[:1]]}))
"""
    res = ctx.subprocess.run(
        ctx.ssh_command(target) + ["python3 -"], input=clean_script, capture_output=True, text=True, timeout=30, check=True
    )
    summary = json.loads(res.stdout.strip().splitlines()[-1])
    wa = target.get("web_access") or {}
    if wa.get("previous") or wa.get("panel_id") == source["id"]:
        import web_access
        wa = web_access.clear_previous(target, wa)
    if wa.get("panel_id") == source["id"]:
        if wa.get("target_id") != target["id"] or not wa.get("public_key"):
            raise ValueError("原网站授权回执与目标机不匹配，已停止交接")
        if wa.get("state") != "revoked":
            web_access.remove_authorized_key_from_target(target, wa["public_key"])
        web_access.save(target, None)
        summary["old_grant_cleared"] = True
    return summary


def demote_source_to_clean_node(ctx, source):
    """Remove website runtime files only. A demoted node remains in service."""
    status = ctx.ssh_run(source, {"action": "status"})
    if not status.get("installed") or not isinstance(status.get("node"), dict):
        raise RuntimeError("旧机节点配置缺失，保留网站并暂停交接")
    node = status["node"]
    clean_script = r"""
import json, pathlib, shutil, subprocess
def state(svc, prop):
    result = subprocess.run(['systemctl', 'show', svc, '-p', prop, '--value'],
                            capture_output=True, text=True, timeout=8)
    if result.returncode not in (0, 4):
        result.check_returncode()
    return result.stdout.strip()
for svc in ('vps-web', 'nginx', 'certbot.timer', 'infra-backup.timer'):
    load = state(svc, 'LoadState')
    if load == 'loaded':
        subprocess.run(['systemctl', 'disable', '--now', svc], capture_output=True, check=True, timeout=20)
    if load not in ('loaded', 'not-found') or state(svc, 'ActiveState') != 'inactive':
        raise RuntimeError('旧站服务未停止 ' + svc)
infra_compose = pathlib.Path('/opt/infra/docker-compose.yml')
if infra_compose.is_file():
    if subprocess.run(['docker', 'compose', 'version'], capture_output=True, text=True, timeout=15).returncode == 0:
        ccmd = ['docker', 'compose']
    elif shutil.which('docker-compose'):
        ccmd = ['docker-compose']
    else:
        raise RuntimeError('未检测到可用的 Docker Compose')
    subprocess.run([*ccmd, '-f', str(infra_compose), 'down'], capture_output=True, check=True, timeout=60)
for d in ('/opt/vps-control', '/var/lib/vps-web', '/var/www/vps-acme'):
    dp = pathlib.Path(d)
    if dp.is_symlink() or not dp.is_dir():
        dp.unlink(missing_ok=True)
    else:
        shutil.rmtree(dp)
for f in (
    '/etc/nginx/conf.d/vps-site.conf',
    '/etc/nginx/conf.d/vault.conf',
    '/etc/nginx/conf.d/vault-acme.conf',
    '/etc/nginx/streams-enabled/vps-stream.conf',
    '/etc/systemd/system/nginx.service.d/50-vps-recovery.conf',
    '/etc/systemd/system/vps-web.service',
    '/etc/sudoers.d/vps-control-web',
    '/usr/local/sbin/vps-control-helper',
    '/etc/vps-control/listener.json',
    '/etc/vps-control/staged-website.json',
):
    pathlib.Path(f).unlink(missing_ok=True)
conf_d = pathlib.Path('/etc/nginx/conf.d')
if conf_d.is_dir():
    for site_conf in sorted(conf_d.glob('*.conf')):
        if site_conf.is_symlink() or not site_conf.is_file():
            continue
        if site_conf.name.startswith('apps-') or '127.0.0.1:8080' in site_conf.read_text(encoding='utf-8', errors='replace'):
            site_conf.unlink(missing_ok=True)
stream_d = pathlib.Path('/etc/nginx/streams-enabled')
if stream_d.is_dir():
    for st_conf in sorted(stream_d.glob('*.conf')):
        if st_conf.is_symlink() or not st_conf.is_file():
            continue
        st_txt = st_conf.read_text(encoding='utf-8', errors='replace')
        if 'ssl_preread' in st_txt or '127.0.0.1:9443' in st_txt:
            st_conf.unlink(missing_ok=True)
subprocess.run(['systemctl', 'daemon-reload'], capture_output=True, check=True, timeout=20)
print(json.dumps({'cleaned': True, 'removed_backups': 0}))
"""
    res = ctx.subprocess.run(
        ctx.ssh_command(source) + ["python3 -"], input=clean_script, capture_output=True, text=True, timeout=45, check=True
    )
    summary = json.loads(res.stdout.strip().splitlines()[-1])
    if summary.get("cleaned") is not True:
        raise RuntimeError("未确认旧站文件已清理，暂停交接")
    applied = ctx.ssh_run(source, {
        "action": "configure",
        "name": node.get("name", source.get("name", "node")),
        "endpoint": source["host"],
        "ipv6_endpoint": "",
        "port": node.get("port", 443),
        "sni": node.get("sni", "www.microsoft.com"),
    })
    summary["node_active"] = bool(applied.get("active"))
    summary["node_endpoint"] = applied.get("node", {}).get("endpoint")
    if (not summary["node_active"] or summary["node_endpoint"] != source["host"]
            or applied["node"].get("ipv6_endpoint")):
        raise RuntimeError("旧机节点未正常启动或入口异常，暂停交接")
    presence = ctx.ssh_run(source, {"action": "website_presence"})["presence"]
    summary["website_presence"] = presence
    if presence != "absent":
        raise RuntimeError(f"旧服务器网站清理后状态仍为 {presence}，请核查残留文件")
    return summary


def transfer_node_grants_after_cutover(ctx, source, target):
    """Authorize new website target to manage the demoted source and any third-party nodes."""
    import web_access
    inventory = ctx.load_hosts()["hosts"]
    fresh_target = next(h for h in inventory if h["id"] == target["id"])
    fresh_source = next((h for h in inventory if h["id"] == source["id"]), None)
    candidates = []
    if fresh_source and fresh_source["id"] != fresh_target["id"]:
        candidates.append(fresh_source)
    for item in inventory:
        if item["id"] in (fresh_target["id"], source["id"]):
            continue
        receipt = item.get("web_access") or {}
        if source["id"] in (receipt.get("panel_id"), (receipt.get("previous") or {}).get("panel_id")):
            candidates.append(item)

    granted = []
    errors = []
    for node_host in candidates:
        try:
            receipt = node_host.get("web_access") or {}
            if receipt.get("previous") and receipt.get("panel_id") == fresh_target["id"] and receipt.get("state") == "authorized":
                web_access.clear_previous(node_host, receipt)
            else:
                web_access.grant(fresh_target, node_host, replace_old_panel=True)
            granted.append(node_host["id"])
        except Exception as exc:
            errors.append({"host_id": node_host["id"], "error": str(exc)})
    return {"granted": granted, "errors": errors}


def handover_after_cutover(ctx, source, target):
    """Run post-cutover migration handover: clean target, demote source, and re-grant subscription nodes."""
    result = {"ok": True, "steps": []}
    try:
        target_clean = ctx.cleanup_target_after_cutover(source, target)
        result["target_cleanup"] = target_clean
        result["steps"].append("已清理新服务器过渡演练文件与多余历史备份")
    except Exception as exc:
        result["ok"] = False
        result["target_cleanup"] = {"error": str(exc)}
        result["steps"].append("新站清理或旧授权撤销失败，保留旧站，待重试交接")
        return result
    try:
        demote = ctx.demote_source_to_clean_node(source)
        result["source_demotion"] = demote
        result["steps"].append(f"已清理旧服务器网站并降级为纯净订阅节点（地址已更新为 {source['host']}）")
    except Exception as exc:
        result["ok"] = False
        result["source_demotion"] = {"error": str(exc)}
        return result
    try:
        grants = ctx.transfer_node_grants_after_cutover(source, target)
        result["grants"] = grants
        if grants["granted"]:
            result["steps"].append("已将旧服务器及跨机节点授权接入新站订阅清单（新站本机保持为默认节点）")
        if grants["errors"]:
            result["ok"] = False
    except Exception as exc:
        result["ok"] = False
        result["grants"] = {"granted": [], "errors": [{"error": str(exc)}]}
    if result["ok"]:
        try:
            obsolete, _ = retirement.migration_files(ctx, lambda row: (
                row.get("source_id") == target["id"] and row.get("target_id") == source["id"]
                and row.get("state") == "completed" and (row.get("handover") or {}).get("ok") is True))
            for path in obsolete:
                path.unlink(missing_ok=True)
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            result["ok"] = False
            result["steps"].append("历史迁移快照清理未完成，请核对后重试：" + str(exc))
    return result


def _https_get_check(address, host_sni, path, *, expect_json=False, expect_healthy=False):
    for attempt in range(3):
        connection = http.client.HTTPSConnection(host_sni, timeout=12)
        connection._create_connection = lambda _address, *args: socket.create_connection((address, 443), *args)
        try:
            connection.request("GET", path, headers={"Host": host_sni})
            response = connection.getresponse()
            if response.status != 200:
                return False
            raw = response.read(256 * 1024)
            if expect_json or expect_healthy:
                parsed = json.loads(raw.decode("utf-8"))
                if expect_healthy and not (isinstance(parsed, dict) and parsed.get("healthy") is True):
                    return False
            return True
        except (TimeoutError, OSError, ValueError, http.client.HTTPException):
            if attempt < 2:
                time.sleep(1)
        finally:
            connection.close()
    return False


def _extra_app_domains(info, domain):
    return [
        f"{str(sub).strip().lower()}.{domain}"
        for sub in (info.get("infra_subdomains") or ())
        if isinstance(sub, str) and sub.strip().lower() not in ("", "@", "node", "v6", "vault")
    ]


def _call_target_website_https(ctx, address, *, domain=None, vault_domain=None, app_domains=None):
    resolved_domain = domain or _resolve_migration_domain(ctx, fallback="example.com")
    if app_domains:
        try:
            return ctx.target_website_https(address, domain=resolved_domain, vault_domain=vault_domain, app_domains=app_domains)
        except TypeError:
            if not ctx.target_website_https(address, domain=resolved_domain, vault_domain=vault_domain):
                return False
            for adom in app_domains:
                if not _https_app_check(address, adom):
                    return False
            return True
    if vault_domain:
        return ctx.target_website_https(address, domain=resolved_domain, vault_domain=vault_domain)
    return ctx.target_website_https(address)


def _https_app_check(address, app_domain):
    low = str(app_domain or "").lower()
    if low.startswith("notify.") or "ntfy" in low:
        return _https_get_check(address, app_domain, "/v1/health", expect_json=True, expect_healthy=True)
    if low.startswith("stats.") or "goatcounter" in low:
        return _https_get_check(address, app_domain, "/status", expect_json=False)
    return _https_get_check(address, app_domain, "/", expect_json=False)


def target_website_https(address, *, domain="example.com", vault_domain=None, app_domains=None):
    for path in ("/", "/panel/login"):
        if not _https_get_check(address, domain, path):
            return False
    if vault_domain:
        if not _https_get_check(address, vault_domain, "/alive", expect_json=True):
            return False
    for app_dom in (app_domains or ()):
        if not _https_app_check(address, app_dom):
            return False
    return True


def retirement_check(ctx, source, target):
    if source["id"] == target["id"]:
        raise ValueError("接替主机必须与待退役主机不同")
    try:
        old_ip = ipaddress.ip_address(source["host"])
        new_ip = ipaddress.ip_address(target["host"])
    except ValueError:
        raise ValueError("退役检查需要两台主机登记的公网 IP") from None
    if any(not address.is_global or address.is_multicast for address in (old_ip, new_ip)):
        raise ValueError("退役检查只接受公网 IP")
    if old_ip == new_ip:
        raise ValueError("两条主机记录指向同一公网 IP")
    new_address = str(new_ip)
    checks = []

    def record(label, ok, detail):
        checks.append({"label": label, "ok": ok, "detail": detail})

    try:
        target_state = ctx.ssh_run(target, {"action": "inspect_retirement"})
    except (OSError, ValueError, RuntimeError, ctx.subprocess.SubprocessError):
        target_state = {}
    ep_hint = str(target_state.get("node_endpoint") or "").strip().lower().rstrip(".")
    inferred_domain = ""
    if ep_hint.startswith(("node.", "node-")):
        inferred_domain = ep_hint[5:]
    domain = _resolve_migration_domain(ctx, fallback=inferred_domain)
    node_domain = f"node.{domain}" if domain else ""

    if domain:
        for name in (domain, node_domain):
            try:
                addresses = ctx.public_addresses(name)
                record(name + " DNS", addresses == {new_address},
                       "解析至 " + (", ".join(sorted(addresses)) or "无地址"))
            except (OSError, RuntimeError, ValueError):
                record(name + " DNS", False, "公网解析未能验证")
    try:
        website_ready = ctx.target_website_https(new_address)
    except (OSError, http.client.HTTPException):
        website_ready = False
    record("接替机 HTTPS", website_ready, "主页与登录页均通过" if website_ready else "无法验证可信 HTTPS 的主页和登录页")
    if target_state.get("ipv6_endpoint") and domain:
        v6_fqdn = f"v6.{domain}"
        try:
            expected = cutover_targets(target_state, domain, node_domain, new_address)
            addresses = ctx.public_addresses(v6_fqdn)
            record(v6_fqdn + " DNS", addresses == {expected[v6_fqdn]},
                   "解析至 " + (", ".join(sorted(addresses)) or "无地址"))
        except (OSError, RuntimeError, ValueError) as exc:
            record(v6_fqdn + " DNS", False, str(exc))
    if target_state.get("infra_subdomains") and domain:
        norm_subs = [str(sub).strip().lower() for sub in target_state["infra_subdomains"]]
        has_vault = "vault" in norm_subs
        vault_fqdn = f"vault.{domain}" if has_vault else None
        for clean_sub in norm_subs:
            if not clean_sub or clean_sub in ("@", "node", "v6"):
                continue
            fqdn = f"{clean_sub}.{domain}"
            try:
                addresses = ctx.public_addresses(fqdn)
                record(fqdn + " DNS", addresses == {new_address},
                       "解析至 " + (", ".join(sorted(addresses)) or "无地址"))
            except (OSError, RuntimeError, ValueError):
                record(fqdn + " DNS", False, "公网解析未能验证")
        record("接替机基础设施容器", bool(target_state.get("infra_active")),
               "检查 docker 与 /opt/infra 容器运行健康")
        extra_apps = _extra_app_domains(target_state, domain)
        try:
            infra_https_ok = _call_target_website_https(
                ctx, new_address, domain=domain, vault_domain=vault_fqdn, app_domains=extra_apps or None
            )
        except (OSError, http.client.HTTPException, TypeError):
            vault_part = _https_get_check(new_address, vault_fqdn, "/alive", expect_json=True) if vault_fqdn else True
            infra_https_ok = vault_part and all(
                _https_app_check(new_address, adom) for adom in extra_apps
            )
        if has_vault:
            record("接替机密码库 HTTPS", bool(infra_https_ok),
                   (f"{vault_fqdn} 及全部托管应用 HTTPS 校验通过" if extra_apps else f"{vault_fqdn} /alive 校验通过")
                   if infra_https_ok else f"无法验证 {vault_fqdn} 或托管应用 HTTPS")
        elif extra_apps:
            record("接替机托管应用 HTTPS", bool(infra_https_ok),
                   f"全部托管应用（{', '.join(extra_apps)}）HTTPS 校验通过"
                   if infra_https_ok else "无法验证托管应用 HTTPS")
    if target_state.get("route_tuning_sha256"):
        record("接替机路由调优", bool(target_state.get("route_tuning_active")), "检查 vps-route-tuning.service")
    record("接替机持久服务", bool(target_state.get("services_active")), "检查 Nginx、网站后台和节点")
    record("接替机订阅来源", bool(target_state.get("local_subscription")), "接替机须从本机节点提供订阅")
    valid_endpoints = {new_address} | ({node_domain} if node_domain else set())
    record("订阅发布的节点地址", target_state.get("node_endpoint") in valid_endpoints,
           "订阅中的节点地址须与接替主机或已核对的节点域名一致")
    try:
        ctx.ssh_run(source, {"action": "inspect_migration"})
        record("待退役主机控制通道", True, "仍可连接，适合先撤销旧授权")
    except (OSError, ValueError, RuntimeError, ctx.subprocess.SubprocessError):
        record("待退役主机控制通道", False, "无法连接，需核对授权撤销或商家救援状态")
    return {
        "checks": checks,
        "ready_for_review": all(item["ok"] for item in checks),
        "managed_key": bool(ctx.managed_key_path(source)),
    }


def encrypted_key_copies(ctx):
    if runtime_env.is_hosted_mode():
        return {"ok": False, "detail": "请在 Mac 本地核对原件和加密副本"}
    passfile = ctx.DATA / "backup-passphrase.txt"
    originals = [Path(h["identity"]) for h in ctx.load_hosts()["hosts"] if h.get("identity")]
    if not originals or not all(p.is_file() and not p.is_symlink() for p in originals):
        return {"ok": False, "detail": "管理私钥原件不完整"}
    if passfile.is_symlink() or not passfile.is_file():
        return {"ok": False, "detail": "管理密钥备份口令不可用"}
    tool = ctx.backup_tool()
    expected = {hashlib.sha256(p.read_bytes()).digest() for p in originals}
    archive = ctx.DATA / "ssh-keys-current.tar.gz.enc"
    if archive.is_file() and not archive.is_symlink():
        try:
            with tarfile.open(fileobj=io.BytesIO(tool.decrypt_bytes(archive, passfile))) as saved:
                copies = {
                    hashlib.sha256(saved.extractfile(item).read()).digest()
                    for item in saved.getmembers() if item.isfile()
                }
        except (tarfile.TarError, OSError, ValueError, RuntimeError, EOFError, ctx.subprocess.SubprocessError):
            return {"ok": False, "detail": "现役管理密钥备份解密或校验失败"}
        if expected <= copies:
            return {"ok": True, "archive": str(archive), "detail": "所有 Mac 管理私钥均有可解密的一致副本"}
    return {"ok": False, "detail": "未找到覆盖当前管理私钥的可解密副本"}


def original_admin_password(ctx, host_id, record):
    import hosted
    candidates = []
    path = ctx.DATA / ("first-website-" + host_id + ".txt")
    if path.is_file():
        candidates.append(json.loads(path.read_text())["password"])
    path = ctx.DATA / "远程控制台登录.txt"
    if path.is_file():
        candidates += [
            line.removeprefix("初始密码：").strip()
            for line in path.read_text().splitlines()
            if line.startswith("初始密码：")
        ]
    for password in candidates:
        if hosted.verify_password(password, record):
            return password
    raise ValueError("本机没有与备份匹配的原管理员密码，不能完成原登录验收")


def retirement_workflow(ctx, source, target, *, revoke=False, copies_confirmed=False, verification_identity=None):
    verifier = source
    if verification_identity:
        runtime_env.require_local_mode("独立密钥复核请在 Mac 本地执行")
        verifier = dict(source, identity=str(Path(verification_identity).expanduser().resolve()))
        if not Path(verifier["identity"]).is_file():
            raise ValueError("找不到独立复核私钥")
    result = ctx.retirement_check(verifier, target)
    report = ctx.migration_report(source, target)
    copies = ctx.encrypted_key_copies()
    records = {}
    for label, host in (("source", verifier), ("target", target)):
        try:
            records[label] = ctx.ssh_run(host, {"action": "inspect_retirement"}).get("panel_records", [])
        except (OSError, ValueError, RuntimeError, ctx.subprocess.SubprocessError):
            records[label] = None
    inventory_ok = (
        records["source"] is not None and records["target"] is not None
        and all(h.get("local") for h in records["source"])
        and any(h.get("local") and h.get("host") == target["host"] for h in records["target"])
        and all(h.get("host") != source["host"] for h in records["target"])
    )
    archive = Path(report["archive"]) if report and report.get("archive") else None
    backup_ok = bool(
        report and report.get("state") == "completed" and (report.get("handover") or {}).get("ok") is True
        and report.get("source_id") == source["id"] and report.get("target_id") == target["id"]
        and archive and archive.parent.resolve() == ctx.DATA.resolve() and not archive.is_symlink()
        and archive.is_file() and hashlib.sha256(archive.read_bytes()).hexdigest() == report.get("archive_sha256")
    )
    safe = False
    reason = "须先完成交接、核验备份并使用独立托管密钥"
    if backup_ok and ctx.managed_key_path(source) and not source.get("web_access"):
        try:
            retirement.check_retirement(ctx, source, verifier)
            safe = True
            reason = "已检查网站、订阅与密钥归属"
        except (OSError, ValueError, RuntimeError, ctx.subprocess.SubprocessError) as exc:
            reason = str(exc)
    result.update(key_copies=copies, panel_records=records, checklist=[
        {"label": "接替机切换验收", "ok": result["ready_for_review"], "detail": "两条 DNS、可信 HTTPS、持久服务和订阅均须通过"},
        {"label": "交接与整站加密备份", "ok": backup_ok, "detail": "交接成功、匹配本次源/目标且归档哈希一致"},
        {"label": "Mac 原钥与加密副本", "ok": copies["ok"], "detail": copies["detail"]},
        {"label": "两边面板记录", "ok": inventory_ok, "detail": "旧面板无外部待撤授权；新面板使用自己的本机记录"},
        {"label": "旧机退役保护", "ok": safe, "detail": reason},
        {"label": "旧机在线撤钥", "ok": source.get("retirement", {}).get("state") == "revoked", "detail": "断线时保留未确认状态，可用独立管理密钥重试核对"},
        {"label": "商家销毁实例", "ok": False, "detail": "撤钥与备份复核完成后，另行确认商家销毁"},
    ])
    result["can_revoke"] = all(item["ok"] for item in result["checklist"][:-2])
    if not revoke:
        return result
    if runtime_env.is_hosted_mode() or not copies_confirmed:
        raise ValueError("请在 Mac 本地明确确认归档及解密口令已异地保管")
    if not result["can_revoke"]:
        raise ValueError("退役清单仍有阻塞项，未撤销旧机管理钥匙")
    script = ctx.BASE.parent.parent / "work/deploy_web.py"
    checked = ctx.subprocess.run(
        [sys.executable, "-B", str(script), "--source", source["id"], "--target", target["id"],
         "--archive", report["archive"], "--mode", "verify"],
        env=dict(os.environ, VPS_CONTROL_DATA=str(ctx.DATA)),
        capture_output=True, text=True, timeout=150,
    )
    if checked.returncode:
        raise ValueError("撤钥前原管理员、原订阅或真实出口复验失败")
    retirement.check_retirement(ctx, source, verifier)
    value = ctx.load_hosts()
    old = next(h for h in value["hosts"] if h["id"] == source["id"])
    identity = Path(source["identity"])
    digest = hashlib.sha256(identity.read_bytes()).hexdigest()
    old["retirement"] = {"state": "unknown", "updated_at": int(time.time()), "identity_sha256": digest}
    ctx.save_hosts(value)
    ctx.revoke_managed_key(verifier, identity)
    old["retirement"] = {"state": "revoked", "updated_at": int(time.time()), "target_id": target["id"],
                         "identity_sha256": digest}
    ctx.save_hosts(value)
    return {"state": "revoked", "detail": "旧机管理公钥已撤销；Mac 原件保留，商家销毁仍需另行确认"}


def migration_path(ctx, source, target):
    key = hashlib.sha256((source["id"] + "\0" + target["id"]).encode()).hexdigest()[:24]
    return ctx.DATA / ("website-migration-" + key + ".json")


def migration_report(ctx, source, target):
    path = ctx.migration_path(source, target)
    if not path.is_file():
        return None
    report = json.loads(path.read_text())
    binding = {h["id"]: [h["host"], h["port"], h.get("host_key_alias")] for h in (source, target)}
    if report.get("binding") != binding:
        raise ValueError("主机连接参数已变更，请核对原迁移记录")
    if report["state"] == "running" and str(path) not in ctx.MIGRATION_THREADS:
        report["state"] = "interrupted"
    return report


def start_website_migration(ctx, source, target):
    runtime_env.require_local_mode("整站向导需在 Mac 本地面板运行，私钥原件留在 Mac")
    if source["id"] == target["id"] or source["host"] == target["host"]:
        raise ValueError("源机和目标机必须不同")
    if not all(h.get("host_key_alias") for h in (source, target)):
        raise ValueError("两台主机均须固定已确认的指纹")
    script = ctx.BASE.parent.parent / "work/deploy_web.py"
    if not script.is_file():
        raise ValueError("请从完整项目目录启动本地面板")
    path = ctx.migration_path(source, target)
    previous = ctx.migration_report(source, target)
    if str(path) in ctx.MIGRATION_THREADS:
        return previous
    if previous and previous.get("state") == "completed":
        if (previous.get("handover") or {}).get("ok") is not True:
            raise ValueError("上次整站迁移交接未完成，请先重试交接")
        if previous.get("archive"):
            raise ValueError("已有完成迁移的快照，请先核对反向交接记录，避免覆盖")
        previous = None
    report = previous or {
        "source_id": source["id"],
        "target_id": target["id"],
        "binding": {h["id"]: [h["host"], h["port"], h.get("host_key_alias")] for h in (source, target)},
        "steps": [],
    }
    report.pop("error", None)
    report.update(state="running", updated_at=int(time.time()))
    runtime_env.atomic_write_json(path, report)
    ctx.MIGRATION_THREADS.add(str(path))

    def migrate():
        def save(phase):
            report.update(phase=phase, updated_at=int(time.time()))
            runtime_env.atomic_write_json(path, report)

        def run_task(mode):
            result = ctx.subprocess.run(
                [sys.executable, "-B", str(script), "--source", source["id"],
                 "--target", target["id"], "--archive", report["archive"], "--mode", mode],
                env=dict(os.environ, VPS_CONTROL_DATA=str(ctx.DATA)),
                capture_output=True, text=True, timeout=680,
            )
            if result.returncode:
                raise RuntimeError(result.stderr.strip()[-1000:] or "恢复子任务失败")
            return json.loads(result.stdout)

        try:
            save("preflight")
            target_network = ctx.ssh_run(target, {"action": "inspect_migration"})
            site_check = ctx.ssh_run(target, {"action": "website_presence"})
            original = ctx.ssh_run(source, {"action": "inspect_retirement"})
            domain = _resolve_migration_domain(ctx)
            if not domain:
                ep = str(original.get("node_endpoint") or "").strip().lower().rstrip(".")
                domain = ep[5:] if ep.startswith(("node.", "node-")) else ""
            if not domain:
                raise ValueError("未找到站点主域名：请先配置 site.json、VPS_CONTROL_ORIGIN 或 DNSPod 主域名")
            cutover_targets(dict(target_network, ipv6_endpoint=original.get("ipv6_endpoint")),
                            domain, f"node.{domain}", target["host"])
            if not report.get("restore_started") and site_check.get("presence") != "absent":
                raise ValueError("目标已有网站或状态未确认，拒绝覆盖")
            if "archive" not in report:
                save("backup")
                report.update(ctx.verified_offsite_backup(source))
                report["archive_sha256"] = hashlib.sha256(Path(report["archive"]).read_bytes()).hexdigest()
                report["steps"].append("加密备份已创建并解密核验")
            elif hashlib.sha256(Path(report["archive"]).read_bytes()).hexdigest() != report["archive_sha256"]:
                raise ValueError("归档内容已变化，拒绝继续")
            if "isolated" not in report:
                save("isolation")
                report["isolated"] = run_task("rehearse")["checks"]
                report["steps"].append("原证书、原登录、原订阅和 443 分流隔离验证通过")
            needs_stage = (not report.get("restore_started")) or (
                "restore" not in report and site_check.get("presence") == "absent"
            )
            if needs_stage:
                report["restore_started"] = True
                save("restore")
                restored = run_task("stage")
                report["restore"] = restored["restore"]
                report["checks"] = restored["checks"]
            else:
                save("verification")
                report["checks"] = run_task("verify")["checks"]
            info = verify_migration_network(ctx, source, target, domain)
            report.update(ipv6_endpoint=info.get("ipv6_endpoint") or "",
                          target_ipv6=info.get("public_ipv6") if info.get("ipv6_endpoint") else None,
                          infra_subdomains=list(info.get("infra_subdomains") or []),
                          route_tuning_active=bool(info.get("route_tuning_active")))
            if info.get("ipv6_endpoint"):
                report["steps"].append(f"目标机本地 IPv6 网站 HTTPS 自检通过，切流时同步 v6.{domain} AAAA → {info['public_ipv6']}")
            if info.get("route_tuning_active"):
                report["steps"].append("目标路由调优服务已运行")
            report["state"] = "awaiting_confirmation"
            report["verified_at"] = int(time.time())
            report["steps"] = list(dict.fromkeys(report["steps"] + [
                "目标持久服务、可信 HTTPS、原管理员、原订阅、443 分流和真实出口通过",
                "停在确认切换；生产 DNS 与订阅来源未改变",
            ]))
            save("confirm_cutover")
        except (OSError, ValueError, RuntimeError, ctx.subprocess.SubprocessError) as error:
            report.update(state="failed", error=str(error)[-1200:])
            runtime_env.atomic_write_json(path, report)

    def execute():
        try:
            with ctx.LOCK, retirement.inventory_lock(ctx, wait=True):
                if path.is_symlink() or json.loads(path.read_text()) != report:
                    raise ValueError("迁移记录已变化，终止旧任务")
                migrate()
        except (OSError, ValueError) as error:
            # Without the lock we cannot write the report. Readers will see an interrupted task.
            print(f"整站迁移中断，请核对清单及记录后重试。{error}", file=sys.stderr)
        finally:
            ctx.MIGRATION_THREADS.discard(str(path))

    threading.Thread(target=execute, name="website-migration", daemon=True).start()
    return dict(report)
