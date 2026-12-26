#!/usr/bin/env python3
"""Restore a verified backup on an isolated, already authorized test VPS."""
import argparse
import gzip
import hashlib
import io
import json
import re
import shlex
import subprocess
import sys
import tarfile
from pathlib import Path

import backup_offsite as backup

sys.path.insert(0, str(backup.CONTROL_DIR))
import app
import hosted
import release_manifest

RUNNER = Path(__file__).with_name("restore_on_target.py")
APP_NGINX_CONF_RE = re.compile(r"^etc/nginx/conf\.d/apps-[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.conf$")


def archive_admin_password(host_id, record, password=None):
    if password is None:
        return app.original_admin_password(host_id, record)
    if not hosted.verify_password(password, record):
        raise ValueError("输入的管理员密码与备份记录不匹配")
    return password


def build_payload(archive, binary, target=None, cross_host_plan=None, *, admin_password=None):
    disaster = binary is None
    if disaster:
        plaintext = backup.decrypt_bytes(archive, app.DATA / "backup-passphrase.txt", require_authenticated=True)
    else:
        plaintext = backup.decrypt_bytes(archive, app.DATA / "backup-passphrase.txt")
    report = backup.verify_archive(plaintext)
    if not report["ok"]:
        raise ValueError("离机归档未通过校验")
    allowed = {name.lstrip("/") for name in backup.REMOTE_FILES} | {
        "meta/vps-inventory.json", "meta/dns-records.json",
    }
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as saved, \
            tarfile.open(fileobj=out, mode="w:gz") as restored:
        def add(name, content, mode=0o600):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), mode
            restored.addfile(info, io.BytesIO(content))

        members = saved.getmembers()
        if len({item.name for item in members}) != len(members):
            raise ValueError("离机归档包含重复文件")
        if disaster:
            manifest = backup.disaster_manifest(saved)
            binary = saved.extractfile(backup.DISASTER_BINARY).read()
            add("disaster-architecture", manifest["architecture"].encode())
        for item in members:
            if disaster and item.name in manifest["sha256"]:
                if item.name.startswith(backup.PANEL_PREFIX):
                    name = item.name.removeprefix(backup.PANEL_PREFIX)
                    add("source/" + name, saved.extractfile(item).read(),
                        0o755 if name in release_manifest.EXECUTABLE_FILES else 0o644)
                elif item.name.startswith(backup.INFRA_PREFIX):
                    add("infra/" + item.name, saved.extractfile(item).read(), item.mode)
                continue
            if disaster and item.name == backup.DISASTER_MANIFEST:
                continue
            if item.name.startswith(backup.INFRA_PREFIX):
                if not item.isfile() or ".." in Path(item.name).parts:
                    raise ValueError("离机归档包含异常 Infra 文件路径")
                add("infra/" + item.name, saved.extractfile(item).read(), item.mode)
                continue
            if (
                (item.name not in allowed
                 and not item.name.startswith("etc/letsencrypt/")
                 and not (item.name.startswith("etc/nginx/conf.d/") and item.name.endswith(".conf"))
                 and not (item.name.startswith("etc/nginx/streams-enabled/") and item.name.endswith(".conf"))
                 and not APP_NGINX_CONF_RE.fullmatch(item.name))
                or not item.isfile()
                or ".." in Path(item.name).parts
            ):
                raise ValueError("离机归档包含超出恢复范围的内容")
            add("snapshot/" + item.name, saved.extractfile(item).read(), item.mode)
        record = json.load(saved.extractfile('var/lib/vps-web/admin.json'))
        inventory = json.load(saved.extractfile('var/lib/vps-web/hosts.json'))['hosts']
        host_id = next(h['id'] for h in inventory if h.get('local'))
        add('test-login', archive_admin_password(host_id, record, admin_password).encode())
        if not disaster:
            for name in release_manifest.panel_runtime_files(app.BASE):
                add("source/" + name, (app.BASE / name).read_bytes(),
                    0o755 if name in release_manifest.EXECUTABLE_FILES else 0o644)
        add(RUNNER.name, RUNNER.read_bytes())
        add("xray", binary, 0o755)
        add("restore_service.py", RUNNER.with_name("restore_service.py").read_bytes())
        if target is not None:
            add("target.json", json.dumps({k: target[k] for k in ("id", "name", "host", "port", "user")}).encode())
        if cross_host_plan is not None:
            add("cross-host-plan.json", json.dumps(cross_host_plan).encode())
    return out.getvalue()


def source_binary(source):
    command = app.ssh_command(source)
    checksum = subprocess.run(command + ["sha256sum /usr/local/bin/xray"],
                              check=True, capture_output=True, timeout=20).stdout.split()[0]
    checksum_hex = checksum.decode("ascii", errors="ignore").lower()
    cache_path = None
    if len(checksum_hex) == 64 and all(c in "0123456789abcdef" for c in checksum_hex):
        cache_dir = app.DATA / "xray-cache"
        cache_path = cache_dir / f"{checksum_hex}.bin"
        if cache_path.is_file():
            cached = cache_path.read_bytes()
            if 0 < len(cached) <= 64 * 1024 * 1024 and hashlib.sha256(cached).hexdigest().encode() == checksum:
                return cached
    gz = subprocess.run(command + ["gzip -c /usr/local/bin/xray | head -c 67108865"],
                        capture_output=True, timeout=240)
    if gz.returncode == 0 and gz.stdout:
        try:
            binary = gzip.decompress(gz.stdout)
        except OSError:
            binary = b""
    else:
        binary = subprocess.run(command + ["head -c 67108865 /usr/local/bin/xray"],
                                check=True, capture_output=True, timeout=240).stdout
    if not 0 < len(binary) <= 64 * 1024 * 1024 or hashlib.sha256(binary).hexdigest().encode() != checksum:
        raise ValueError("源机程序校验失败")
    if cache_path is not None:
        cache_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = cache_path.with_suffix(".tmp")
        tmp.write_bytes(binary)
        tmp.chmod(0o600)
        tmp.replace(cache_path)
    return binary


def rehearse(source, target, archive, cross_host_plan=None, *, disaster=False, admin_password=None):
    if source["id"] == target["id"] or target.get("local"):
        raise ValueError("请选择另一台已接入的空白 VPS")
    if not target.get("host_key_alias"):
        raise ValueError("目标机缺少独立验证的 SSH 指纹，请重新接入")
    info = app.ssh_run(target, {"action": "inspect_migration"})
    if not (info["os"] or "").startswith(("Debian GNU/Linux 12", "Debian GNU/Linux 13")):
        raise ValueError("请选择没有已有网站的 Debian 12 或 13 演练主机")
    site_check = app.ssh_run(target, {"action": "website_presence"})
    if site_check.get("presence") not in (None, "absent"):
        raise ValueError("目标已有网站或状态未确认，拒绝在在用网站运行隔离演练")
    binary = None if disaster else source_binary(source)
    payload = build_payload(archive, binary, target, cross_host_plan=cross_host_plan, admin_password=admin_password)
    plain = backup.decrypt_bytes(archive, app.DATA / "backup-passphrase.txt")
    with tarfile.open(fileobj=io.BytesIO(plain)) as tf:
        node_domain = json.load(tf.extractfile("etc/vps-control/state.json")).get("endpoint") or ""
        if not node_domain:
            raise ValueError("归档 state.json 缺少 endpoint，无法推导演练域名")
        site_domain = ""
        if "var/lib/vps-web/site.json" in tf.getnames():
            try:
                site_domain = str(json.load(tf.extractfile("var/lib/vps-web/site.json")).get("domain") or "").strip().lower().rstrip(".")
            except (ValueError, KeyError, TypeError):
                site_domain = ""
    domain = site_domain or (node_domain[5:] if node_domain[:5] in ("node.", "node-") else node_domain)
    script = "DOMAIN=" + repr(domain) + "\nNODE_DOMAIN=" + repr(node_domain) + "\n" + RUNNER.read_text()
    result = subprocess.run(app.ssh_command(target) + ["python3 -B -c " + shlex.quote(script)],
                            input=payload, capture_output=True, timeout=280)
    checks = [line for line in result.stdout.decode(errors="replace").splitlines() if line]
    if result.returncode or not checks or checks[-1] != "临时配置、证书及工具已清理。":
        raise RuntimeError("目标机隔离恢复未通过；已通过的步骤：" + " ".join(checks)[-500:])
    return checks


def main():
    parser = argparse.ArgumentParser(description="通过已固定指纹的 SSH 隔离演练整站恢复")
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    try:
        checks = rehearse(app.host_by_id(args.source), app.host_by_id(args.target), args.archive)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps({"checks": checks}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
