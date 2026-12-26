#!/usr/bin/env python3
"""Create and verify AES-256-CBC (PBKDF2) encrypted offsite backups without leaving plaintext on disk."""
import argparse
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
if str(CONTROL_DIR) not in sys.path:
    sys.path.insert(0, str(CONTROL_DIR))
from disaster_archive import (
    DISASTER_BINARY,
    DISASTER_HEADER,
    DISASTER_MANIFEST,
    INFRA_PREFIX,
    INFRA_REQUIRED_FILES,
    KNOWN_INFRA_SQLITE_DB_FILES,
    PANEL_PREFIX,
    REMOTE_FILES,
    REQUIRED_BACKUP_MEMBERS,
    _extract_conf_domain,
    _is_valid_admin_record,
    _parse_compose_services_ports,
    disaster_manifest,
    verify_archive,
    verify_archive_stream,
    verify_authenticated_archive,
)
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_HOSTS = LOCAL_DIR / "hosts.json"
DEFAULT_KNOWN_HOSTS = LOCAL_DIR / "known_hosts"
DEFAULT_PASSFILE = LOCAL_DIR / "backup-passphrase.txt"


def load_host(hosts_file: Path, host_id: str) -> dict:
    data = json.loads(hosts_file.read_text(encoding="utf-8"))
    matches = [h for h in data.get("hosts", []) if h.get("id") == host_id]
    if not host_id or len(matches) != 1:
        raise ValueError("请指定唯一的源主机记录")
    host = matches[0]
    if not host.get("host") or host.get("revocation") or host.get("retirement"):
        raise ValueError("源主机缺少地址或正在退役，无法创建备份")
    return host


def ensure_passfile(passfile: Path, init_passphrase: bool) -> Path:
    if passfile.is_file():
        content = passfile.read_text(encoding="utf-8").strip()
        if not content:
            raise ValueError(f"口令文件为空: {passfile}")
        os.chmod(passfile, 0o600)
        return passfile
    if not init_passphrase:
        raise FileNotFoundError(
            f"找不到口令文件 {passfile}；如需自动生成请传 --init-passphrase"
        )
    passfile.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    secret = secrets.token_urlsafe(32)
    tmp = passfile.with_suffix(".pending")
    tmp.write_text(secret + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(passfile)
    return passfile


def ssh_fetch_remote_tar(host: dict, known_hosts: Path, *, disaster: bool = False) -> bytes:
    disaster_files = []
    if disaster:
        sys.path.insert(0, str(CONTROL_DIR))
        import release_manifest
        disaster_files = [DISASTER_BINARY]
        disaster_files.extend(PANEL_PREFIX + name for name in release_manifest.panel_runtime_files(CONTROL_DIR))
    remote_script = (
        "import hashlib, io, json, os, pathlib, platform, re, socket, sqlite3, ssl, subprocess, tarfile, tempfile, time\n"
        f"FILES = {json.dumps(REMOTE_FILES)}\n"
        f"DISASTER_FILES = {json.dumps(disaster_files)}\n"
        "def _is_sqlite_file(p):\n"
        "    if p.name.endswith('.sqlite3'):\n"
        "        return True\n"
        "    if p.name.endswith('.db'):\n"
        "        try:\n"
        "            with p.open('rb') as fh:\n"
        "                return fh.read(16) == b'SQLite format 3\\x00'\n"
        "        except OSError:\n"
        "            return False\n"
        "    return False\n"
        "def snapshot_sqlite(db_path):\n"
        "    with tempfile.NamedTemporaryFile(prefix='vps-sq-', suffix='.sqlite3', delete=False) as tmp:\n"
        "        tmp_path = pathlib.Path(tmp.name)\n"
        "    try:\n"
        "        src = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True, timeout=15)\n"
        "        dst = sqlite3.connect(str(tmp_path))\n"
        "        try:\n"
        "            src.backup(dst)\n"
        "            row = dst.execute('PRAGMA integrity_check').fetchone()\n"
        "            if not row or row[0] != 'ok':\n"
        "                raise ValueError('SQLite 备份完整性校验失败：' + str(db_path))\n"
        "        finally:\n"
        "            dst.close()\n"
        "            src.close()\n"
        "        return tmp_path.read_bytes()\n"
        "    finally:\n"
        "        tmp_path.unlink(missing_ok=True)\n"
        "buf = io.BytesIO()\n"
        "present = []\n"
        "missing = []\n"
        "infra_root = pathlib.Path('/opt/infra')\n"
        "infra_present = (infra_root / 'docker-compose.yml').is_file()\n"
        "infra_checksums = {}\n"
        "infra_sqlite_files = []\n"
        "with tarfile.open(fileobj=buf, mode='w:gz', dereference=True) as tf:\n"
        "    for p in FILES:\n"
        "        path = pathlib.Path(p)\n"
        "        if path.is_file():\n"
        "            tf.add(path, arcname=p.lstrip('/'))\n"
        "            present.append(p)\n"
        "        else:\n"
        "            missing.append(p)\n"
        "    conf_d = pathlib.Path('/etc/nginx/conf.d')\n"
        "    detected_site_conf = None\n"
        "    if conf_d.is_dir():\n"
        "        for cand_conf in sorted(conf_d.glob('*.conf')):\n"
        "            if cand_conf.is_symlink() or not cand_conf.is_file():\n"
        "                continue\n"
        "            if cand_conf.name.startswith('apps-'):\n"
        "                if str(cand_conf) not in present:\n"
        "                    tf.add(cand_conf, arcname=str(cand_conf).lstrip('/'))\n"
        "                    present.append(str(cand_conf))\n"
        "            elif cand_conf.name not in ('vault.conf', 'vault-acme.conf'):\n"
        "                txt_c = cand_conf.read_text(encoding='utf-8', errors='replace')\n"
        "                if '127.0.0.1:8080' in txt_c:\n"
        "                    if detected_site_conf is None or cand_conf.name == 'vps-site.conf':\n"
        "                        detected_site_conf = cand_conf\n"
        "                    if str(cand_conf) not in present:\n"
        "                        tf.add(cand_conf, arcname=str(cand_conf).lstrip('/'))\n"
        "                        present.append(str(cand_conf))\n"
        "    stream_d = pathlib.Path('/etc/nginx/streams-enabled')\n"
        "    if stream_d.is_dir():\n"
        "        for st_conf in sorted(stream_d.glob('*.conf')):\n"
        "            if st_conf.is_symlink() or not st_conf.is_file():\n"
        "                continue\n"
        "            txt_s = st_conf.read_text(encoding='utf-8', errors='replace')\n"
        "            if ('ssl_preread' in txt_s or '127.0.0.1:9443' in txt_s) and str(st_conf) not in present:\n"
        "                tf.add(st_conf, arcname=str(st_conf).lstrip('/'))\n"
        "                present.append(str(st_conf))\n"
        "    primary_domain = ''\n"
        "    if detected_site_conf is not None:\n"
        "        _sc_txt = detected_site_conf.read_text(encoding='utf-8', errors='replace')\n"
        "        _cm = re.search(r'\\bssl_certificate\\s+/etc/letsencrypt/live/([^/;\\s]+)/fullchain\\.pem\\s*;', _sc_txt)\n"
        "        if _cm:\n"
        "            primary_domain = _cm.group(1).strip().lower().rstrip('.')\n"
        "        else:\n"
        "            _sm = re.search(r'\\bserver_name\\s+([^;]+);', _sc_txt)\n"
        "            if _sm:\n"
        "                for _tok in _sm.group(1).split():\n"
        "                    _cand = _tok.strip().lower().rstrip('.')\n"
        "                    if '.' in _cand:\n"
        "                        primary_domain = _cand\n"
        "                        break\n"
        "    if not primary_domain:\n"
        "        _st_f = pathlib.Path('/etc/vps-control/state.json')\n"
        "        if _st_f.is_file():\n"
        "            _ep = str(json.loads(_st_f.read_text(encoding='utf-8')).get('endpoint') or '').strip().lower().rstrip('.')\n"
        "            if _ep.startswith(('node.', 'node-')):\n"
        "                primary_domain = _ep[5:]\n"
        "    certroot = pathlib.Path('/etc/letsencrypt')\n"
        "    for path in sorted(certroot.rglob('*')):\n"
        "        if str(path) not in FILES and path.is_file() and path.resolve().is_relative_to(certroot) and not path.name.endswith('.lock'):\n"
        "            tf.add(path, arcname=str(path).lstrip('/'), recursive=False)\n"
        "    if infra_present:\n"
        "        _compose_raw = (infra_root / 'docker-compose.yml').read_text(encoding='utf-8', errors='replace')\n"
        "        _collect_caddy = bool(re.search(r'(?i)\\binfra-caddy\\b', _compose_raw)) or bool(re.search(r'(?m)^\\s{2}caddy\\s*:', _compose_raw))\n"
        "        for path in sorted(infra_root.rglob('*')):\n"
        "            if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(infra_root):\n"
        "                continue\n"
        "            rel = path.relative_to(infra_root)\n"
        "            parts = rel.parts\n"
        "            if (parts[0] == 'backups'\n"
        "                    or (not _collect_caddy and parts[0] == 'caddy')\n"
        "                    or (len(parts) >= 3 and parts[:3] == ('vaultwarden', 'data', 'tmp'))\n"
        "                    or (len(parts) >= 4 and parts[:4] == ('caddy', 'data', 'caddy', 'locks'))\n"
        "                    or path.name.endswith(('-wal', '-shm', '.lock'))\n"
        "                    or path.name.startswith('.env.bak-')):\n"
        "                continue\n"
        "            arcname = 'opt/infra/' + rel.as_posix()\n"
        "            if _is_sqlite_file(path):\n"
        "                content = snapshot_sqlite(path)\n"
        "                infra_sqlite_files.append(arcname)\n"
        "            else:\n"
        "                content = path.read_bytes()\n"
        "            if len(content) > 64 * 1024 * 1024:\n"
        "                raise ValueError('Infra 灾备文件过大：' + arcname)\n"
        "            entry = tarfile.TarInfo(arcname)\n"
        "            entry.mode = path.stat().st_mode & 0o777\n"
        "            entry.size = len(content)\n"
        "            tf.addfile(entry, io.BytesIO(content))\n"
        "            infra_checksums[arcname] = hashlib.sha256(content).hexdigest()\n"
        "            present.append('/' + arcname)\n"
        "    if DISASTER_FILES:\n"
        "        checksums = dict(infra_checksums)\n"
        "        for name in DISASTER_FILES:\n"
        "            path = pathlib.Path('/') / name\n"
        "            if not path.is_file() or not 0 < path.stat().st_size <= 64 * 1024 * 1024:\n"
        "                raise ValueError('灾备所需文件缺失、为空或过大：' + name)\n"
        "            content = path.read_bytes()\n"
        "            entry = tarfile.TarInfo(name)\n"
        "            entry.mode, entry.size = 0o600, len(content)\n"
        "            tf.addfile(entry, io.BytesIO(content))\n"
        "            checksums[name] = hashlib.sha256(content).hexdigest()\n"
        "        manifest = {'schema': 1, 'architecture': platform.machine(), 'sha256': checksums}\n"
        "        data = json.dumps(manifest).encode()\n"
        f"        entry = tarfile.TarInfo({DISASTER_MANIFEST!r})\n"
        "        entry.mode, entry.size = 0o600, len(data)\n"
        "        tf.addfile(entry, io.BytesIO(data))\n"
        "    cert_file_p = pathlib.Path('/etc/letsencrypt/live') / primary_domain / 'fullchain.pem' if primary_domain else None\n"
        "    cert_dates = subprocess.run(['openssl', 'x509', '-in', str(cert_file_p), '-noout', '-dates'], text=True, capture_output=True).stdout.strip() if (cert_file_p and cert_file_p.exists()) else ''\n"
        "    vault_cert_dates = ''\n"
        "    vault_domain = ''\n"
        "    infra_domains = []\n"
        "    infra_cert_dates = {}\n"
        "    if infra_present:\n"
        "        for vconf in (pathlib.Path('/etc/nginx/conf.d/vault.conf'), pathlib.Path('/etc/nginx/conf.d/vault-acme.conf')):\n"
        "            if vconf.is_file():\n"
        "                vm = re.search(r'\\bserver_name\\s+([^;]+);', vconf.read_text(encoding='utf-8', errors='replace'))\n"
        "                if vm:\n"
        "                    for tok in vm.group(1).split():\n"
        "                        cand = tok.strip().lower().rstrip('.')\n"
        "                        if re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+', cand):\n"
        "                            vault_domain = cand\n"
        "                            break\n"
        "            if vault_domain:\n"
        "                break\n"
        "        cf = infra_root / 'caddy/Caddyfile'\n"
        "        if not vault_domain and cf.is_file():\n"
        "            for raw_l in cf.read_text(encoding='utf-8', errors='replace').splitlines():\n"
        "                tok = raw_l.split('#', 1)[0].strip().split()\n"
        "                if not tok or tok[0].startswith(('{', '}', 'import')):\n"
        "                    continue\n"
        "                cand = tok[0].rstrip('{,').lower()\n"
        "                for pfx in ('https://', 'http://'):\n"
        "                    if cand.startswith(pfx):\n"
        "                        cand = cand[len(pfx):]\n"
        "                cand = cand.split(':', 1)[0]\n"
        "                if re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+', cand):\n"
        "                    vault_domain = cand\n"
        "                    break\n"
        "        compose_txt = (infra_root / 'docker-compose.yml').read_text(encoding='utf-8', errors='replace')\n"
        "        is_caddy_mode = bool(re.search(r'(?i)\\binfra-caddy\\b', compose_txt)) or bool(re.search(r'(?m)^\\s{2}caddy\\s*:', compose_txt))\n"
        "        has_vaultwarden = is_caddy_mode or bool(re.search(r'(?m)^\\s{2}vaultwarden\\s*:', compose_txt)) or bool(re.search(r'(?i)\\binfra-vaultwarden\\b', compose_txt)) or (conf_d / 'vault.conf').is_file() or (conf_d / 'vault-acme.conf').is_file()\n"
        "        if has_vaultwarden:\n"
        "            vault_domain = vault_domain or (f'vault.{primary_domain}' if primary_domain else '')\n"
        "            if vault_domain:\n"
        "                infra_domains.append(vault_domain)\n"
        "        else:\n"
        "            vault_domain = ''\n"
        "        if conf_d.is_dir():\n"
        "            for app_conf in sorted(conf_d.glob('apps-*.conf')):\n"
        "                if app_conf.is_file() and not app_conf.is_symlink():\n"
        "                    am = re.search(r'\\bserver_name\\s+([^;]+);', app_conf.read_text(encoding='utf-8', errors='replace'))\n"
        "                    if am:\n"
        "                        for tok in am.group(1).split():\n"
        "                            cand = tok.strip().lower().rstrip('.')\n"
        "                            if re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+', cand):\n"
        "                                if cand not in infra_domains:\n"
        "                                    infra_domains.append(cand)\n"
        "                                break\n"
        "        def _probe_caddy_cert():\n"
        "            if not vault_domain:\n"
        "                return ''\n"
        "            try:\n"
        "                vctx = ssl.create_default_context()\n"
        "                with socket.create_connection(('127.0.0.1', 18443), timeout=3) as vsock:\n"
        "                    with vctx.wrap_socket(vsock, server_hostname=vault_domain) as vss:\n"
        "                        vcert = vss.getpeercert() or {}\n"
        "                        nb, na = vcert.get('notBefore', ''), vcert.get('notAfter', '')\n"
        "                        if nb or na:\n"
        "                            return f'notBefore={nb}\\nnotAfter={na}'.strip()\n"
        "            except Exception:\n"
        "                return ''\n"
        "            return ''\n"
        "        def _probe_le_cert(target_dom):\n"
        "            if not target_dom:\n"
        "                return ''\n"
        "            le_f = pathlib.Path('/etc/letsencrypt/live') / target_dom / 'fullchain.pem'\n"
        "            if le_f.exists():\n"
        "                return subprocess.run(['openssl', 'x509', '-in', str(le_f), '-noout', '-dates'], text=True, capture_output=True).stdout.strip()\n"
        "            return ''\n"
        "        if vault_domain:\n"
        "            if is_caddy_mode:\n"
        "                vault_cert_dates = _probe_caddy_cert() or _probe_le_cert(vault_domain)\n"
        "            else:\n"
        "                vault_cert_dates = _probe_le_cert(vault_domain) or _probe_caddy_cert()\n"
        "        for idom in infra_domains:\n"
        "            dates_str = vault_cert_dates if (vault_domain and idom == vault_domain) else _probe_le_cert(idom)\n"
        "            if dates_str:\n"
        "                infra_cert_dates[idom] = dates_str\n"
        "    tracked_services = ('nginx', 'vps-web', 'vps-xray', 'certbot.timer', 'vps-route-tuning.service', 'docker', 'nftables', 'fail2ban', 'unattended-upgrades', 'infra-backup.timer')\n"
        "    services = {s: subprocess.run(['systemctl', 'is-active', s], text=True, capture_output=True).stdout.strip() for s in tracked_services}\n"
        "    docker_containers = []\n"
        "    if services.get('docker') == 'active':\n"
        "        dps = subprocess.run(['docker', 'ps', '--format', '{{.Names}}'], text=True, capture_output=True)\n"
        "        if dps.returncode == 0:\n"
        "            docker_containers = sorted(x.strip() for x in dps.stdout.splitlines() if x.strip())\n"
        "    connection = os.environ.get('SSH_CONNECTION', '').split()\n"
        "    inv = {\n"
        "        'captured_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),\n"
        "        'os': platform.freedesktop_os_release().get('PRETTY_NAME'),\n"
        "        'hostname': platform.node(),\n"
        "        'ssh_server_ip': connection[2] if len(connection) == 4 else None,\n"
        "        'services': services,\n"
        "        'infra_present': infra_present,\n"
        "        'docker_containers': docker_containers,\n"
        "        'cert_dates': cert_dates,\n"
        "        'vault_domain': vault_domain or None,\n"
        "        'vault_cert_dates': vault_cert_dates,\n"
        "        'infra_domains': infra_domains,\n"
        "        'infra_cert_dates': infra_cert_dates,\n"
        "        'infra_sqlite_files': infra_sqlite_files,\n"
        "        'present_files': present,\n"
        "        'missing_files': missing,\n"
        "    }\n"
        "    raw = json.dumps(inv, ensure_ascii=False, indent=2).encode('utf-8')\n"
        "    info = tarfile.TarInfo('meta/vps-inventory.json')\n"
        "    info.size = len(raw)\n"
        "    info.mode = 0o600\n"
        "    info.mtime = int(time.time())\n"
        "    tf.addfile(info, io.BytesIO(raw))\n"
        "import sys; sys.stdout.buffer.write(buf.getvalue())\n"
    )
    cmd = [
        "ssh", "-T",
        "-i", host["identity"],
        "-p", str(host["port"]),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=15",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none",
        "-o", "UpdateHostKeys=no",
        "-o", f"UserKnownHostsFile={known_hosts}",
    ]
    if host.get("host_key_alias"):
        cmd += ["-o", "HostKeyAlias=" + host["host_key_alias"],
                "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "CheckHostIP=no"]
    cmd += [f"{host['user']}@{host['host']}", "python3 -"]
    res = subprocess.run(cmd, input=remote_script.encode("utf-8"), capture_output=True, timeout=180 if disaster else 60)
    if res.returncode != 0:
        raise RuntimeError(f"SSH 采集失败: {res.stderr.decode('utf-8', 'replace')[-800:]}")
    return res.stdout


def merge_local_metadata(remote_tgz: bytes, source_ip: str, node_domain: str | None = None) -> bytes:
    """Record the selected source and configured endpoint without guessing public DNS answers."""
    out_buf = io.BytesIO()
    in_buf = io.BytesIO(remote_tgz)
    with tarfile.open(fileobj=in_buf, mode="r:gz") as src, tarfile.open(fileobj=out_buf, mode="w:gz") as dst:
        state = json.load(src.extractfile("etc/vps-control/state.json"))
        if not source_ip:
            raise ValueError("缺少源主机地址")
        try:
            address = ipaddress.ip_address(source_ip)
        except ValueError:
            inventory = json.load(src.extractfile("meta/vps-inventory.json"))
            address = ipaddress.ip_address(inventory.get("ssh_server_ip"))
        resolved_node = (node_domain or state.get("endpoint") or "").strip().lower().rstrip(".")
        if not resolved_node:
            raise ValueError("缺少节点域名（--node-domain 或 state.json endpoint）")
        base_domain = resolved_node.removeprefix("node.") if resolved_node.startswith("node.") else resolved_node.removeprefix("node-")
        names = set(src.getnames())
        has_infra = (
            "opt/infra/docker-compose.yml" in names
            or "etc/nginx/conf.d/vault.conf" in names
            or "etc/nginx/conf.d/vault-acme.conf" in names
            or any(n.startswith("etc/nginx/conf.d/apps-") and n.endswith(".conf") for n in names)
        )
        compose_txt = ""
        if "opt/infra/docker-compose.yml" in names:
            cm = src.getmember("opt/infra/docker-compose.yml")
            if cm.isfile():
                compose_txt = src.extractfile(cm).read().decode("utf-8", errors="replace")
        has_vaultwarden = (
            "etc/nginx/conf.d/vault.conf" in names
            or "etc/nginx/conf.d/vault-acme.conf" in names
            or bool(re.search(r"(?m)^\s{2}vaultwarden\s*:", compose_txt))
            or bool(re.search(r"(?i)\binfra-vaultwarden\b", compose_txt))
            or bool(re.search(r"(?m)^\s{2}caddy\s*:", compose_txt))
        )
        extra_labels: list[str] = []
        if has_infra:
            if has_vaultwarden:
                extra_labels.append("vault")
            for conf_name in sorted(n for n in names if n.startswith("etc/nginx/conf.d/apps-") and n.endswith(".conf")):
                conf_member = src.getmember(conf_name)
                if not conf_member.isfile():
                    continue
                conf_txt = src.extractfile(conf_member).read().decode("utf-8", errors="replace")
                dom = _extract_conf_domain(conf_txt)
                if dom and dom.endswith("." + base_domain):
                    sub = dom[: -(len(base_domain) + 1)]
                    if sub and sub not in ("@", "node", "v6") and sub not in extra_labels:
                        extra_labels.append(sub)
        labels = ("@", "node", *extra_labels) if extra_labels else ("@", "node")
        snapshot = {
            "domain": base_domain,
            "provider": "generic",
            "records": [{"host": label, "type": "A" if address.version == 4 else "AAAA",
                         "value": str(address)} for label in labels],
            "ipv6_endpoint": state.get("ipv6_endpoint") or "",
            "note": "根据源主机地址生成，切换前须另外核验权威 DNS 和独立 IPv6 入口。",
        }
        for member in src.getmembers():
            fileobj = src.extractfile(member) if member.isfile() else None
            dst.addfile(member, fileobj)
        dns_raw = json.dumps(snapshot, ensure_ascii=False, indent=2).encode("utf-8")
        info = tarfile.TarInfo("meta/dns-records.json")
        info.size = len(dns_raw)
        info.mode = 0o600
        info.mtime = int(time.time())
        dst.addfile(info, io.BytesIO(dns_raw))
    return out_buf.getvalue()


def _disaster_tag(passfile: Path, salt: bytes, ciphertext: bytes) -> bytes:
    lines = passfile.read_bytes().splitlines()
    if not lines or not lines[0]:
        raise ValueError("灾备口令文件为空")
    password = lines[0]
    key = hashlib.pbkdf2_hmac("sha256", password, DISASTER_HEADER + salt, 600_000)
    return hmac.digest(key, ciphertext, "sha256")


def encrypt_bytes(plain: bytes, passfile: Path, out_path: Path, *, authenticated: bool = False) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{out_path.name}.", suffix=".pending", dir=out_path.parent)
    os.close(fd)
    tmp = Path(temporary)
    cmd = [
        "openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000",
        "-salt", "-pass", f"file:{passfile}", "-out", str(tmp),
    ]
    try:
        res = subprocess.run(cmd, input=plain, capture_output=True, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(f"OpenSSL 加密失败: {res.stderr.decode('utf-8', 'replace')}")
        os.chmod(tmp, 0o600)
        if authenticated:
            ciphertext = tmp.read_bytes()
            salt = secrets.token_bytes(16)
            tmp.write_bytes(DISASTER_HEADER + salt + _disaster_tag(passfile, salt, ciphertext) + ciphertext)
        os.link(tmp, out_path)
    finally:
        tmp.unlink(missing_ok=True)


def decrypt_bytes(enc_path: Path, passfile: Path, *, require_authenticated: bool = False) -> bytes:
    cmd = [
        "openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000",
        "-pass", f"file:{passfile}", "-in", str(enc_path),
    ]
    ciphertext = None
    with enc_path.open("rb") as archive:
        if archive.read(len(DISASTER_HEADER)) == DISASTER_HEADER:
            salt, tag, ciphertext = archive.read(16), archive.read(32), archive.read()
            if len(salt) != 16 or not hmac.compare_digest(tag, _disaster_tag(passfile, salt, ciphertext)):
                raise ValueError("灾备包完整性校验失败或口令错误")
            cmd = cmd[:-2]
        elif require_authenticated:
            raise ValueError("所选归档缺少全站灾备完整性校验")
    res = subprocess.run(cmd, input=ciphertext, capture_output=True, timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"OpenSSL 解密失败: {res.stderr.decode('utf-8', 'replace')}")
    return res.stdout


def check_source(plain: bytes, host_id: str) -> None:
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as saved:
        hosts = json.load(saved.extractfile("var/lib/vps-web/hosts.json"))["hosts"]
    if [h.get("id") for h in hosts if h.get("local") is True] != [host_id]:
        raise ValueError("归档中的网站主机与所选主机不一致，已停止写入")


def save_current(plain: bytes, passfile: Path, target: Path, *, authenticated: bool) -> None:
    with tempfile.TemporaryDirectory(dir=target.parent) as folder:
        candidate = Path(folder) / target.name
        encrypt_bytes(plain, passfile, candidate, authenticated=authenticated)
        if decrypt_bytes(candidate, passfile, require_authenticated=authenticated) != plain:
            raise ValueError("加密备份回读不一致，已保留原归档")
        candidate.replace(target)


def prepare_key_retirement(data_dir: Path, identity: Path):
    """Inspect the current key bundle in memory. Commit only after successful revocation."""
    archive = data_dir / "ssh-keys-current.tar.gz.enc"
    passfile = data_dir / "backup-passphrase.txt"
    keys = data_dir / "keys"
    public = identity.with_suffix(".pub")
    if identity.parent.resolve() != keys.resolve() or not identity.name.startswith("key-"):
        raise ValueError("仅可清理项目专属管理密钥")

    def snapshot():
        if any(p.is_symlink() for p in (data_dir, keys, archive, passfile, identity, public)):
            raise ValueError("密钥或备份路径含符号链接，未清理")
        if not archive.exists():
            return None
        originals = [p.read_bytes() if p.exists() else None for p in (identity, public)]
        return archive.read_bytes(), passfile.read_bytes(), *originals

    def check_unchanged():
        if snapshot() != before:
            raise ValueError("密钥或备份已变化，请重新核对后再清理")

    before = snapshot()
    if before is None:
        return check_unchanged
    encrypted, password, private_key, public_key = before
    if not password or not password.splitlines()[0]:
        raise ValueError("密钥包缺少解密口令，未清理")
    authenticated = encrypted.startswith(DISASTER_HEADER)
    plain = decrypt_bytes(archive, passfile, require_authenticated=authenticated)
    expected = {identity.name: private_key, public.name: public_key}
    seen = set()
    removed = set()
    remaining = 0
    output = io.BytesIO()
    try:
        # Read through the gzip trailer so a truncated legacy bundle fails before revocation.
        raw = gzip.decompress(plain)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as src, tarfile.open(fileobj=output, mode="w:gz") as dst:
            for member in src:
                path = Path(member.name)
                if (path.is_absolute() or ".." in path.parts or path in seen
                        or not (member.isfile() or member.isdir())):
                    raise ValueError("密钥包成员路径、类型或唯一性异常，未清理")
                seen.add(path)
                if member.isdir():
                    dst.addfile(member)
                    continue
                content = src.extractfile(member).read()
                if path.name in expected and (not content or expected[path.name] != content):
                    raise ValueError("密钥包内同名文件与原件不一致，未清理")
                if content and content in expected.values():
                    if path.name not in expected or content in removed:
                        raise ValueError("密钥包中存在异名或重复密钥，无法确定归属")
                    removed.add(content)
                    continue
                dst.addfile(member, io.BytesIO(content))
                remaining += 1
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ValueError("管理密钥包损坏，未清理") from exc

    def commit():
        check_unchanged()
        if removed:
            if remaining:
                save_current(output.getvalue(), passfile, archive, authenticated=authenticated)
            else:
                archive.unlink()

    return commit


def main() -> int:
    parser = argparse.ArgumentParser(description="VPS 加密离机备份工具")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="创建加密离机备份")
    p_create.add_argument("--host-id", required=True)
    p_create.add_argument("--hosts-file", type=Path, default=DEFAULT_HOSTS)
    p_create.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    p_create.add_argument("--passfile", type=Path, default=DEFAULT_PASSFILE)
    p_create.add_argument("--init-passphrase", action="store_true")
    p_create.add_argument("--out", type=Path, default=None)
    p_create.add_argument("--node-domain", default=None, help="可选：节点域名（留空时从远端 state.json 自动读取）")
    p_create.add_argument("--disaster", action="store_true", help="归档现役程序与全栈服务状态，并认证加密")

    p_verify = sub.add_parser("verify", help="在内存中解密并核验备份完整性")
    p_verify.add_argument("enc_file", type=Path)
    p_verify.add_argument("--passfile", type=Path, default=DEFAULT_PASSFILE)
    p_verify.add_argument("--node-domain", default=None, help="可选：校验期望的节点域名（留空时从归档自动推导）")
    p_verify.add_argument("--disaster", action="store_true", help="要求认证加密的全站灾备包")

    args = parser.parse_args()
    if args.cmd == "create":
        host = load_host(args.hosts_file, args.host_id)
        passfile = ensure_passfile(args.passfile, args.init_passphrase)
        remote_tgz = ssh_fetch_remote_tar(host, args.known_hosts, disaster=args.disaster)
        merged_tgz = merge_local_metadata(remote_tgz, host["host"], args.node_domain)
        check = verify_archive(merged_tgz, args.node_domain)
        if not check["ok"] or (args.disaster and not check["disaster_bundle"]):
            raise RuntimeError(f"备份内容预检未通过: {check}")
        check_source(merged_tgz, host["id"])
        if args.out:
            out_path = args.out
            encrypt_bytes(merged_tgz, passfile, out_path, authenticated=args.disaster)
        else:
            tag = hashlib.sha256(host["id"].encode()).hexdigest()[:16]
            out_path = (PROJECT_ROOT / "vps-disaster-current.tar.gz.enc" if args.disaster
                        else LOCAL_DIR / f"offsite-{tag}-current.tar.gz.enc")
            if args.disaster and out_path.exists():
                prior = decrypt_bytes(out_path, passfile, require_authenticated=True)
                check_source(prior, host["id"])
            save_current(merged_tgz, passfile, out_path, authenticated=args.disaster)
        print(json.dumps({
            "action": "create",
            "encrypted_file": str(out_path),
            "size_bytes": out_path.stat().st_size,
            "mode": oct(out_path.stat().st_mode)[-3:],
            "passfile": str(passfile),
            "member_count": check["member_count"],
            "schema_checks": check["schema_checks"],
            "disaster_bundle": check["disaster_bundle"],
        }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify":
        passfile = ensure_passfile(args.passfile, init_passphrase=False)
        plain_tgz = decrypt_bytes(args.enc_file, passfile, require_authenticated=args.disaster)
        report = verify_archive(plain_tgz, args.node_domain)
        print(json.dumps({
            "action": "verify",
            "encrypted_file": str(args.enc_file),
            **report,
        }, ensure_ascii=False, indent=2))
        return 0 if report["ok"] and (not args.disaster or report["disaster_bundle"]) else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
