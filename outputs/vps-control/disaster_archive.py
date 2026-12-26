"""Shared safety checks for in-memory disaster archives."""

import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import re
import tarfile
import os
import subprocess
import sqlite3
import stat
import tempfile
import threading
import secrets
from contextlib import contextmanager


MAX_ARCHIVE_MEMBERS = 10000
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_UNPACKED_TAR_BYTES = 512 * 1024 * 1024


def open_rooted_file(root_fd, relative):
    """Open a regular file beneath an already trusted directory without following links."""
    if not isinstance(relative, str) or not relative or relative.startswith("/") or any(part in ("", ".", "..") for part in relative.split("/")):
        raise ValueError("采集路径无效")
    parts = relative.split("/")
    current = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current); current = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MEMBER_BYTES:
                raise ValueError("采集文件类型或大小无效")
            return os.fdopen(fd, "rb"), info.st_size
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(current)


def snapshot_sqlite(source, *, max_bytes=MAX_MEMBER_BYTES):
    """Create and check a SQLite online snapshot in memory from an open connection."""
    pages = source.execute("PRAGMA page_count").fetchone()[0]
    page_size = source.execute("PRAGMA page_size").fetchone()[0]
    if pages * page_size > max_bytes:
        raise ValueError("SQLite 快照超过大小限制")
    target = sqlite3.connect(":memory:")
    try:
        source.backup(target)
        if target.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite 快照完整性校验失败")
        raw = target.serialize()
    finally:
        target.close()
    if len(raw) > max_bytes:
        raise ValueError("SQLite 快照超过大小限制")
    # SQLite documents that deserialize cannot open a WAL-format image;
    # normalize only the independent online-backup image in-place after closing target.
    if len(raw) < 100 or raw[:16] != b"SQLite format 3\x00" or raw[18:20] not in (b"\x01\x01", b"\x02\x02"):
        raise ValueError("SQLite 快照格式无效")
    if raw[18:20] == b"\x02\x02":
        buf = bytearray(raw)
        del raw
        buf[18:20] = b"\x01\x01"
        check = sqlite3.connect(":memory:")
        try:
            check.deserialize(buf)
            if check.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("SQLite 快照重开校验失败")
        finally:
            check.close()
        return bytes(buf)
    check = sqlite3.connect(":memory:")
    try:
        check.deserialize(raw)
        if check.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite 快照重开校验失败")
    finally:
        check.close()
    return raw


class LimitedReader:
    """Limit bytes returned from a decompressed stream, including tar padding."""
    def __init__(self, source, limit=MAX_UNPACKED_TAR_BYTES):
        self.source = source
        self.limit = limit
        self.count = 0

    def read(self, size=-1):
        remaining = self.limit - self.count
        request = remaining + 1 if size is None or size < 0 else min(size, remaining + 1)
        data = self.source.read(request)
        self.count += len(data)
        if self.count > self.limit:
            raise ValueError("灾备包解压数据超过限制")
        return data


def bounded_decompress(source, limit=None):
    """Count all decompressed tar bytes, including headers, padding and skipped data."""
    if limit is None:
        limit = MAX_UNPACKED_TAR_BYTES
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=source, mode="rb") as stream:
        remaining = limit
        while True:
            chunk = stream.read(min(65536, remaining + 1))
            if len(chunk) > remaining:
                raise ValueError("灾备包解压数据超过限制")
            if not chunk:
                return output.getvalue()
            output.write(chunk)
            remaining -= len(chunk)


def validate_archive_members(members):
    """Reject ambiguous paths, duplicate names, links and special files before inspection."""
    seen = set()
    total = 0
    for member in members:
        total += member.size
        if len(seen) >= MAX_ARCHIVE_MEMBERS or member.size < 0 or member.size > MAX_MEMBER_BYTES or total > MAX_ARCHIVE_BYTES:
            raise ValueError("灾备包成员数量或解压大小超过限制")
        name = member.name
        parts = name.split("/")
        if (not name or name.startswith("/") or "\\" in name or
                any(part in ("", ".", "..") for part in parts) or
                name in seen or not member.isfile()):
            raise ValueError("灾备包包含不安全或重复的归档成员")
        if member.mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWOTH):
            raise ValueError("灾备包包含不安全权限的归档成员")
        seen.add(name)
        yield member


def sanitized_preview(report):
    """Return only explicitly approved verification results, never archive contents."""
    if not isinstance(report, dict) or not report.get("ok") or not report.get("disaster_bundle"):
        raise ValueError("灾备包验证失败")
    count = report.get("member_count")
    if type(count) is not int or not 0 <= count <= MAX_ARCHIVE_MEMBERS:
        raise ValueError("灾备包成员数量无效")
    captured = report.get("captured_at_utc")
    if not isinstance(captured, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", captured):
        captured = None
    return {"verified": True, "member_count": count, "captured_at_utc": captured}


DISASTER_HEADER = b"VPS-DR1\n"
MAX_CIPHERTEXT_BYTES = 100 * 1024 * 1024


def authenticate_stream(source, password, *, max_bytes=MAX_CIPHERTEXT_BYTES):
    """Authenticate a seekable VPS-DR1 stream without buffering its ciphertext.

    The caller must keep the same immutable source for subsequent decryption.
    On success it is positioned at the start of the ciphertext.
    """
    if not isinstance(password, bytes) or not password:
        raise ValueError("灾备口令为空")
    source.seek(0)
    if source.read(len(DISASTER_HEADER)) != DISASTER_HEADER:
        raise ValueError("所选归档缺少全站灾备完整性校验")
    salt, tag = source.read(16), source.read(32)
    if len(salt) != 16 or len(tag) != 32:
        raise ValueError("灾备包完整性校验失败或口令错误")
    start = source.tell()
    key = hashlib.pbkdf2_hmac("sha256", password, DISASTER_HEADER + salt, 600_000)
    mac = hmac.new(key, digestmod="sha256")
    total = 0
    while True:
        chunk = source.read(min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("灾备包超过大小限制")
        mac.update(chunk)
    if not hmac.compare_digest(tag, mac.digest()):
        raise ValueError("灾备包完整性校验失败或口令错误")
    source.seek(start)
    return total


class _EofTrackedStream:
    def __init__(self, raw):
        self.raw = raw
        self.eof = False

    def read(self, size=-1):
        data = self.raw.read(size)
        if size < 0 or not data:
            self.eof = True
        return data


@contextmanager
def authenticated_decryption(source, password, *, max_bytes=MAX_CIPHERTEXT_BYTES):
    """Yield an OpenSSL plaintext stream only after authenticating a private snapshot.

    The anonymous temporary file contains ciphertext only. The caller must read the
    stream to EOF before trusting successful decryption; abandoning it terminates
    the decoder and releases all resources.
    """
    if not isinstance(password, bytes) or not 1 <= len(password) <= 256 or b"\n" in password or b"\r" in password or b"\x00" in password:
        raise ValueError("灾备口令格式无效")
    header_length = len(DISASTER_HEADER) + 16 + 32
    with tempfile.TemporaryFile(mode="w+b") as snapshot:
        count = 0
        while True:
            chunk = source.read(min(65536, max_bytes + header_length - count + 1))
            if not chunk:
                break
            count += len(chunk)
            if count > max_bytes + header_length:
                raise ValueError("灾备包超过大小限制")
            snapshot.write(chunk)
        snapshot.flush()
        authenticate_stream(snapshot, password, max_bytes=max_bytes)
        read_fd, write_fd = os.pipe()
        proc = None
        try:
            os.write(write_fd, password + b"\n")
            os.close(write_fd)
            write_fd = -1
            proc = subprocess.Popen(
                ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-pass", f"fd:{read_fd}"],
                stdin=snapshot, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=(read_fd,),
            )
            os.close(read_fd)
            read_fd = -1
            tracked = _EofTrackedStream(proc.stdout)
            try:
                yield tracked
            finally:
                proc.stdout.close()
                try:
                    status = proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        status = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        status = proc.wait()
            if status != 0 or not tracked.eof:
                raise ValueError("灾备包解密失败或未完整读取")
        finally:
            if read_fd >= 0: os.close(read_fd)
            if write_fd >= 0: os.close(write_fd)
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait()


DISASTER_MANIFEST = "meta/disaster.json"
DISASTER_BINARY = "usr/local/bin/xray"
PANEL_PREFIX = "opt/vps-control/"
INFRA_PREFIX = "opt/infra/"
INFRA_REQUIRED_FILES = (
    "opt/infra/docker-compose.yml",
    "opt/infra/vaultwarden/data/db.sqlite3",
    "opt/infra/.env",
    "opt/infra/backup-infra.sh",
)

REMOTE_FILES = [
    "/etc/vps-control/usage.json",
    "/etc/vps-control/state.json",
    "/etc/vps-control/listener.json",
    "/etc/vps-control/xray.json",
    "/etc/vps-control/network-before.json",
    "/etc/vps-control/previous-state.json",
    "/var/lib/vps-web/subscription-host.json",
    "/var/lib/vps-web/subscription-routes.json",
    "/var/lib/vps-web/admin.json",
    "/var/lib/vps-web/site.json",
    "/var/lib/vps-web/hosts.json",
    "/var/lib/vps-web/measurements.json",
    "/var/lib/vps-web/device-measurements.json",
    "/var/lib/vps-web/panel-prefs.json",
    "/var/lib/vps-web/home-ui.json",
    "/var/lib/vps-web/home.custom.html",
    "/var/lib/vps-web/alert-config.json",
    "/var/lib/vps-web/totp.json",
    "/var/lib/vps-web/passkeys.json",
    "/var/lib/vps-web/audit.log.jsonl",
    "/etc/nginx/nginx.conf",
    "/etc/nginx/conf.d/vps-site.conf",
    "/etc/nginx/conf.d/vault.conf",
    "/etc/nginx/conf.d/vault-acme.conf",
    "/etc/nginx/streams-enabled/vps-stream.conf",
    "/etc/systemd/system/vps-route-tuning.service",
    "/etc/systemd/system/vps-web.service",
    "/etc/systemd/system/vps-xray.service",
    "/etc/systemd/system/nginx.service.d/50-vps-recovery.conf",
    "/etc/systemd/system/infra-backup.service",
    "/etc/systemd/system/infra-backup.timer",
    "/usr/local/sbin/vps-control-helper",
    "/etc/sudoers.d/vps-control-web",
    "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx",
    "/etc/sysctl.d/99-vps-control-bbr.conf",
    "/etc/ssh/sshd_config.d/00-vps-control.conf",
    "/etc/nftables.conf",
    "/etc/gai.conf",
    "/etc/docker/daemon.json",
    "/etc/apt/sources.list.d/docker.list",
    "/etc/apt/keyrings/docker.asc",
    "/etc/fail2ban/jail.local",
    "/etc/fail2ban/jail.d/sshd.local",
]


REQUIRED_BACKUP_MEMBERS = [
    "etc/vps-control/state.json",
    "etc/vps-control/listener.json",
    "etc/vps-control/xray.json",
    "var/lib/vps-web/admin.json",
    "var/lib/vps-web/hosts.json",
    "etc/nginx/nginx.conf",
    "etc/nginx/conf.d/vps-site.conf",
    "etc/nginx/streams-enabled/vps-stream.conf",
    "etc/systemd/system/vps-web.service",
    "etc/systemd/system/vps-xray.service",
    "usr/local/sbin/vps-control-helper",
    "etc/sudoers.d/vps-control-web",
    "meta/dns-records.json",
    "meta/vps-inventory.json",
]

KNOWN_INFRA_SQLITE_DB_FILES = frozenset({
    "opt/infra/ntfy/lib/user.db",
    "opt/infra/ntfy/cache/cache.db",
})


def _is_valid_admin_record(admin: object) -> bool:
    if not isinstance(admin, dict):
        return False
    salt = admin.get("salt")
    digest = admin.get("hash")
    if not (isinstance(salt, str) and isinstance(digest, str)):
        return False
    salt = salt.strip()
    digest = digest.strip()
    if len(salt) < 16 or len(salt) % 2 != 0 or len(digest) < 32 or len(digest) % 2 != 0:
        return False
    try:
        bytes.fromhex(salt)
        bytes.fromhex(digest)
    except ValueError:
        return False
    return True


_EXECUTABLE_MEMBERS = frozenset({
    "usr/local/bin/xray",
    "usr/local/sbin/vps-control-helper",
    "opt/vps-control/askpass.py",
    "etc/letsencrypt/renewal-hooks/deploy/reload-nginx",
})
_OWNER_EXEC_MEMBERS = frozenset({
    "opt/infra/backup-infra.sh",
})
_SUDOERS_MEMBERS = frozenset({
    "etc/sudoers.d/vps-control-web",
})
_SECRET_MEMBERS = frozenset({
    "etc/vps-control/state.json",
    "etc/vps-control/previous-state.json",
    "var/lib/vps-web/admin.json",
    "var/lib/vps-web/site.json",
    "var/lib/vps-web/hosts.json",
    "var/lib/vps-web/subscription-host.json",
    "var/lib/vps-web/subscription-routes.json",
    "var/lib/vps-web/measurements.json",
    "var/lib/vps-web/device-measurements.json",
    "var/lib/vps-web/panel-prefs.json",
    "var/lib/vps-web/home-ui.json",
    "var/lib/vps-web/home.custom.html",
    "var/lib/vps-web/alert-config.json",
    "var/lib/vps-web/totp.json",
    "var/lib/vps-web/passkeys.json",
    "var/lib/vps-web/audit.log.jsonl",
    "opt/infra/.env",
    "opt/infra/.backup-passphrase",
    "etc/nftables.conf",
})
OPTIONAL_WEB_DATA_MEMBERS = (
    "var/lib/vps-web/site.json",
    "var/lib/vps-web/measurements.json",
    "var/lib/vps-web/device-measurements.json",
    "var/lib/vps-web/panel-prefs.json",
    "var/lib/vps-web/home-ui.json",
    "var/lib/vps-web/home.custom.html",
    "var/lib/vps-web/alert-config.json",
    "var/lib/vps-web/totp.json",
    "var/lib/vps-web/passkeys.json",
    "var/lib/vps-web/audit.log.jsonl",
)
_WORLD_READ_PREFIXES = (
    "opt/vps-control/",
    "etc/nginx/",
    "etc/systemd/",
    "etc/sysctl.d/",
    "etc/apt/",
    "etc/docker/",
    "etc/fail2ban/",
)
_WORLD_READ_FILES = frozenset({
    "etc/gai.conf",
})


def _is_privkey_member(name: str) -> bool:
    base = name.rsplit("/", 1)[-1]
    return name.startswith("etc/letsencrypt/") and base.startswith("privkey") and base.endswith(".pem")


def _is_private_web_json_member(name: str) -> bool:
    return name.startswith("var/lib/vps-web/") and name.endswith((".json", ".jsonl"))


def _default_member_mode(name: str) -> int:
    if name in _EXECUTABLE_MEMBERS:
        return 0o755
    if name in _OWNER_EXEC_MEMBERS:
        return 0o700
    if name in _SUDOERS_MEMBERS:
        return 0o440
    if name in _SECRET_MEMBERS or _is_privkey_member(name) or _is_private_web_json_member(name):
        return 0o600
    if name in _WORLD_READ_FILES or name.startswith(_WORLD_READ_PREFIXES):
        return 0o644
    if name.startswith("etc/letsencrypt/"):
        return 0o644
    return 0o600


def _sanitize_member_mode(name: str, mode: int | None = None) -> int:
    if mode is None:
        return _default_member_mode(name)
    if type(mode) is not int or mode < 0:
        raise ValueError("归档源权限无效")
    # Strip SUID/SGID/Sticky and world-writable bits.
    clean = (mode & 0o777) & ~0o002
    if name in _SUDOERS_MEMBERS:
        clean &= 0o440
        return clean if (clean & 0o400) else 0o440
    if name in _OWNER_EXEC_MEMBERS:
        clean &= 0o700
        return clean if (clean & 0o500) == 0o500 else 0o700
    if name in _SECRET_MEMBERS or _is_privkey_member(name) or _is_private_web_json_member(name):
        clean &= 0o600
        return clean if (clean & 0o400) else 0o600
    clean &= 0o755
    if not (clean & 0o400):
        return _default_member_mode(name)
    return clean


def _verify_manifest_dict(manifest: object, member_sizes: dict[str, int], digests: dict[str, str], headers: dict[str, bytes]) -> dict:
    required = {
        DISASTER_BINARY,
        PANEL_PREFIX + "app.py",
        PANEL_PREFIX + "hosted.py",
        PANEL_PREFIX + "remote.py",
        PANEL_PREFIX + "web/index.html",
    }
    if not isinstance(manifest, dict):
        raise ValueError("灾备清单缺少必需的运行文件或架构信息")
    checksums = manifest.get("sha256")
    if (manifest.get("schema") != 1
            or manifest.get("architecture") not in ("x86_64", "aarch64")
            or not isinstance(checksums, dict)
            or not required.issubset(checksums)):
        raise ValueError("灾备清单缺少必需的运行文件或架构信息")
    expected = {name for name in member_sizes if name.startswith((PANEL_PREFIX, INFRA_PREFIX))} | {DISASTER_BINARY}
    if set(checksums) != expected:
        raise ValueError("灾备运行文件与清单不一致")
    for name, digest in checksums.items():
        if not isinstance(name, str) or not isinstance(digest, str):
            raise ValueError("灾备运行文件路径、类型或大小无效")
        parts = name.split("/")
        bad_parts = any(part in ("", ".", "..") for part in parts) or (
            not name.startswith(INFRA_PREFIX) and any(part.startswith(".") for part in parts)
        )
        size = member_sizes.get(name)
        if (size is None or not 0 <= size <= MAX_MEMBER_BYTES
                or (not name.startswith(INFRA_PREFIX) and size == 0)
                or bad_parts):
            raise ValueError("灾备运行文件路径、类型或大小无效")
        if digests.get(name) != digest:
            raise ValueError("灾备运行文件校验失败")
    header = headers.get(DISASTER_BINARY, b"")
    machine = {"x86_64": 62, "aarch64": 183}[manifest["architecture"]]
    if not header.startswith(b"\x7fELF\x02\x01") or int.from_bytes(header[18:20], "little") != machine:
        raise ValueError("灾备 Xray 二进制与记录架构不匹配")
    return manifest


def disaster_manifest(saved: tarfile.TarFile) -> dict:
    members = saved.getmembers()
    entries = {item.name: item for item in members}
    if len(members) != len(entries) or DISASTER_MANIFEST not in entries or not entries[DISASTER_MANIFEST].isfile():
        raise ValueError("灾备包缺少唯一的文件清单")
    manifest = json.load(saved.extractfile(DISASTER_MANIFEST))
    if not isinstance(manifest, dict):
        raise ValueError("灾备清单缺少必需的运行文件或架构信息")
    checksums = manifest.get("sha256")
    if not isinstance(checksums, dict):
        raise ValueError("灾备清单缺少必需的运行文件或架构信息")
    member_sizes = {item.name: item.size for item in members if item.isfile()}
    digests = {}
    headers = {}
    for name in checksums:
        item = entries.get(name)
        if not item or not item.isfile() or not 0 <= item.size <= MAX_MEMBER_BYTES:
            continue
        stream = saved.extractfile(item)
        digest_state = hashlib.sha256()
        header = b""
        while chunk := stream.read(65536):
            if len(header) < 20:
                header += chunk[:20 - len(header)]
            digest_state.update(chunk)
        digests[name] = digest_state.hexdigest()
        headers[name] = header
    return _verify_manifest_dict(manifest, member_sizes, digests, headers)


_FQDN_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def _extract_conf_domain(conf_text: str, *, prefer_ssl_cert: bool = False) -> str | None:
    if prefer_ssl_cert:
        cert_m = re.search(
            r"\bssl_certificate\s+/etc/letsencrypt/live/([^/;\s]+)/fullchain\.pem\s*;",
            conf_text,
        )
        if cert_m:
            cand = cert_m.group(1).strip().lower().rstrip(".")
            if _FQDN_RE.fullmatch(cand):
                return cand
    sm = re.search(r"\bserver_name\s+([^;]+);", conf_text)
    if sm:
        for tok in sm.group(1).split():
            cand = tok.strip().lower().rstrip(".")
            if _FQDN_RE.fullmatch(cand):
                return cand
    if not prefer_ssl_cert:
        cert_m = re.search(
            r"\bssl_certificate\s+/etc/letsencrypt/live/([^/;\s]+)/fullchain\.pem\s*;",
            conf_text,
        )
        if cert_m:
            cand = cert_m.group(1).strip().lower().rstrip(".")
            if _FQDN_RE.fullmatch(cand):
                return cand
    return None


def _parse_compose_services_ports(compose_text: str) -> dict[str, list[int]]:
    """Extract {service_name: [bound_loopback_ports]} from docker-compose.yml."""
    services: dict[str, list[int]] = {}
    in_services = False
    svc_indent = None
    cur_svc = None
    for raw_line in compose_text.splitlines():
        cleaned = raw_line.split("#", 1)[0].rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.lstrip(" ")
        if indent == 0:
            if re.fullmatch(r"services\s*:", stripped):
                in_services = True
                cur_svc = None
                continue
            if in_services:
                break
            continue
        if not in_services:
            continue
        if svc_indent is None:
            svc_indent = indent
        if indent == svc_indent:
            m = re.fullmatch(r"([A-Za-z0-9._-]+)\s*:", stripped)
            if m:
                cur_svc = m.group(1)
                services.setdefault(cur_svc, [])
        elif cur_svc is not None and indent > svc_indent:
            for pm in re.finditer(r"127\.0\.0\.1:(\d{2,5}):\d{1,5}", stripped):
                port_num = int(pm.group(1))
                if port_num not in services[cur_svc]:
                    services[cur_svc].append(port_num)
    return services


def _normalize_node_domains(node_domain) -> tuple[str, tuple[str, ...]]:
    """Accept either a single node domain or a non-empty tuple of equivalent node./node- domains."""
    if isinstance(node_domain, str):
        candidates = (node_domain,)
    elif isinstance(node_domain, (tuple, list)) and node_domain and all(isinstance(d, str) and d for d in node_domain):
        candidates = tuple(node_domain)
    else:
        raise ValueError("节点域名无效")
    bases = {
        cand.removeprefix("node.") if cand.startswith("node.") else cand.removeprefix("node-")
        for cand in candidates
    }
    if len(bases) != 1:
        raise ValueError("节点域名不一致")
    return next(iter(bases)), candidates


def _is_site_nginx_member(name: str) -> bool:
    if not (name.startswith("etc/nginx/conf.d/") and name.endswith(".conf")):
        return False
    base = name.rsplit("/", 1)[-1]
    return base not in ("vault.conf", "vault-acme.conf") and not base.startswith("apps-")


def _is_stream_nginx_member(name: str) -> bool:
    return name.startswith("etc/nginx/streams-enabled/") and name.endswith(".conf")


def verify_archive(plain_tgz: bytes, node_domain: str | tuple[str, ...] | None = None) -> dict:
    """Inspect a compressed archive without printing secrets."""
    return verify_archive_stream(io.BytesIO(plain_tgz), node_domain)


def verify_archive_stream(source, node_domain: str | tuple[str, ...] | None = None) -> dict:
    """Inspect a compressed archive sequentially with bounded decompression."""
    members = {}
    parsed = {}
    disaster = False
    sqlite_headers_ok = {}
    db_headers: dict[str, bytes] = {}
    compose_text = ""
    vault_conf_text = ""
    app_confs: dict[str, str] = {}
    vault_cert_ok = True
    vault_cert_err = ""
    vault_cert_domain = None
    infra_cert_checks: dict[str, bool] = {}
    infra_cert_errors: list[tuple[str, str]] = []
    compose_routes_ok = True
    domain = None
    accepted_node_domains = None
    if node_domain is not None:
        domain, accepted_node_domains = _normalize_node_domains(node_domain)
    manifest = None
    digests = {}
    headers = {}
    with gzip.GzipFile(fileobj=source, mode="rb") as gz:
      limited = LimitedReader(gz)
      with tarfile.open(fileobj=limited, mode="r|") as tf:
        for m in validate_archive_members(tf):
            members[m.name] = m.size
            digest_state = hashlib.sha256()
            header = b""
            capture = m.name in (
                DISASTER_MANIFEST, "etc/vps-control/state.json", "etc/vps-control/listener.json",
                "etc/vps-control/xray.json", "var/lib/vps-web/admin.json", "var/lib/vps-web/hosts.json",
                "meta/dns-records.json", "meta/vps-inventory.json", "opt/infra/docker-compose.yml",
                "etc/nginx/conf.d/vault.conf") or (m.name.startswith("etc/nginx/conf.d/apps-") and m.name.endswith(".conf"))
            if capture and m.size > 4 * 1024 * 1024:
                raise ValueError("灾备包元数据过大")
            content = bytearray()
            member_stream = tf.extractfile(m)
            while chunk := member_stream.read(65536):
                digest_state.update(chunk)
                if len(header) < 20:
                    header += chunk[:20 - len(header)]
                if capture:
                    content.extend(chunk)
            digests[m.name] = digest_state.hexdigest()
            headers[m.name] = header
            if m.name == DISASTER_MANIFEST:
                manifest = json.loads(content)
                if not isinstance(manifest, dict):
                    raise ValueError("灾备清单格式无效")
            elif m.name in ("etc/vps-control/state.json", "etc/vps-control/listener.json", "etc/vps-control/xray.json", "var/lib/vps-web/admin.json", "var/lib/vps-web/hosts.json", "meta/dns-records.json", "meta/vps-inventory.json"):
                obj = json.loads(content)
                if not isinstance(obj, dict):
                    raise ValueError("灾备包元数据格式无效")
                parsed[m.name] = obj
            elif m.name == "opt/infra/docker-compose.yml":
                compose_text = content.decode("utf-8", errors="replace")
            elif m.name == "etc/nginx/conf.d/vault.conf":
                vault_conf_text = content.decode("utf-8", errors="replace")
            elif m.name.startswith("etc/nginx/conf.d/apps-") and m.name.endswith(".conf"):
                app_confs[m.name] = content.decode("utf-8", errors="replace")
            elif m.name.startswith(INFRA_PREFIX):
                if m.name.endswith(".sqlite3"):
                    sqlite_headers_ok[m.name] = header[:16] == b"SQLite format 3\x00"
                elif m.name.endswith(".db") and m.size >= 16:
                    db_headers[m.name] = header[:16]
      while limited.read(65536):
          pass

    if manifest is not None:
        _verify_manifest_dict(manifest, members, digests, headers)

    if domain is None or accepted_node_domains is None:
        inferred_ep = str((parsed.get("etc/vps-control/state.json") or {}).get("endpoint") or "").strip().lower().rstrip(".")
        dns_dom = str((parsed.get("meta/dns-records.json") or {}).get("domain") or "").strip().lower().rstrip(".")
        if inferred_ep and _FQDN_RE.fullmatch(inferred_ep):
            domain, accepted_node_domains = _normalize_node_domains(inferred_ep)
        elif dns_dom and _FQDN_RE.fullmatch(dns_dom):
            domain, accepted_node_domains = _normalize_node_domains((f"node.{dns_dom}", f"node-{dns_dom}"))
        else:
            domain, accepted_node_domains = "", ()

    def _cert_matches_archive(cert_domain: str) -> tuple[bool, str]:
        archive_prefix = f"etc/letsencrypt/archive/{cert_domain}/"
        for name in ("cert", "chain", "fullchain", "privkey"):
            live = f"etc/letsencrypt/live/{cert_domain}/{name}.pem"
            if live not in members:
                return False, "missing"
            if not any(key.startswith(archive_prefix + name) and key.endswith(".pem") and key[len(archive_prefix + name):-4].isdigit() and value == digests[live] and members[key] == members[live] for key, value in digests.items()):
                return False, "mismatch"
        return True, ""

    compose_has_caddy = bool(compose_text) and (
        bool(re.search(r"(?i)\binfra-caddy\b", compose_text))
        or bool(re.search(r"(?m)^\s{2}caddy\s*:", compose_text))
    )
    svc_ports = _parse_compose_services_ports(compose_text) if compose_text else {}
    has_vaultwarden = bool(
        compose_has_caddy
        or ("vaultwarden" in svc_ports)
        or (compose_text and re.search(r"(?i)\binfra-vaultwarden\b", compose_text))
        or bool(vault_conf_text)
        or members.get("etc/nginx/conf.d/vault-acme.conf", 0) > 0
        or (not compose_text and not app_confs)
    )
    if compose_text and not compose_has_caddy:
        if vault_conf_text:
            vault_cert_domain = _extract_conf_domain(vault_conf_text, prefer_ssl_cert=True) or f"vault.{domain}"
            vault_cert_ok, vault_cert_err = _cert_matches_archive(vault_cert_domain)
            infra_cert_checks[vault_cert_domain] = vault_cert_ok
            if not vault_cert_ok:
                infra_cert_errors.append((vault_cert_domain, vault_cert_err))
        for conf_name, conf_txt in sorted(app_confs.items()):
            app_dom = _extract_conf_domain(conf_txt, prefer_ssl_cert=True)
            if not app_dom:
                infra_cert_checks[conf_name] = False
                infra_cert_errors.append((conf_name, "missing"))
                continue
            ok_app_cert, err_app_cert = _cert_matches_archive(app_dom)
            infra_cert_checks[app_dom] = ok_app_cert
            if not ok_app_cert:
                infra_cert_errors.append((app_dom, err_app_cert))

        # Cross-check Compose services <-> Nginx routes consistency
        all_compose_ports = {p for plist in svc_ports.values() for p in plist}
        app_proxy_ports = set()
        for conf_txt in app_confs.values():
            for pm in re.finditer(r"proxy_pass\s+http://127\.0\.0\.1:(\d{2,5})\b", conf_txt):
                app_proxy_ports.add(int(pm.group(1)))
        vault_proxy_ports = {
            int(pm.group(1))
            for pm in re.finditer(r"proxy_pass\s+http://127\.0\.0\.1:(\d{2,5})\b", vault_conf_text)
        }
        all_proxy_ports = vault_proxy_ports | app_proxy_ports
        # Every non-vaultwarden service port in Compose must have a matching apps-*.conf route,
        # and every apps-*.conf proxy_pass port must exist in Compose.
        for svc_name, plist in svc_ports.items():
            if svc_name == "vaultwarden":
                if vault_proxy_ports and plist and not (set(plist) & vault_proxy_ports):
                    compose_routes_ok = False
            else:
                if not plist or not (set(plist) & app_proxy_ports):
                    compose_routes_ok = False
        if app_proxy_ports and not app_proxy_ports.issubset(all_compose_ports):
            compose_routes_ok = False
        if all_proxy_ports and not all_proxy_ports.issubset(all_compose_ports):
            compose_routes_ok = False

    if DISASTER_MANIFEST in members:
        main_ok, main_err = _cert_matches_archive(domain)
        if not main_ok:
            if main_err == "missing":
                raise ValueError("灾备包缺少完整 HTTPS 证书")
            raise ValueError("灾备包的 HTTPS 证书与历史版本不匹配")
        if compose_text and not compose_has_caddy:
            if vault_conf_text and not vault_cert_ok:
                if vault_cert_err == "missing":
                    raise ValueError(f"灾备包缺少完整密码库 HTTPS 证书 ({vault_cert_domain})")
                raise ValueError(f"灾备包的密码库 HTTPS 证书与历史版本不匹配 ({vault_cert_domain})")
            for bad_dom, bad_err in infra_cert_errors:
                if bad_dom == vault_cert_domain:
                    continue
                if bad_err == "missing":
                    raise ValueError(f"灾备包缺少完整应用 HTTPS 证书 ({bad_dom})")
                raise ValueError(f"灾备包的应用 HTTPS 证书与历史版本不匹配 ({bad_dom})")
        if parsed.get("etc/vps-control/state.json", {}).get("monitor_enabled") and "etc/vps-control/usage.json" not in members:
            raise ValueError("灾备包缺少已启用监测节点的用量记录")
        disaster = True

    has_site_conf = any(_is_site_nginx_member(name) for name in members)
    has_stream_conf = any(_is_stream_nginx_member(name) for name in members)
    missing_required = []
    for name in REQUIRED_BACKUP_MEMBERS:
        if name == "etc/nginx/conf.d/vps-site.conf":
            if not has_site_conf:
                missing_required.append(name)
        elif name == "etc/nginx/streams-enabled/vps-stream.conf":
            if not has_stream_conf:
                missing_required.append(name)
        elif name not in members:
            missing_required.append(name)
    state = parsed.get("etc/vps-control/state.json", {})
    listener = parsed.get("etc/vps-control/listener.json", {})
    admin = parsed.get("var/lib/vps-web/admin.json", {})
    hosts = parsed.get("var/lib/vps-web/hosts.json", {})
    dns = parsed.get("meta/dns-records.json", {})
    inv = parsed.get("meta/vps-inventory.json", {})
    tracked_db_files = set(KNOWN_INFRA_SQLITE_DB_FILES)
    raw_tracked_sqlites = inv.get("infra_sqlite_files")
    if isinstance(raw_tracked_sqlites, list):
        tracked_db_files.update(
            str(p).lstrip("/") for p in raw_tracked_sqlites if isinstance(p, str) and p.strip()
        )
    for db_name, hdr in db_headers.items():
        if db_name in tracked_db_files:
            sqlite_headers_ok[db_name] = (hdr == b"SQLite format 3\x00")

    services_raw = inv.get("services")
    if services_raw is not None and not isinstance(services_raw, dict):
        raise ValueError("灾备包服务清单格式无效")
    services = services_raw or {}
    present_files_raw = inv.get("present_files")
    if present_files_raw is not None and not isinstance(present_files_raw, list):
        raise ValueError("灾备包文件清单格式无效")
    present_files = present_files_raw or []
    infra_expected = bool(inv.get("infra_present")) or any(k.startswith(INFRA_PREFIX) for k in members)
    expected_dns_hosts = {"@", "node"}
    if infra_expected:
        if has_vaultwarden:
            expected_dns_hosts.add("vault")
        for conf_txt in app_confs.values():
            app_dom = _extract_conf_domain(conf_txt)
            if app_dom and app_dom.endswith("." + domain):
                sub = app_dom[: -(len(domain) + 1)]
                if sub and sub not in ("@", "node", "v6"):
                    expected_dns_hosts.add(sub)
    dns_records_list = dns.get("records") if isinstance(dns.get("records"), list) else []
    dns_hosts = {r.get("host") for r in dns_records_list if isinstance(r, dict) and r.get("host")}
    dns_ok = (dns_hosts == expected_dns_hosts if infra_expected else len(dns_records_list) == 2)
    infra_complete = True
    if infra_expected:
        if compose_has_caddy:
            mode_files_ok = (
                members.get("opt/infra/caddy/Caddyfile", 0) > 0
                and members.get("etc/nginx/conf.d/vault-acme.conf", 0) > 0
            )
            infra_complete = (
                all(members.get(name, 0) > 0 for name in INFRA_REQUIRED_FILES)
                and mode_files_ok
                and members.get("etc/systemd/system/infra-backup.service", 0) > 0
                and members.get("etc/systemd/system/infra-backup.timer", 0) > 0
                and sqlite_headers_ok.get("opt/infra/vaultwarden/data/db.sqlite3", False)
                and all(sqlite_headers_ok.values())
            )
        elif has_vaultwarden:
            all_infra_certs_ok = vault_cert_ok and all(infra_cert_checks.values())
            mode_files_ok = (
                members.get("etc/nginx/conf.d/vault.conf", 0) > 0
                and all_infra_certs_ok
                and compose_routes_ok
            )
            infra_complete = (
                all(members.get(name, 0) > 0 for name in INFRA_REQUIRED_FILES)
                and mode_files_ok
                and members.get("etc/systemd/system/infra-backup.service", 0) > 0
                and members.get("etc/systemd/system/infra-backup.timer", 0) > 0
                and sqlite_headers_ok.get("opt/infra/vaultwarden/data/db.sqlite3", False)
                and all(sqlite_headers_ok.values())
            )
        else:
            # Pure ntfy / GoatCounter stack without Vaultwarden
            app_sqlite_ok = True
            if "ntfy" in svc_ports:
                ntfy_dbs = [k for k in ("opt/infra/ntfy/lib/user.db", "opt/infra/ntfy/cache/cache.db") if k in members]
                if ntfy_dbs and not all(sqlite_headers_ok.get(k, False) for k in ntfy_dbs):
                    app_sqlite_ok = False
            if "goatcounter" in svc_ports:
                gc_db = "opt/infra/goatcounter/data/goatcounter.sqlite3"
                if gc_db in members and not sqlite_headers_ok.get(gc_db, False):
                    app_sqlite_ok = False
            infra_complete = (
                members.get("opt/infra/docker-compose.yml", 0) > 0
                and bool(app_confs)
                and all(infra_cert_checks.values())
                and compose_routes_ok
                and app_sqlite_ok
                and all(sqlite_headers_ok.values())
            )
    security_hardening_complete = (
        (services.get("nftables") != "active" or members.get("etc/nftables.conf", 0) > 0)
        and (
            services.get("fail2ban") != "active"
            or members.get("etc/fail2ban/jail.local", 0) > 0
            or members.get("etc/fail2ban/jail.d/sshd.local", 0) > 0
        )
        and ("/etc/gai.conf" not in present_files or members.get("etc/gai.conf", 0) > 0)
    )
    schema_checks = {
        "state_has_private_key_and_users": bool(state.get("private_key")) and isinstance(state.get("users"), list) and len(state["users"]) > 0,
        "state_endpoint_matches_domain": state.get("endpoint") in accepted_node_domains,
        "listener_is_9443": listener.get("port") == 9443,
        "admin_has_password_hash": _is_valid_admin_record(admin),
        "helper_and_sudoers_nonempty": (
            members.get("usr/local/sbin/vps-control-helper", 0) > 0
            and members.get("etc/sudoers.d/vps-control-web", 0) > 0
        ),
        "hosts_has_entries": isinstance(hosts.get("hosts"), list) and len(hosts["hosts"]) > 0,
        "route_tuning_complete": (services.get("vps-route-tuning.service") != "active"
                                  or members.get("etc/systemd/system/vps-route-tuning.service", 0) > 0),
        "dns_has_site_and_node_records": dns_ok,
        "infra_stack_complete": infra_complete,
        "security_hardening_complete": security_hardening_complete,
    }
    return {
        "ok": not missing_required and all(schema_checks.values()),
        "member_count": len(members),
        "members": [{"name": k, "bytes": v} for k, v in sorted(members.items())],
        "missing_required": missing_required,
        "schema_checks": schema_checks,
        "captured_at_utc": inv.get("captured_at_utc"),
        "services": inv.get("services"),
        "disaster_bundle": disaster,
        **({"infra_cert_checks": infra_cert_checks} if infra_cert_checks else {}),
    }


def verify_authenticated_archive(source, password, node_domain=None):
    """Authenticate before sequential verification; trust results only after decoder exit."""
    with authenticated_decryption(source, password) as plaintext:
        report = verify_archive_stream(plaintext, node_domain)
        if not report["ok"] or not report["disaster_bundle"]:
            raise ValueError("灾备包验证失败")
    return report




class _LimitedBuffer(io.BytesIO):
    def write(self, data):
        if self.tell() + len(data) > MAX_CIPHERTEXT_BYTES:
            raise ValueError("归档超过大小限制")
        return super().write(data)


class _DigestReader:
    def __init__(self, source):
        self.source = source
        self.digest = hashlib.sha256()
        self.bytes_read = 0

    def read(self, size):
        if size < 0 or size > 65536:
            raise ValueError("归档读取大小无效")
        chunk = self.source.read(size)
        self.bytes_read += len(chunk)
        self.digest.update(chunk)
        return chunk


class VerifiedArchiveStream:
    """Private ciphertext stream tagged with verified (password, node_domain, size) proof."""

    def __init__(self, raw, *, password: bytes, node_domain: str, size: int, preview: dict):
        self._raw = raw
        self._password_digest = hashlib.sha256(password).digest()
        self._node_domain = node_domain
        self._size = size
        self._preview = dict(preview)

    def matches_verification(self, *, password: bytes, node_domain, size: int) -> bool:
        if not isinstance(password, bytes) or self._size != size:
            return False
        if not hmac.compare_digest(self._password_digest, hashlib.sha256(password).digest()):
            return False
        if isinstance(node_domain, (tuple, list)):
            return self._node_domain in node_domain
        return self._node_domain == node_domain

    def read(self, size=-1):
        return self._raw.read(size)

    def seek(self, offset, whence=io.SEEK_SET):
        return self._raw.seek(offset, whence)

    def tell(self):
        return self._raw.tell()

    def close(self):
        return self._raw.close()

    def fileno(self):
        return self._raw.fileno()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def is_verified_export_stream(stream, *, password: bytes, node_domain: str, size: int) -> bool:
    return isinstance(stream, VerifiedArchiveStream) and stream.matches_verification(
        password=password, node_domain=node_domain, size=size
    )


def _write_disaster_archive(output, members, sqlite_sources, architecture):
    """Write compressed archive sequentially to an internal unverified sink."""
    if architecture not in ("x86_64", "aarch64"):
        raise ValueError("不支持的架构")
    names = list(members) + list(sqlite_sources)
    if DISASTER_MANIFEST in names or len(names) != len(set(names)):
        raise ValueError("归档成员重复")
    checksums = {}
    with tarfile.open(fileobj=output, mode="w|gz") as archive:
        total = 0
        for name in names:
            data = snapshot_sqlite(sqlite_sources[name]) if name in sqlite_sources else members[name]()
            raw_mode = None
            if isinstance(data, bytes):
                source, size = io.BytesIO(data), len(data)
            elif isinstance(data, tuple) and len(data) == 2:
                source, size = data
                try:
                    raw_mode = stat.S_IMODE(os.fstat(source.fileno()).st_mode)
                except (AttributeError, OSError, io.UnsupportedOperation):
                    raw_mode = None
            elif isinstance(data, tuple) and len(data) == 3:
                source, size, raw_mode = data
            else:
                raise ValueError("归档源格式错误")
            try:
                if type(size) is not int or size < 0:
                    raise ValueError("归档源大小无效")
                mode = _sanitize_member_mode(name, raw_mode)
                total += size
                item = tarfile.TarInfo(name); item.mode = mode; item.size = size
                list(validate_archive_members([item]))
                if total > MAX_ARCHIVE_BYTES or len(names) > MAX_ARCHIVE_MEMBERS - 1:
                    raise ValueError("归档超过大小限制")
                reader = _DigestReader(source)
                archive.addfile(item, reader)
                if reader.bytes_read != size or source.read(1) != b"":
                    raise ValueError("采集文件大小在读取过程中发生变化")
                if name.startswith((PANEL_PREFIX, INFRA_PREFIX)) or name == DISASTER_BINARY:
                    checksums[name] = reader.digest.hexdigest()
            finally:
                source.close()
            del data
        manifest = json.dumps({"schema": 1, "architecture": architecture, "sha256": checksums}).encode()
        item = tarfile.TarInfo(DISASTER_MANIFEST); item.mode = 0o600; item.size = len(manifest)
        archive.addfile(item, io.BytesIO(manifest))


def build_disaster_archive(members, sqlite_sources, architecture, node_domain):
    """Return compressed plaintext only after full verification."""
    buffer = _LimitedBuffer()
    try:
        _write_disaster_archive(buffer, members, sqlite_sources, architecture)
        result = buffer.getvalue()
        report = verify_archive(result, node_domain)
        if not report["ok"] or not report["disaster_bundle"]:
            raise ValueError("灾备包验证失败")
        return result
    finally:
        buffer.close()


def export_encrypted_archive(members, sqlite_sources, architecture, node_domain, password):
    """Return a private ciphertext file only after authenticated read-back succeeds."""
    if not isinstance(password, bytes) or not 1 <= len(password) <= 256 or any(c in password for c in (b"\n", b"\r", b"\x00")):
        raise ValueError("灾备口令格式无效")
    result = tempfile.TemporaryFile(mode="w+b")
    read_fd, write_fd = os.pipe()
    proc = None
    reader_thread = None
    failures = []
    try:
        salt = secrets.token_bytes(16)
        result.write(DISASTER_HEADER + salt + bytes(32))
        key = hashlib.pbkdf2_hmac("sha256", password, DISASTER_HEADER + salt, 600_000)
        mac = hmac.new(key, digestmod="sha256")
        os.write(write_fd, password + b"\n"); os.close(write_fd); write_fd = -1
        proc = subprocess.Popen(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt", "-pass", f"fd:{read_fd}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=(read_fd,))
        os.close(read_fd); read_fd = -1
        def collect():
            total = 0
            try:
                while chunk := proc.stdout.read(65536):
                    total += len(chunk)
                    if total > MAX_CIPHERTEXT_BYTES:
                        raise ValueError("灾备包超过大小限制")
                    result.write(chunk); mac.update(chunk)
            except Exception as error:
                failures.append(error)
                proc.kill()
            finally:
                proc.stdout.close()
        reader_thread = threading.Thread(target=collect, daemon=True)
        reader_thread.start()
        try:
            _write_disaster_archive(proc.stdin, members, sqlite_sources, architecture)
            proc.stdin.close()
        except BaseException:
            proc.kill()
            try:
                proc.stdin.close()
            except OSError:
                pass
            reader_thread.join()
            if failures:
                raise failures[0]
            raise
        else:
            reader_thread.join()
        if failures:
            raise failures[0]
        if proc.wait() != 0:
            raise ValueError("灾备包加密失败")
        result.seek(len(DISASTER_HEADER) + len(salt)); result.write(mac.digest()); result.flush()
        result.seek(0, os.SEEK_END)
        total_size = result.tell()
        result.seek(0)
        report = verify_authenticated_archive(result, password, node_domain)
        preview = sanitized_preview(report)
        result.seek(0)
        return VerifiedArchiveStream(result, password=password, node_domain=node_domain, size=total_size, preview=preview)
    except BaseException:
        result.close()
        raise
    finally:
        if read_fd >= 0: os.close(read_fd)
        if write_fd >= 0: os.close(write_fd)
        if proc is not None and proc.poll() is None:
            proc.kill(); proc.wait()


def _checked_file_source(root_fd, name, opened):
    """Reopen by path once, then verify the opened object's original identity."""
    try:
        info = os.fstat(opened.fileno())
        identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    finally:
        opened.close()
    def open_checked():
        stream, size = open_rooted_file(root_fd, name)
        info = os.fstat(stream.fileno())
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != identity:
            stream.close()
            raise ValueError("采集文件已发生变化")
        return stream, size
    return open_checked


def collect_fixed_sources(root_fd, *, domain=None, runtime_files=None, include_infra=False):
    """Prepare fixed CLI file sources beneath a trusted root descriptor.

    This preliminary collector intentionally does not discover certificates, runtime
    assets, infra databases or generate metadata; it must not be used for export yet.
    """
    required = set(REQUIRED_BACKUP_MEMBERS)
    candidates = {path.lstrip("/") for path in REMOTE_FILES} | required
    sources = {}
    dynamic_required = {"etc/nginx/conf.d/vps-site.conf", "etc/nginx/streams-enabled/vps-stream.conf"}
    for name in sorted(candidates):
        try:
            stream, _ = open_rooted_file(root_fd, name)
        except FileNotFoundError:
            if name in required and name not in dynamic_required:
                raise ValueError("缺少必需的灾备文件: " + name)
            continue
        sources[name] = _checked_file_source(root_fd, name, stream)
    for rel_dir, predicate, content_markers, req_label in (
        (("etc", "nginx", "conf.d"), lambda n: n.endswith(".conf") and n not in ("vault.conf", "vault-acme.conf") and not n.startswith("apps-"), (b"127.0.0.1:8080",), "etc/nginx/conf.d/vps-site.conf"),
        (("etc", "nginx", "streams-enabled"), lambda n: n.endswith(".conf"), (b"ssl_preread", b"127.0.0.1:9443"), "etc/nginx/streams-enabled/vps-stream.conf"),
    ):
        found_any = any(
            (_is_site_nginx_member(k) if rel_dir[-1] == "conf.d" else _is_stream_nginx_member(k))
            for k in sources
        )
        dir_fd = os.dup(root_fd)
        try:
            for part in rel_dir:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                os.close(dir_fd); dir_fd = child
            for entry in sorted(os.scandir(dir_fd), key=lambda item: item.name):
                if not predicate(entry.name):
                    continue
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    continue
                member = "/".join((*rel_dir, entry.name))
                if member not in sources:
                    stream, _ = open_rooted_file(root_fd, member)
                    preview = stream.read(65536)
                    if not any(marker in preview for marker in content_markers):
                        stream.close()
                        continue
                    stream.seek(0)
                    sources[member] = _checked_file_source(root_fd, member, stream)
                found_any = True
        except FileNotFoundError:
            pass
        finally:
            os.close(dir_fd)
        if not found_any:
            raise ValueError("缺少必需的灾备文件: " + req_label)
    if domain is not None or runtime_files is not None:
        if domain is None or runtime_files is None:
            raise ValueError("证书和运行清单必须同时提供")
        sources.update(collect_runtime_certificate_sources(root_fd, domain, runtime_files))
    if include_infra:
        sources.update(collect_infra_sources(root_fd))
    return sources


def collect_infra_sources(root_fd):
    """Discover bounded infra files beneath the trusted root; SQLite is separate."""
    sources = {}
    def walk(fd, prefix, relative):
        for entry in sorted(os.scandir(fd), key=lambda item: item.name):
            name = entry.name
            parts = relative + (name,)
            if (parts[0] in ("backups", "caddy") or parts[:3] == ("vaultwarden", "data", "tmp")
                    or name.endswith(("-wal", "-shm", ".lock")) or name.startswith(".env.bak-")):
                continue
            member = prefix + "/" + name
            if entry.is_symlink():
                raise ValueError("基础设施包含不安全链接")
            if entry.is_dir(follow_symlinks=False):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try: walk(child, member, parts)
                finally: os.close(child)
            elif entry.is_file(follow_symlinks=False):
                if member in INFRA_DATABASE_MEMBERS:
                    continue
                if name.endswith((".db", ".sqlite3")):
                    raise ValueError("发现未纳入快照清单的数据库")
                stream, _ = open_rooted_file(root_fd, member)
                try:
                    if stream.read(16) == b"SQLite format 3\x00":
                        raise ValueError("发现未纳入快照清单的数据库")
                    sources[member] = _checked_file_source(root_fd, member, stream)
                except BaseException:
                    stream.close()
                    raise
            else:
                raise ValueError("基础设施包含不支持的文件类型")
    directory = os.dup(root_fd)
    try:
        for part in ("opt", "infra"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory); directory = child
        walk(directory, "opt/infra", ())
    finally:
        os.close(directory)
    if "opt/infra/docker-compose.yml" not in sources:
        raise ValueError("基础设施必需文件缺失")
    compose_stream, _ = sources["opt/infra/docker-compose.yml"]()
    try:
        compose_raw = compose_stream.read(256 * 1024).decode("utf-8", errors="replace")
    finally:
        compose_stream.close()
    has_vw = bool(
        re.search(r"(?m)^\s{2}vaultwarden\s*:", compose_raw)
        or re.search(r"(?i)\binfra-vaultwarden\b", compose_raw)
    )
    if has_vw and not set(INFRA_REQUIRED_FILES).difference(INFRA_DATABASE_MEMBERS).issubset(sources):
        raise ValueError("基础设施必需文件缺失")
    conf = os.dup(root_fd)
    try:
        for part in ("etc", "nginx", "conf.d"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=conf)
            os.close(conf); conf = child
        for entry in sorted(os.scandir(conf), key=lambda item: item.name):
            if not (entry.name.startswith("apps-") and entry.name.endswith(".conf")):
                continue
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                raise ValueError("应用配置文件不安全")
            name = "etc/nginx/conf.d/" + entry.name
            stream, _ = open_rooted_file(root_fd, name)
            sources[name] = _checked_file_source(root_fd, name, stream)
    finally:
        os.close(conf)
    return sources


def _discover_cert_domains(root_fd, domain):
    """Discover main domain plus any certificate domains from Nginx configs and live/ directory."""
    discovered = [domain]
    seen = {domain}

    def _add(candidate):
        if isinstance(candidate, str) and _FQDN_RE.fullmatch(candidate):
            if (candidate == domain or candidate.endswith("." + domain)) and candidate not in seen:
                seen.add(candidate)
                discovered.append(candidate)

    # 1) Inspect etc/nginx/conf.d/{vault.conf, apps-*.conf} when present
    conf_fd = os.dup(root_fd)
    try:
        for part in ("etc", "nginx", "conf.d"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=conf_fd)
            os.close(conf_fd); conf_fd = child
        for entry in sorted(os.scandir(conf_fd), key=lambda item: item.name):
            if entry.name != "vault.conf" and not (entry.name.startswith("apps-") and entry.name.endswith(".conf")):
                continue
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            stream, _ = open_rooted_file(root_fd, "etc/nginx/conf.d/" + entry.name)
            with stream:
                text = stream.read(256 * 1024).decode("utf-8", errors="replace")
            _add(_extract_conf_domain(text, prefer_ssl_cert=True))
    except FileNotFoundError:
        pass
    finally:
        os.close(conf_fd)

    # 2) Discover any live/ subdirectories matching domain or *.<domain>
    live_fd = os.dup(root_fd)
    try:
        for part in ("etc", "letsencrypt", "live"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=live_fd)
            os.close(live_fd); live_fd = child
        for entry in sorted(os.scandir(live_fd), key=lambda item: item.name):
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            _add(entry.name)
    except FileNotFoundError:
        pass
    finally:
        os.close(live_fd)

    return discovered


def collect_runtime_certificate_sources(root_fd, domain, runtime_files):
    """Collect internal runtime files and discovered Certbot groups without following arbitrary links.

    ``runtime_files`` must come from release_manifest, never an HTTP request.
    Returned callbacks open only beneath root_fd; caller owns its lifetime.
    """
    if not isinstance(domain, str) or not _FQDN_RE.fullmatch(domain):
        raise ValueError("主域名无效")
    required = {"app.py", "hosted.py", "remote.py", "web/index.html"}
    if not required.issubset(runtime_files):
        raise ValueError("缺少必需运行文件")
    sources = {}
    for name in [DISASTER_BINARY] + [PANEL_PREFIX + name for name in runtime_files]:
        stream, _ = open_rooted_file(root_fd, name)
        sources[name] = _checked_file_source(root_fd, name, stream)
    for cert_domain in _discover_cert_domains(root_fd, domain):
        directory = os.dup(root_fd)
        try:
            for part in ("etc", "letsencrypt", "live", cert_domain):
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                os.close(directory); directory = child
            for kind in ("cert", "chain", "fullchain", "privkey"):
                name = kind + ".pem"
                target = os.readlink(name, dir_fd=directory)
                pattern = r"\.\./\.\./archive/" + re.escape(cert_domain) + "/" + kind + r"[1-9][0-9]*\.pem"
                if not re.fullmatch(pattern, target):
                    raise ValueError("证书链接无效")
                archive_name = "etc/letsencrypt/archive/" + cert_domain + "/" + target.rsplit("/", 1)[1]
                live_name = "etc/letsencrypt/live/" + cert_domain + "/" + name
                stream, _ = open_rooted_file(root_fd, archive_name)
                checked = _checked_file_source(root_fd, archive_name, stream)
                sources[live_name] = checked
                sources[archive_name] = checked
        finally:
            os.close(directory)
        archive_directory = os.dup(root_fd)
        try:
            for part in ("etc", "letsencrypt", "archive", cert_domain):
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=archive_directory)
                os.close(archive_directory); archive_directory = child
            for filename in sorted(os.listdir(archive_directory)):
                if filename.endswith(".lock"):
                    continue
                name = "etc/letsencrypt/archive/" + cert_domain + "/" + filename
                if name in sources:
                    continue
                stream, _ = open_rooted_file(root_fd, name)
                sources[name] = _checked_file_source(root_fd, name, stream)
        finally:
            os.close(archive_directory)
    return sources


INFRA_DATABASE_MEMBERS = (
    "opt/infra/vaultwarden/data/db.sqlite3",
    "opt/infra/ntfy/lib/user.db",
    "opt/infra/ntfy/cache/cache.db",
    "opt/infra/goatcounter/data/goatcounter.sqlite3",
)


def iter_infra_snapshots(connections, *, max_bytes=MAX_MEMBER_BYTES):
    """Snapshot four fixed, already-open SQLite connections one at a time.

    The caller owns the connections. This helper does not establish a trusted
    filesystem source and is not itself an export collector.
    """
    if set(connections) != set(INFRA_DATABASE_MEMBERS):
        raise ValueError("基础设施数据库清单不完整")
    for name in INFRA_DATABASE_MEMBERS:
        yield name, snapshot_sqlite(connections[name], max_bytes=max_bytes)


def synthetic_metadata(inventory, state, node_domain, source_ip, app_domains, *, has_vaultwarden=True, provider="generic"):
    """Build CLI-compatible metadata from already trusted, supplied observations.

    The caller must obtain and validate observations; this function does not query
    the host or DNS. It is not wired to production export.
    """
    if not isinstance(inventory, dict) or not isinstance(state, dict):
        raise ValueError("元数据格式错误")
    if not node_domain.startswith("node.") or not _FQDN_RE.fullmatch(node_domain):
        raise ValueError("节点域名无效")
    base = node_domain.removeprefix("node.")
    address = ipaddress.ip_address(source_ip)
    labels = ["@", "node", "vault"] if has_vaultwarden else ["@", "node"]
    for domain in app_domains:
        if not isinstance(domain, str) or not domain.endswith("." + base):
            raise ValueError("应用域名无效")
        label = domain[:-(len(base) + 1)]
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError("应用域名无效")
        if label not in labels and label != "v6": labels.append(label)
    dns = {"domain": base, "provider": provider, "records": [
        {"host": label, "type": "A" if address.version == 4 else "AAAA", "value": str(address)} for label in labels],
        "ipv6_endpoint": state.get("ipv6_endpoint") or "",
        "note": "根据源主机地址生成，切换前须另外核验权威 DNS 和独立 IPv6 入口。"}
    return {"meta/vps-inventory.json": json.dumps(inventory, ensure_ascii=False, indent=2).encode(),
            "meta/dns-records.json": json.dumps(dns, ensure_ascii=False, indent=2).encode()}
