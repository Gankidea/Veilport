#!/usr/bin/env python3
"""Unattended offsite pull and restore verification for /opt/infra/backups/*.tar.gz.enc.

Pure Python 3.10+ standard library + OpenSSL CLI.
Key safety guarantees:
- Pinned Ed25519 SSH read-only listing and incremental pull.
- SHA-256 verification against remote digest before decryption.
- Passphrase accepted only via env var or file (never CLI arg, never logged).
- Zero plaintext tar extraction to disk; tar safety checks block path traversal, symlinks,
  hardlinks, special files, and tar bombs.
- Vaultwarden SQLite db.sqlite3 is verified read-only via PRAGMA integrity_check == ok
  and table_count > 0 inside a 0700 temp directory cleaned in finally.
- Atomic fsync + os.replace persistence (0600) and retention pruning ONLY after at least
  one latest valid backup passes verification with zero pull/verify failures.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import selectors
import shlex
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_HOSTS = LOCAL_DIR / "hosts.json"
DEFAULT_KNOWN_HOSTS = LOCAL_DIR / "known_hosts"
DEFAULT_REMOTE_DIR = "/opt/infra/backups"
DEFAULT_CIPHER = "aes-256-cbc"
DEFAULT_PBKDF2_ITER = 200000
DEFAULT_KEEP = 7
DEFAULT_MAX_AGE_HOURS = 36.0
DEFAULT_TIMESTAMP_TZ = "utc"
DEFAULT_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_MEMBERS = 10_000

BACKUP_NAME_RE = re.compile(r"^infra-(\d{8})-(\d{6})\.tar\.gz\.enc$")
TZ_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
PASS_ENV_INTERNAL = "VPS_INFRA_DECRYPT_PASS"


def resolve_timestamp_tz(raw_tz: str | None = DEFAULT_TIMESTAMP_TZ) -> tuple[str, dt.tzinfo]:
    """Validate and resolve backup filename timestamp timezone (utc, cst/asia/shanghai, or +/-HH:MM)."""
    if not isinstance(raw_tz, str) or not raw_tz.strip():
        raise ValueError(f"非法 --timestamp-tz 参数: {raw_tz!r}")
    token = raw_tz.strip().lower()
    if token in ("utc", "z", "+00:00", "+0000", "gmt"):
        return "UTC", dt.timezone.utc
    if token in ("cst", "asia/shanghai", "beijing"):
        return "UTC+08:00", dt.timezone(dt.timedelta(hours=8))
    match = TZ_OFFSET_RE.fullmatch(token)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours, minutes = int(match.group(2)), int(match.group(3))
        if hours > 14 or minutes >= 60 or (hours == 14 and minutes > 0):
            raise ValueError(f"非法 --timestamp-tz 时区偏移: {raw_tz!r}")
        offset = dt.timedelta(hours=sign * hours, minutes=sign * minutes)
        label = f"UTC{match.group(1)}{hours:02d}:{minutes:02d}"
        return label, dt.timezone(offset)
    raise ValueError(f"不支持的 --timestamp-tz 时区: {raw_tz!r}（支持 utc、cst、asia/shanghai 或 +HH:MM/-HH:MM）")


def validate_remote_dir(remote_dir: str) -> str:
    if not isinstance(remote_dir, str) or not remote_dir.startswith("/"):
        raise ValueError(f"远端备份目录必须为绝对路径: {remote_dir!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in remote_dir):
        raise ValueError("远端备份目录禁止包含控制字符或换行")
    if any(part == ".." for part in Path(remote_dir).parts):
        raise ValueError(f"远端备份目录禁止包含 .. 路径段: {remote_dir!r}")
    return remote_dir

REMOTE_LIST_SCRIPT = r"""
import hashlib, json, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
pattern = re.compile(r"^infra-\d{8}-\d{6}\.tar\.gz\.enc$")
max_bytes = int(sys.argv[2])

if root.is_symlink() or not root.is_dir():
    raise ValueError("远端备份目录不存在或为符号链接: " + str(root))

items = []
for entry in sorted(root.iterdir(), key=lambda p: p.name):
    if not pattern.fullmatch(entry.name):
        continue
    if entry.is_symlink() or not entry.is_file():
        continue
    st = entry.stat()
    if st.st_size <= 0 or st.st_size > max_bytes:
        continue
    h = hashlib.sha256()
    with entry.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    items.append({
        "name": entry.name,
        "size": st.st_size,
        "mtime": int(st.st_mtime),
        "sha256": h.hexdigest(),
    })

print(json.dumps({"remote_dir": str(root), "files": items}, ensure_ascii=False))
"""

REMOTE_CAT_SCRIPT = r"""
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
name = sys.argv[2]
max_bytes = int(sys.argv[3])
if not re.fullmatch(r"infra-\d{8}-\d{6}\.tar\.gz\.enc", name):
    raise ValueError("非法远端备份文件名")
target = root / name
if target.is_symlink() or not target.is_file() or target.parent.resolve() != root.resolve():
    raise ValueError("远端备份文件不存在或路径异常")
if target.stat().st_size > max_bytes:
    raise ValueError("远端备份文件超出体积上限")
with target.open("rb") as fh:
    while True:
        chunk = fh.read(65536)
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
sys.stdout.buffer.flush()
"""


def load_host(hosts_file: Path, host_id: str) -> dict:
    data = json.loads(Path(hosts_file).read_text(encoding="utf-8"))
    matches = [h for h in data.get("hosts", []) if isinstance(h, dict) and h.get("id") == host_id]
    if not host_id or len(matches) != 1:
        raise ValueError(f"在清单中未找到唯一主机记录: {host_id}")
    host = matches[0]
    if not host.get("host") or host.get("revocation") or host.get("retirement"):
        raise ValueError(f"源主机缺少地址或处于退役状态: {host_id}")
    if not host.get("host_key_alias"):
        raise ValueError(f"源主机 {host_id} 缺少固定 SSH 指纹 (host_key_alias)，拒绝执行")
    return host


def build_ssh_command(host: dict, known_hosts: Path) -> list[str]:
    if not host.get("host_key_alias"):
        raise ValueError("源主机缺少固定 SSH 指纹 (host_key_alias)")
    if not host.get("identity"):
        raise ValueError("源主机缺少私钥路径 (identity)")
    return [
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


def parse_backup_timestamp(name: str, timestamp_tz: str = DEFAULT_TIMESTAMP_TZ) -> float | None:
    _, tz = resolve_timestamp_tz(timestamp_tz)
    match = BACKUP_NAME_RE.fullmatch(name)
    if not match:
        return None
    try:
        parsed = dt.datetime.strptime(match.group(1) + match.group(2), "%Y%m%d%H%M%S").replace(tzinfo=tz)
        return parsed.timestamp()
    except ValueError:
        return None


def parse_backup_timestamp_utc(name: str) -> float | None:
    return parse_backup_timestamp(name, "utc")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_sha256_sidecar(sidecar: Path, expected_name: str) -> str | None:
    if sidecar.is_symlink() or not sidecar.is_file():
        return None
    text = sidecar.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return None
    parts = text.split()
    if len(parts) == 1:
        digest = parts[0].lower()
    elif len(parts) >= 2 and parts[1].lstrip("*") == expected_name:
        digest = parts[0].lower()
    else:
        return None
    if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
        return digest
    return None


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"拒绝写入符号链接: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def resolve_passphrase_source(
    *,
    passphrase_env: str | None = None,
    passphrase_file: Path | None = None,
) -> tuple[dict, list[str]]:
    """Resolve passphrase source securely without exposing secrets in argv or logs."""
    warnings: list[str] = []
    if bool(passphrase_env) == bool(passphrase_file):
        raise ValueError("必须且仅能指定 --passphrase-env 或 --passphrase-file 之一")
    if passphrase_env:
        val = os.environ.get(passphrase_env, "")
        if not val or not val.splitlines()[0]:
            raise ValueError(f"环境变量 {passphrase_env} 未设置或为空")
        return {"kind": "env", "value": val.splitlines()[0]}, warnings

    pfile = Path(passphrase_file)
    if pfile.is_symlink() or not pfile.is_file():
        raise ValueError(f"口令文件不存在或为符号链接: {pfile}")
    mode = stat.S_IMODE(pfile.stat().st_mode)
    if mode & 0o077:
        warnings.append(f"passphrase_file_permissions_too_open:{oct(mode)}")
    raw = pfile.read_text(encoding="utf-8")
    if not raw.strip():
        raise ValueError(f"口令文件为空: {pfile}")
    return {"kind": "file", "path": pfile}, warnings


def decrypt_stream_to_bytes(
    enc_path: Path,
    pass_source: dict,
    *,
    cipher: str = DEFAULT_CIPHER,
    pbkdf2_iter: int = DEFAULT_PBKDF2_ITER,
    md: str | None = None,
    max_bytes: int = DEFAULT_MAX_EXTRACTED_BYTES,
    timeout: float = 60.0,
) -> bytes:
    """Stream-decrypt an OpenSSL encrypted archive in memory with strict byte cap and non-blocking deadline."""
    if not re.fullmatch(r"[a-z0-9-]+", cipher):
        raise ValueError(f"非法加密算法名: {cipher}")
    if pbkdf2_iter < 1000:
        raise ValueError("pbkdf2_iter 不合法")
    if timeout <= 0:
        raise ValueError("timeout 必须 > 0")

    cmd = ["openssl", "enc", "-d", f"-{cipher}", "-pbkdf2", "-iter", str(pbkdf2_iter)]
    if md:
        if not re.fullmatch(r"[a-z0-9]+", md):
            raise ValueError(f"非法摘要算法名: {md}")
        cmd += ["-md", md]

    env = dict(os.environ)
    if pass_source["kind"] == "file":
        cmd += ["-pass", f"file:{pass_source['path']}"]
    else:
        env[PASS_ENV_INTERNAL] = pass_source["value"]
        cmd += ["-pass", f"env:{PASS_ENV_INTERNAL}"]

    cmd += ["-in", str(enc_path)]
    chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total = 0
    stderr_total = 0
    deadline = time.monotonic() + float(timeout)
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
        try:
            assert proc.stdout is not None and proc.stderr is not None
            stdout_fd = proc.stdout.fileno()
            stderr_fd = proc.stderr.fileno()
            os.set_blocking(stdout_fd, False)
            os.set_blocking(stderr_fd, False)
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
                sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
                while sel.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        proc.kill()
                        proc.wait(timeout=5)
                        raise TimeoutError("OpenSSL 解密超时")
                    events = sel.select(timeout=min(remaining, 0.2))
                    if not events:
                        continue
                    for key, _ in events:
                        stream = key.fileobj
                        fd = stream.fileno()
                        try:
                            data = os.read(fd, 65536)
                        except BlockingIOError:
                            continue
                        if not data:
                            sel.unregister(stream)
                            continue
                        if key.data == "stdout":
                            total += len(data)
                            if total > max_bytes:
                                proc.kill()
                                proc.wait(timeout=5)
                                raise ValueError("解密数据超出体积上限（疑似异常归档）")
                            chunks.append(data)
                        elif stderr_total < 4096:
                            take = data[: 4096 - stderr_total]
                            stderr_chunks.append(take)
                            stderr_total += len(take)

            wait_left = max(0.05, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=wait_left)
            except subprocess.TimeoutExpired as exc:
                proc.kill()
                proc.wait(timeout=5)
                raise TimeoutError("OpenSSL 解密超时") from exc
        except Exception:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            raise

    stderr_data = b"".join(stderr_chunks)
    if rc != 0:
        # Never echo secret material; sanitize stderr to short error tag.
        hint = stderr_data.decode("utf-8", errors="replace").strip().splitlines()
        summary = hint[-1][:120] if hint else f"rc={rc}"
        raise ValueError(f"OpenSSL 解密失败（口令错误或密文损坏）: {summary}")
    return b"".join(chunks)


def _is_safe_tar_member_name(name: str) -> bool:
    if not name or name.startswith("/") or "\x00" in name:
        return False
    normalized = name[2:] if name.startswith("./") else name
    parts = Path(normalized).parts
    if any(part in ("..", "") for part in parts):
        return False
    if Path(normalized).is_absolute():
        return False
    return True


def _verify_sqlite_bytes(db_bytes: bytes) -> dict:
    if not db_bytes.startswith(b"SQLite format 3\x00"):
        raise ValueError("Vaultwarden 数据库文件头无效（非 SQLite 3 格式）")
    with tempfile.TemporaryDirectory(prefix="vps-infra-sq-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        tmp_db = Path(tmp_dir) / "db.sqlite3"
        fd = os.open(tmp_db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(db_bytes)
            os.chmod(tmp_db, 0o600)
            conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True, timeout=10)
            try:
                row = conn.execute("PRAGMA integrity_check").fetchone()
                if not row or row[0] != "ok":
                    raise ValueError(f"SQLite PRAGMA integrity_check 未通过: {row}")
                table_row = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()
                table_count = int(table_row[0]) if table_row else 0
                if table_count <= 0:
                    raise ValueError("Vaultwarden SQLite 数据库无业务表（table_count == 0）")
            finally:
                conn.close()
        finally:
            tmp_db.unlink(missing_ok=True)
    return {"integrity_check": "ok", "table_count": table_count, "size_bytes": len(db_bytes)}


def verify_encrypted_infra_archive(
    enc_path: Path,
    pass_source: dict,
    *,
    cipher: str = DEFAULT_CIPHER,
    pbkdf2_iter: int = DEFAULT_PBKDF2_ITER,
    md: str | None = None,
    sqlite_basename: str = "db.sqlite3",
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_extracted_bytes: int = DEFAULT_MAX_EXTRACTED_BYTES,
) -> dict:
    """Decrypt archive in memory, audit tar safety, and verify Vaultwarden SQLite integrity."""
    plain_tgz = decrypt_stream_to_bytes(
        enc_path,
        pass_source,
        cipher=cipher,
        pbkdf2_iter=pbkdf2_iter,
        md=md,
        max_bytes=max_extracted_bytes,
    )

    seen: set[str] = set()
    member_count = 0
    total_extracted = 0
    sqlite_matches: list[tuple[str, bytes]] = []

    try:
        with tarfile.open(fileobj=io.BytesIO(plain_tgz), mode="r:gz") as tf:
            for member in tf:
                member_count += 1
                if member_count > max_members:
                    raise ValueError(f"归档成员数超过安全上限 ({max_members})")
                if not _is_safe_tar_member_name(member.name):
                    raise ValueError(f"检测到非法归档路径（绝对路径或路径穿越）: {member.name}")
                clean_name = member.name[2:] if member.name.startswith("./") else member.name
                clean_key = clean_name.rstrip("/")
                if clean_key in seen:
                    raise ValueError(f"归档包含重复成员: {clean_key}")
                seen.add(clean_key)

                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ValueError(f"归档包含禁止的链接或特殊设备文件: {member.name}")
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ValueError(f"归档包含不支持的成员类型: {member.name}")
                if member.size < 0:
                    raise ValueError(f"归档成员大小无效: {member.name}")
                total_extracted += member.size
                if total_extracted > max_extracted_bytes:
                    raise ValueError("归档解压总字节超出安全上限（防 tar bomb）")

                if clean_key == sqlite_basename or clean_key.endswith("/" + sqlite_basename):
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise ValueError(f"无法读取数据库成员: {member.name}")
                    data = extracted.read(max_extracted_bytes + 1)
                    if len(data) > max_extracted_bytes:
                        raise ValueError("数据库成员体积超出安全上限")
                    sqlite_matches.append((clean_key, data))
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError(f"归档解压失败或格式损坏: {exc}") from exc

    if not sqlite_matches:
        raise ValueError(f"归档缺少必需的 Vaultwarden SQLite 数据库成员 ({sqlite_basename})")

    # Prefer vaultwarden path if multiple sqlite files ever existed; verify all matched databases.
    verified_dbs: dict[str, dict] = {}
    for db_name, db_bytes in sqlite_matches:
        verified_dbs[db_name] = _verify_sqlite_bytes(db_bytes)

    return {
        "verified": True,
        "member_count": member_count,
        "total_extracted_bytes": total_extracted,
        "databases": verified_dbs,
    }


def _default_list_remote(host: dict, known_hosts: Path, remote_dir: str, max_bytes: int) -> list[dict]:
    clean_dir = validate_remote_dir(remote_dir)
    remote_cmd = shlex.join(["python3", "-B", "-", clean_dir, str(int(max_bytes))])
    cmd = build_ssh_command(host, known_hosts) + [remote_cmd]
    proc = subprocess.run(cmd, input=REMOTE_LIST_SCRIPT, text=True, capture_output=True, timeout=45)
    if proc.returncode != 0:
        raise RuntimeError(f"远端备份列举失败 (rc={proc.returncode}): {proc.stderr[-300:]}")
    payload = json.loads(proc.stdout)
    return list(payload.get("files") or [])


def _default_download_remote(
    host: dict,
    known_hosts: Path,
    remote_dir: str,
    filename: str,
    dest_part: Path,
    max_bytes: int,
) -> str:
    clean_dir = validate_remote_dir(remote_dir)
    if not isinstance(filename, str) or not BACKUP_NAME_RE.fullmatch(filename):
        raise ValueError(f"非法远端备份文件名: {filename!r}")
    remote_cmd = shlex.join(["python3", "-B", "-", clean_dir, filename, str(int(max_bytes))])
    cmd = build_ssh_command(host, known_hosts) + [remote_cmd]
    h = hashlib.sha256()
    total = 0
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        proc.stdin.write(REMOTE_CAT_SCRIPT.encode("utf-8"))
        proc.stdin.close()

        fd = os.open(dest_part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as out_fh:
                while True:
                    chunk = proc.stdout.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        proc.kill()
                        raise ValueError("远端下载流超出体积上限")
                    h.update(chunk)
                    out_fh.write(chunk)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            stderr_data = proc.stderr.read(4096)
            rc = proc.wait(timeout=30)
            if rc != 0:
                raise RuntimeError(f"远端流式拉取失败 (rc={rc}): {stderr_data.decode('utf-8', 'replace')[-200:]}")
        except Exception:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            dest_part.unlink(missing_ok=True)
            raise
    return h.hexdigest()


def pull_and_verify_infra_backups(
    host: dict,
    dest_dir: Path,
    pass_source: dict | None,
    *,
    remote_dir: str = DEFAULT_REMOTE_DIR,
    known_hosts: Path = DEFAULT_KNOWN_HOSTS,
    keep: int = DEFAULT_KEEP,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    timestamp_tz: str = DEFAULT_TIMESTAMP_TZ,
    cipher: str = DEFAULT_CIPHER,
    pbkdf2_iter: int = DEFAULT_PBKDF2_ITER,
    md: str | None = None,
    dry_run: bool = False,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    now_utc: float | None = None,
    list_remote_fn: Callable[[dict, Path, str, int], list[dict]] | None = None,
    download_remote_fn: Callable[[dict, Path, str, str, Path, int], str] | None = None,
    pass_warnings: Sequence[str] = (),
) -> dict:
    """Incrementally pull /opt/infra/backups/*.tar.gz.enc, verify integrity, and prune safely."""
    if keep < 1:
        raise ValueError("--keep 必须 >= 1")
    if max_age_hours <= 0:
        raise ValueError("--max-age-hours 必须 > 0")
    tz_label, _ = resolve_timestamp_tz(timestamp_tz)
    if not dry_run and pass_source is None:
        raise ValueError("非 --dry-run 模式必须提供解密口令来源")
    clean_remote_dir = validate_remote_dir(remote_dir)

    dest = Path(dest_dir)
    if dest.is_symlink():
        raise ValueError(f"目标备份目录不能是符号链接: {dest}")
    if not dry_run:
        dest.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(dest, 0o700)

    lister = list_remote_fn or _default_list_remote
    downloader = download_remote_fn or _default_download_remote
    now_ts = time.time() if now_utc is None else float(now_utc)

    remote_files = lister(host, known_hosts, clean_remote_dir, max_archive_bytes)
    valid_remote: list[dict] = []
    for item in remote_files:
        name = str(item.get("name") or "")
        digest = str(item.get("sha256") or "").lower()
        if not BACKUP_NAME_RE.fullmatch(name):
            continue
        if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest):
            continue
        valid_remote.append({
            "name": name,
            "size": int(item.get("size") or 0),
            "mtime": int(item.get("mtime") or 0),
            "sha256": digest,
        })
    valid_remote.sort(key=lambda r: r["name"])

    # Only pull missing/mismatched archives inside the latest `keep` window to avoid pull-then-prune churn.
    older_outside = valid_remote[:-keep] if len(valid_remote) > keep else []
    pull_window = valid_remote[-keep:] if len(valid_remote) > keep else valid_remote
    skipped_outside_keep_window = [item["name"] for item in older_outside]

    skipped_existing: list[str] = []
    planned_pull: list[str] = []
    pulled_verified: list[dict] = []
    existing_verified: list[dict] = []
    errors: list[dict] = []
    warnings = list(pass_warnings)

    for item in pull_window:
        name = item["name"]
        final_path = dest / name
        sidecar_path = dest / (name + ".sha256")
        already_synced = False

        if final_path.exists() and not final_path.is_symlink():
            recorded = _read_sha256_sidecar(sidecar_path, name)
            if recorded == item["sha256"] and sha256_file(final_path) == item["sha256"]:
                already_synced = True

        if already_synced:
            skipped_existing.append(name)
            continue

        if dry_run:
            planned_pull.append(name)
            continue

        part_path = dest / f".{name}.part.{os.getpid()}"
        part_path.unlink(missing_ok=True)
        try:
            actual_sha = downloader(host, known_hosts, clean_remote_dir, name, part_path, max_archive_bytes)
            if actual_sha.lower() != item["sha256"]:
                raise ValueError(f"下载后 SHA-256 不匹配: expected={item['sha256'][:12]} actual={actual_sha[:12]}")
            verify_info = verify_encrypted_infra_archive(
                part_path,
                pass_source,
                cipher=cipher,
                pbkdf2_iter=pbkdf2_iter,
                md=md,
            )
            os.chmod(part_path, 0o600)
            os.replace(part_path, final_path)
            _atomic_write_text(sidecar_path, f"{item['sha256']}  {name}\n", mode=0o600)
            pulled_verified.append({
                "name": name,
                "sha256": item["sha256"],
                "size_bytes": final_path.stat().st_size,
                **verify_info,
            })
        except Exception as exc:
            part_path.unlink(missing_ok=True)
            errors.append({"name": name, "error": str(exc)})

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "timestamp_tz": tz_label,
            "remote_count": len(valid_remote),
            "skipped_outside_keep_window": skipped_outside_keep_window,
            "skipped_existing": skipped_existing,
            "planned_pull": planned_pull,
            "warnings": warnings,
        }

    # Ensure the latest local backup is verified even when everything was skipped_existing.
    if not pulled_verified and not errors and valid_remote:
        latest_name = valid_remote[-1]["name"]
        latest_path = dest / latest_name
        if latest_path.is_file() and not latest_path.is_symlink():
            try:
                verify_info = verify_encrypted_infra_archive(
                    latest_path,
                    pass_source,
                    cipher=cipher,
                    pbkdf2_iter=pbkdf2_iter,
                    md=md,
                )
                existing_verified.append({
                    "name": latest_name,
                    "sha256": valid_remote[-1]["sha256"],
                    "size_bytes": latest_path.stat().st_size,
                    **verify_info,
                })
            except Exception as exc:
                errors.append({"name": latest_name, "error": f"本地最新归档复验失败: {exc}"})

    all_verified = pulled_verified + existing_verified
    has_verified_latest = len(all_verified) > 0 and len(errors) == 0

    # Safe retention pruning: NEVER prune unless zero errors and >=1 latest backup verified!
    pruned: list[str] = []
    if has_verified_latest:
        local_archives = sorted(
            p for p in dest.iterdir()
            if not p.is_symlink() and p.is_file() and BACKUP_NAME_RE.fullmatch(p.name)
        )
        if len(local_archives) > keep:
            for old_path in local_archives[:-keep]:
                old_sidecar = dest / (old_path.name + ".sha256")
                old_path.unlink(missing_ok=True)
                old_sidecar.unlink(missing_ok=True)
                pruned.append(old_path.name)

    # Freshness (RPO) check against newest verified snapshot
    latest_verified_name = None
    latest_age_hours = None
    stale_backup = True
    if all_verified:
        latest_entry = max(all_verified, key=lambda x: x["name"])
        latest_verified_name = latest_entry["name"]
        ts = parse_backup_timestamp(latest_verified_name, timestamp_tz)
        if ts is None:
            ts = (dest / latest_verified_name).stat().st_mtime
        latest_age_hours = round(max(0.0, (now_ts - ts) / 3600.0), 2)
        stale_backup = latest_age_hours > max_age_hours
        if stale_backup:
            warnings.append(f"stale_backup:{latest_age_hours}h>{max_age_hours}h")
    else:
        warnings.append("no_verified_backup")

    overall_ok = (len(errors) == 0) and (len(all_verified) > 0) and (not stale_backup)
    return {
        "ok": overall_ok,
        "dry_run": False,
        "checked_at_utc": dt.datetime.fromtimestamp(now_ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "timestamp_tz": tz_label,
        "remote_count": len(valid_remote),
        "skipped_outside_keep_window": skipped_outside_keep_window,
        "skipped_existing": skipped_existing,
        "pulled_verified": pulled_verified,
        "existing_verified": existing_verified,
        "pruned": pruned,
        "keep": keep,
        "latest_verified": latest_verified_name,
        "latest_age_hours": latest_age_hours,
        "max_age_hours": max_age_hours,
        "stale_backup": stale_backup,
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="/opt/infra/backups/ 无人值守异地安全拉取与恢复校验工具")
    parser.add_argument("--host-id", required=True, help="源主机 ID（从 hosts.json 解析并强制固定指纹）")
    parser.add_argument("--dest-dir", type=Path, required=True, help="本地加密快照存放目录（自动设 0700）")
    parser.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR, help="远端备份目录，默认 /opt/infra/backups")
    parser.add_argument("--hosts-file", type=Path, default=DEFAULT_HOSTS)
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    parser.add_argument("--passphrase-env", default=None, help="存放解密口令的环境变量名（严禁命令行明文）")
    parser.add_argument("--passphrase-file", type=Path, default=None, help="存放解密口令的文件路径（建议 0600）")
    parser.add_argument("--cipher", default=DEFAULT_CIPHER, help="OpenSSL 算法，默认 aes-256-cbc")
    parser.add_argument("--pbkdf2-iter", type=int, default=DEFAULT_PBKDF2_ITER, help="OpenSSL PBKDF2 迭代数，默认 200000")
    parser.add_argument("--md", default=None, help="可选 OpenSSL 摘要算法（如 sha256）")
    parser.add_argument("--keep", type=int, default=DEFAULT_KEEP, help="验真后本地保留份数，默认 7（>=1）")
    parser.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_AGE_HOURS, help="最新备份老化告警阈值（小时），默认 36")
    parser.add_argument("--timestamp-tz", default=DEFAULT_TIMESTAMP_TZ, help="归档文件名时间戳时区（默认 utc；支持 cst/asia/shanghai/+HH:MM/-HH:MM）")
    parser.add_argument("--dry-run", action="store_true", help="仅列举并比对增量计划，零下载、零写盘、零清理")
    args = parser.parse_args(argv)

    try:
        host = load_host(args.hosts_file, args.host_id)
        pass_source = None
        pass_warnings: list[str] = []
        if not args.dry_run:
            pass_source, pass_warnings = resolve_passphrase_source(
                passphrase_env=args.passphrase_env,
                passphrase_file=args.passphrase_file,
            )
        report = pull_and_verify_infra_backups(
            host,
            args.dest_dir,
            pass_source,
            remote_dir=args.remote_dir,
            known_hosts=args.known_hosts,
            keep=args.keep,
            max_age_hours=args.max_age_hours,
            timestamp_tz=args.timestamp_tz,
            cipher=args.cipher,
            pbkdf2_iter=args.pbkdf2_iter,
            md=args.md,
            dry_run=args.dry_run,
            pass_warnings=pass_warnings,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report.get("ok"):
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
