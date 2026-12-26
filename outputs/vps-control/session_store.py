"""Persistent remembered-device session store (Layer 1, secret tier).

Layer 1 module: depends only on Python standard library and runtime_env.
Stores ONLY SHA-256 hashes of session cookies (never raw cookie tokens) in
`<DATA>/sessions.json` with mode 0o600, symlink rejection, and atomic fsync.
Corrupt, oversized, symlinked, or malformed session files fail-safe to an empty dict.
Excluded from full-site offsite backups so restored hosts never inherit old logins.
"""
import json
import math
import os
import re
import time
from pathlib import Path

import runtime_env

SESSIONS_FILENAME = "sessions.json"
DEFAULT_SESSION_SECONDS = 12 * 3600
REMEMBER_SESSION_SECONDS = 30 * 24 * 3600
LAST_SEEN_FLUSH_INTERVAL = 900
MAX_SESSIONS = 8
MAX_SESSIONS_FILE_BYTES = 256 * 1024
MAX_CLOCK_SKEW_SECONDS = 300

_TOKEN_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_SESSION_ID_RE = re.compile(r"^[0-9a-fA-F_-]{8,32}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def sessions_path(data_dir: Path) -> Path:
    """Resolve `<data_dir>/sessions.json` while rejecting symlinks on parent or file."""
    if not isinstance(data_dir, (str, os.PathLike)):
        raise ValueError("会话存储目录路径无效")
    root = Path(data_dir)
    if root.is_symlink():
        raise ValueError("会话存储目录路径异常")
    path = root / SESSIONS_FILENAME
    if path.is_symlink():
        raise ValueError("会话存储文件路径异常")
    return path


def _reject_json_constant(token: str):
    raise ValueError(f"非法 JSON 常量: {token}")


def _sanitize_text(raw: object, *, limit: int, fallback: str) -> str:
    if not isinstance(raw, str):
        return fallback
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:limit] if cleaned else fallback


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_number(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def clear_remembered_sessions_file(data_dir: Path) -> bool:
    """Fail-safe fallback: unlink `<data_dir>/sessions.json` only if it is a regular non-symlink file.

    Returns True when the file is absent after the call; False on symlink, directory, or unlink failure.
    """
    try:
        path = sessions_path(data_dir)
    except ValueError:
        return False
    if not path.exists():
        return True
    if path.is_symlink() or not path.is_file():
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def load_remembered_sessions(data_dir: Path, *, now: float | None = None) -> dict[str, dict]:
    """Load non-expired remembered sessions from `<data_dir>/sessions.json`.

    Strict fail-safe: symlink, directory, oversized file, I/O error, invalid JSON
    (including NaN/Infinity), or malformed schema/item always falls back to an empty dict.
    Enforces strict time window bounds and clamps expires_at to <= 30 days.
    """
    now_ts = time.time() if now is None else float(now)
    if not math.isfinite(now_ts):
        return {}
    try:
        path = sessions_path(data_dir)
    except ValueError:
        return {}
    if not path.exists():
        return {}
    if not path.is_file():
        return {}
    try:
        st = path.stat()
    except OSError:
        return {}
    if st.st_size > MAX_SESSIONS_FILE_BYTES:
        return {}
    try:
        raw = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    if type(raw.get("schema")) is not int or raw.get("schema") != 1:
        return {}
    items = raw.get("sessions")
    if not isinstance(items, list):
        return {}

    loaded: dict[str, dict] = {}
    max_future_ts = now_ts + MAX_CLOCK_SKEW_SECONDS
    for item in items:
        if not isinstance(item, dict):
            return {}
        token_hash = item.get("token_hash")
        sid = item.get("id")
        csrf = item.get("csrf")
        remembered = item.get("remembered")
        created_at = item.get("created_at")
        expires_at = item.get("expires_at")
        last_seen = item.get("last_seen")
        ip = item.get("ip")
        ua_summary = item.get("ua_summary")

        if not isinstance(token_hash, str) or not _TOKEN_HASH_RE.fullmatch(token_hash):
            return {}
        if not isinstance(sid, str) or not _SESSION_ID_RE.fullmatch(sid):
            return {}
        if not isinstance(csrf, str) or not (16 <= len(csrf) <= 128):
            return {}
        if remembered is not True:
            return {}
        if not _is_int(created_at) or created_at < 0 or created_at > max_future_ts:
            return {}
        if not _is_number(expires_at) or float(expires_at) < float(created_at):
            return {}
        if not _is_int(last_seen) or last_seen < 0 or last_seen > max_future_ts:
            return {}
        if not isinstance(ip, str) or not isinstance(ua_summary, str):
            return {}

        max_expires = min(
            float(created_at) + REMEMBER_SESSION_SECONDS,
            now_ts + REMEMBER_SESSION_SECONDS,
        )
        clamped_expires = min(float(expires_at), max_expires)
        if clamped_expires <= now_ts:
            continue
        loaded[token_hash] = {
            "id": sid,
            "csrf": csrf,
            "remembered": True,
            "created_at": int(created_at),
            "last_seen": int(last_seen),
            "last_persisted_seen": int(last_seen),
            "expires": clamped_expires,
            "ip": _sanitize_text(ip, limit=64, fallback="unknown"),
            "ua_summary": _sanitize_text(ua_summary, limit=80, fallback="未知设备"),
        }

    if len(loaded) > MAX_SESSIONS:
        ordered = sorted(
            loaded.items(),
            key=lambda kv: (kv[1].get("last_seen", 0), kv[1].get("created_at", 0)),
            reverse=True,
        )[:MAX_SESSIONS]
        loaded = dict(ordered)
    return loaded


def save_remembered_sessions(
    data_dir: Path,
    sessions_map: dict[str, dict],
    *,
    now: float | None = None,
) -> bool:
    """Atomically persist all active remembered sessions to `<data_dir>/sessions.json`.

    Never follows symlinks or writes over directories. Rejects non-finite numeric values
    without raising. If no remembered sessions remain and the file does not yet exist,
    avoids creating an empty file unnecessarily.
    """
    now_ts = time.time() if now is None else float(now)
    if not math.isfinite(now_ts):
        return False
    try:
        path = sessions_path(data_dir)
    except ValueError:
        return False
    if path.exists() and not path.is_file():
        return False

    records: list[dict] = []
    max_future_ts = now_ts + MAX_CLOCK_SKEW_SECONDS
    for token_hash, sess in sessions_map.items():
        if not isinstance(token_hash, str) or not _TOKEN_HASH_RE.fullmatch(token_hash):
            continue
        if not isinstance(sess, dict) or sess.get("remembered") is not True:
            continue
        expires = sess.get("expires")
        if not _is_number(expires) or float(expires) <= now_ts:
            continue
        raw_created = sess.get("created_at", 0)
        if not _is_number(raw_created) or float(raw_created) < 0:
            continue
        created_at = min(int(raw_created), int(max_future_ts))
        raw_last_seen = sess.get("last_seen", created_at)
        if not _is_number(raw_last_seen) or float(raw_last_seen) < 0:
            raw_last_seen = created_at
        last_seen = min(int(raw_last_seen), int(max_future_ts))
        max_expires = min(
            float(created_at) + REMEMBER_SESSION_SECONDS,
            now_ts + REMEMBER_SESSION_SECONDS,
        )
        clamped_expires = min(float(expires), max_expires)
        if clamped_expires <= now_ts:
            continue
        sid = str(sess.get("id") or "")
        csrf = str(sess.get("csrf") or "")
        if not _SESSION_ID_RE.fullmatch(sid) or not (16 <= len(csrf) <= 128):
            continue
        records.append({
            "token_hash": token_hash,
            "id": sid,
            "remembered": True,
            "created_at": created_at,
            "expires_at": int(clamped_expires),
            "last_seen": last_seen,
            "ip": _sanitize_text(sess.get("ip"), limit=64, fallback="unknown"),
            "ua_summary": _sanitize_text(sess.get("ua_summary"), limit=80, fallback="未知设备"),
            "csrf": csrf,
        })

    records.sort(key=lambda r: (r["last_seen"], r["created_at"]), reverse=True)
    records = records[:MAX_SESSIONS]

    if not records and not path.exists():
        return True

    payload = {
        "schema": 1,
        "sessions": records,
    }
    try:
        runtime_env.atomic_write_json(path, payload, mode=0o600, indent=2)
        os.chmod(path, 0o600)
    except (OSError, ValueError):
        return False
    return True
