"""Bounded JSONL security and operation audit log (Layer 1, secret tier).

Layer 1 module: depends only on Python standard library and runtime_env.
Persists up to MAX_AUDIT_ENTRIES (500) redacted records in `<DATA>/audit.log.jsonl` (mode 0o600, symlink-safe).
Built-in redaction guards guarantee secrets, passwords, tokens, cookies, and recovery codes are never written.
"""
import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path

import runtime_env  # noqa: F401  # Layer 1 contract anchor

AUDIT_LOG_FILENAME = "audit.log.jsonl"
MAX_AUDIT_ENTRIES = 500
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 200

_AUDIT_LOCK = threading.Lock()
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_EVENT_RE = re.compile(r"^[a-z0-9._-]{1,64}$")
_SENSITIVE_KV_RE = re.compile(
    r'(?i)(["\']?)\b('
    r'password|old_password|new_password|passphrase|secret|secretKey|pending_secret|'
    r'token|auth_token|subscription_token|csrf|cookie|totp_code|recovery_code|'
    r'recovery_codes|private_key|privateKey|api_key|authorization'
    r')\b\1\s*([:=])\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;"\'&}\]]+)'
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}")
_OTPAUTH_RE = re.compile(r"(?i)otpauth://[^\s]+")
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)")
_COOKIE_HDR_RE = re.compile(r"(?i)__Host-vps_session=[^\s;]+")
_B64_SECRET_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=_-])")
_URLSAFE_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{43}\b")


def audit_log_path(data_dir: Path) -> Path:
    root = Path(data_dir)
    if root.is_symlink():
        raise ValueError("审计日志目录路径异常")
    path = root / AUDIT_LOG_FILENAME
    if path.is_symlink():
        raise ValueError("审计日志文件路径异常")
    return path


def sanitize_audit_text(raw, *, max_len: int = 200) -> str:
    """Clean control characters and scrub accidental secrets from audit fields."""
    if raw is None:
        return ""
    text = str(raw)
    text = _PEM_RE.sub("[REDACTED]", text)
    text = _OTPAUTH_RE.sub("[REDACTED]", text)
    text = _COOKIE_HDR_RE.sub("__Host-vps_session=[REDACTED]", text)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _SENSITIVE_KV_RE.sub(r"\1\2\1\3[REDACTED]", text)
    text = _B64_SECRET_RE.sub("[REDACTED]", text)
    text = _URLSAFE_TOKEN_RE.sub("[REDACTED]", text)
    text = _CTRL_RE.sub(" ", text).strip()
    text = re.sub(r"\s{2,}", " ", text)
    if len(text) > max_len:
        text = text[:max_len]
    return text


def _clean_event_name(event: str) -> str:
    raw = str(event or "").strip().lower()
    if not _EVENT_RE.fullmatch(raw):
        cleaned = re.sub(r"[^a-z0-9._-]+", "_", raw).strip("._-")[:64]
        return cleaned or "system.event"
    return raw


def _read_entries_locked(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    entries: list[dict] = []
    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and isinstance(item.get("ts"), int) and isinstance(item.get("event"), str):
            entries.append(item)
    return entries


def _write_entries_locked(path: Path, entries: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("不能覆盖符号链接审计日志")
    payload = "".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n" for item in entries)
    fd, tmp_name = tempfile.mkstemp(prefix=".audit-", suffix=".jsonl", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        Path(tmp_name).unlink(missing_ok=True)


def append_event(
    data_dir: Path,
    event: str,
    *,
    actor: str = "system",
    ip: str = "",
    target: str = "",
    ok: bool = True,
    detail: str = "",
    ts: int | None = None,
) -> dict:
    """Append one redacted audit record and keep only the latest MAX_AUDIT_ENTRIES entries."""
    entry = {
        "ts": int(time.time()) if ts is None else int(ts),
        "event": _clean_event_name(event),
        "actor": sanitize_audit_text(actor or "system", max_len=32) or "system",
        "ip": sanitize_audit_text(ip, max_len=64),
        "target": sanitize_audit_text(target, max_len=80),
        "ok": bool(ok),
        "detail": sanitize_audit_text(detail, max_len=200),
    }
    with _AUDIT_LOCK:
        path = audit_log_path(data_dir)
        entries = _read_entries_locked(path)
        entries.append(entry)
        if len(entries) > MAX_AUDIT_ENTRIES:
            entries = entries[-MAX_AUDIT_ENTRIES:]
        _write_entries_locked(path, entries)
    return dict(entry)


def record_event(
    data_dir: Path,
    event: str,
    *,
    actor: str = "system",
    ip: str = "",
    target: str = "",
    ok: bool = True,
    detail: str = "",
    ts: int | None = None,
) -> dict | None:
    """Best-effort audit wrapper that never disrupts primary operations on disk/permission errors."""
    try:
        return append_event(
            data_dir,
            event,
            actor=actor,
            ip=ip,
            target=target,
            ok=ok,
            detail=detail,
            ts=ts,
        )
    except (OSError, ValueError):
        return None


def query_events(
    data_dir: Path,
    *,
    limit: int = DEFAULT_QUERY_LIMIT,
    event_prefix: str = "",
    q: str = "",
) -> list[dict]:
    """Query recent audit records (newest first) with optional event prefix and keyword filter."""
    try:
        capped = max(1, min(int(limit), MAX_QUERY_LIMIT))
    except (ValueError, TypeError):
        capped = DEFAULT_QUERY_LIMIT
    prefix = str(event_prefix or "").strip().lower()
    needle = str(q or "").strip().lower()
    with _AUDIT_LOCK:
        path = audit_log_path(data_dir)
        entries = _read_entries_locked(path)
    out: list[dict] = []
    for item in reversed(entries):
        ev = str(item.get("event") or "").lower()
        if prefix and not ev.startswith(prefix):
            continue
        if needle:
            haystack = " ".join(
                str(item.get(k) or "") for k in ("event", "actor", "ip", "target", "detail")
            ).lower()
            if needle not in haystack:
                continue
        out.append(dict(item))
        if len(out) >= capped:
            break
    return out
