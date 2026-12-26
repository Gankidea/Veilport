"""Zero-dependency RFC 6238 TOTP 2FA and scrypt-hashed one-time recovery codes (Layer 1, secret tier).

Layer 1 module: depends only on Python standard library and runtime_env.
Persists to `<DATA>/totp.json` (mode 0o600, symlink-safe, atomic with fsync, strictly fail-closed on corruption).
API status views never return secrets, pending secrets, or recovery code hashes.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import threading
import time
import urllib.parse
from pathlib import Path

import runtime_env

TOTP_FILENAME = "totp.json"
RECOVERY_CODE_COUNT = 8
PENDING_TTL_SECONDS = 1800
_RECOVERY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_CODE_6_RE = re.compile(r"^\d{6}$")
_RECOVERY_NORM_RE = re.compile(r"^[2-9A-HJ-NP-Z]{8}$")
_TOTP_LOCK = threading.Lock()


class TotpConfigError(RuntimeError):
    """Raised when an existing totp.json is corrupt, unreadable, or invalid (strict fail-closed)."""


DEFAULT_TOTP_STATE = {
    "schema": 1,
    "enabled": False,
    "secret": "",
    "enabled_at": None,
    "last_used_step": None,
    "recovery_codes": [],
    "pending_secret": "",
    "pending_created_at": None,
}


def totp_path(data_dir: Path) -> Path:
    root = Path(data_dir)
    if root.is_symlink():
        raise TotpConfigError("双重验证配置目录路径异常")
    path = root / TOTP_FILENAME
    if path.is_symlink():
        raise TotpConfigError("双重验证配置文件路径异常")
    return path


def _normalize_b32(secret: str) -> bytes:
    if not isinstance(secret, str):
        raise ValueError("TOTP 密钥格式错误")
    cleaned = re.sub(r"[\s-]+", "", secret).upper().rstrip("=")
    if not cleaned:
        raise ValueError("TOTP 密钥不能为空")
    padding = (-len(cleaned)) % 8
    try:
        return base64.b32decode(cleaned + ("=" * padding), casefold=False)
    except (ValueError, TypeError) as exc:
        raise ValueError("TOTP 密钥 Base32 解码失败") from exc


def generate_secret() -> str:
    """Generate a 160-bit random secret encoded as unpadded uppercase Base32."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(secret: str, account: str = "admin", issuer: str = "VPS Control") -> str:
    """Build a standard otpauth://totp/ URI with unpadded uppercase Base32 secret."""
    _normalize_b32(secret)
    clean_secret = re.sub(r"[\s-]+", "", secret).upper().rstrip("=")
    clean_issuer = (issuer or "VPS Control").strip() or "VPS Control"
    clean_account = (account or "admin").strip() or "admin"
    label = f"{urllib.parse.quote(clean_issuer, safe='')}:{urllib.parse.quote(clean_account, safe='')}"
    params = urllib.parse.urlencode(
        {
            "secret": clean_secret,
            "issuer": clean_issuer,
            "algorithm": "SHA1",
            "digits": "6",
            "period": "30",
        }
    )
    return f"otpauth://totp/{label}?{params}"


def totp_code(secret: str, *, now: int | float | None = None, step: int | None = None, period: int = 30, digits: int = 6) -> str:
    """Compute an RFC 6238 HMAC-SHA1 TOTP code for the given timestamp or counter step."""
    key = _normalize_b32(secret)
    if step is None:
        now_ts = int(time.time()) if now is None else int(now)
        counter = now_ts // period
    else:
        counter = int(step)
    if counter < 0:
        raise ValueError("时间步长无效")
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % (10 ** digits):0{digits}d}"


def verify_totp(
    secret: str,
    code: str,
    *,
    now: int | float | None = None,
    window: int = 1,
    last_used_step: int | None = None,
    period: int = 30,
    digits: int = 6,
) -> tuple[bool, int | None]:
    """Verify a 6-digit TOTP code with ±window tolerance and strict monotonic anti-replay."""
    if not isinstance(secret, str) or not secret.strip() or not isinstance(code, str):
        return False, None
    clean = re.sub(r"\s+", "", code)
    if digits == 6:
        if not _CODE_6_RE.fullmatch(clean):
            return False, None
    elif not (clean.isdigit() and len(clean) == digits):
        return False, None
    now_ts = int(time.time()) if now is None else int(now)
    base_step = now_ts // period
    win = max(0, int(window))
    matched_step: int | None = None
    try:
        for delta in range(-win, win + 1):
            candidate_step = base_step + delta
            if candidate_step < 0:
                continue
            expected = totp_code(secret, step=candidate_step, period=period, digits=digits)
            if hmac.compare_digest(expected, clean):
                matched_step = candidate_step
    except ValueError:
        return False, None
    if matched_step is None:
        return False, None
    if last_used_step is not None and matched_step <= int(last_used_step):
        return False, None
    return True, matched_step


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Generate high-entropy one-time recovery codes formatted as XXXX-XXXX."""
    n = max(1, int(count))
    codes: list[str] = []
    seen: set[str] = set()
    while len(codes) < n:
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(8))
        if raw in seen:
            continue
        seen.add(raw)
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def _normalize_recovery_input(code: str) -> str:
    if not isinstance(code, str):
        return ""
    return re.sub(r"[\s-]+", "", code).upper()


def hash_recovery_code(code: str) -> dict:
    norm = _normalize_recovery_input(code)
    if not _RECOVERY_NORM_RE.fullmatch(norm):
        raise ValueError("恢复码格式无效")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(norm.encode("utf-8"), salt=salt, n=16384, r=8, p=1).hex()
    return {"salt": salt.hex(), "hash": digest}


def verify_recovery_code(code: str, record: dict) -> bool:
    norm = _normalize_recovery_input(code)
    if not _RECOVERY_NORM_RE.fullmatch(norm) or not isinstance(record, dict):
        return False
    salt_hex = record.get("salt")
    hash_hex = record.get("hash")
    if not isinstance(salt_hex, str) or not isinstance(hash_hex, str):
        return False
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    digest = hashlib.scrypt(norm.encode("utf-8"), salt=salt, n=16384, r=8, p=1).hex()
    return hmac.compare_digest(digest, hash_hex)


def _match_recovery_snapshot(code: str, records: list[dict]) -> dict | None:
    """Run CPU-intensive scrypt recovery code verification outside locks."""
    norm = _normalize_recovery_input(code)
    if not _RECOVERY_NORM_RE.fullmatch(norm):
        return None
    for rec in records:
        if verify_recovery_code(norm, rec):
            return {"salt": rec["salt"], "hash": rec["hash"]}
    return None


def _load_raw_locked(data_dir: Path) -> dict:
    """Load totp.json strictly fail-closed: any corruption/unreadable/invalid existing file raises TotpConfigError."""
    path = totp_path(data_dir)
    if not path.exists() and not path.is_symlink():
        return dict(DEFAULT_TOTP_STATE, recovery_codes=[])
    if not path.is_file():
        raise TotpConfigError("双重验证配置文件类型异常，已拒绝放行")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TotpConfigError("双重验证配置文件损坏或无法读取，已拒绝放行") from exc
    if not isinstance(raw, dict):
        raise TotpConfigError("双重验证配置文件格式异常，已拒绝放行")
    enabled = raw.get("enabled")
    if not isinstance(enabled, bool):
        raise TotpConfigError("双重验证启用状态字段损坏，已拒绝放行")
    secret = raw.get("secret", "")
    if not isinstance(secret, str):
        raise TotpConfigError("双重验证密钥字段格式异常，已拒绝放行")
    if enabled:
        if not secret.strip():
            raise TotpConfigError("双重验证已启用但密钥为空，已拒绝放行")
        try:
            key_bytes = _normalize_b32(secret)
        except ValueError as exc:
            raise TotpConfigError("双重验证密钥损坏，已拒绝放行") from exc
        if len(key_bytes) < 10:
            raise TotpConfigError("双重验证密钥长度不足，已拒绝放行")
    pending_secret = raw.get("pending_secret", "")
    if pending_secret is None:
        pending_secret = ""
    if not isinstance(pending_secret, str):
        raise TotpConfigError("双重验证待确认密钥字段异常")
    enabled_at = raw.get("enabled_at")
    if enabled_at is not None and (type(enabled_at) is not int or enabled_at < 0):
        raise TotpConfigError("双重验证启用时间字段异常")
    last_used_step = raw.get("last_used_step")
    if last_used_step is not None and (type(last_used_step) is not int or last_used_step < 0):
        raise TotpConfigError("双重验证步长记录字段异常")
    pending_created_at = raw.get("pending_created_at")
    if pending_created_at is not None and (type(pending_created_at) is not int or pending_created_at < 0):
        pending_created_at = None
    raw_codes = raw.get("recovery_codes", [])
    if not isinstance(raw_codes, list):
        raise TotpConfigError("双重验证恢复码列表字段损坏")
    codes = []
    for item in raw_codes:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("salt"), str)
            or not isinstance(item.get("hash"), str)
        ):
            raise TotpConfigError("双重验证恢复码记录损坏")
        codes.append({"salt": item["salt"], "hash": item["hash"]})
    return {
        "schema": 1,
        "enabled": enabled,
        "secret": secret if enabled else "",
        "enabled_at": enabled_at if enabled else None,
        "last_used_step": last_used_step if enabled else None,
        "recovery_codes": codes if enabled else [],
        "pending_secret": pending_secret if not enabled else "",
        "pending_created_at": pending_created_at if (not enabled and pending_secret) else None,
    }


def _save_raw_locked(data_dir: Path, state: dict) -> None:
    path = totp_path(data_dir)
    runtime_env.atomic_write_json(path, state, mode=0o600, indent=2)


def _public_status(state: dict) -> dict:
    return {
        "enabled": bool(state.get("enabled")),
        "remaining_recovery_codes": len(state.get("recovery_codes") or []) if state.get("enabled") else 0,
        "enabled_at": state.get("enabled_at") if state.get("enabled") else None,
        "pending": bool(not state.get("enabled") and state.get("pending_secret")),
    }


def get_status(data_dir: Path) -> dict:
    """Return redacted 2FA status without ever exposing secrets or recovery hashes."""
    with _TOTP_LOCK:
        return _public_status(_load_raw_locked(data_dir))


def is_enabled(data_dir: Path) -> bool:
    with _TOTP_LOCK:
        return bool(_load_raw_locked(data_dir).get("enabled"))


def begin_setup(data_dir: Path, *, account: str = "admin", issuer: str = "VPS Control", now: int | None = None) -> dict:
    """Create a pending secret for QR enrollment without modifying active 2FA state."""
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if state["enabled"]:
            raise ValueError("双重验证已启用，如需重新绑定请先停用现有双重验证")
        pending = generate_secret()
        now_ts = int(time.time()) if now is None else int(now)
        state["pending_secret"] = pending
        state["pending_created_at"] = now_ts
        _save_raw_locked(data_dir, state)
        return {
            "secret": pending,
            "otpauth_uri": build_otpauth_uri(pending, account=account, issuer=issuer),
            "account": (account or "admin").strip() or "admin",
            "issuer": (issuer or "VPS Control").strip() or "VPS Control",
        }


def confirm_enable(data_dir: Path, code: str, *, now: int | None = None) -> dict:
    """Verify the pending secret with a 6-digit TOTP code, activate 2FA, and return one-time recovery codes."""
    now_ts = int(time.time()) if now is None else int(now)
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if state["enabled"]:
            raise ValueError("双重验证已启用")
        pending = state.get("pending_secret") or ""
        if not pending:
            raise ValueError("请先点击「开启双重验证」生成绑定二维码")
        created = state.get("pending_created_at")
        if created is not None and now_ts >= created and (now_ts - created) > PENDING_TTL_SECONDS:
            state["pending_secret"] = ""
            state["pending_created_at"] = None
            _save_raw_locked(data_dir, state)
            raise ValueError("待确认密钥已过期，请重新生成绑定二维码")
        ok, step = verify_totp(pending, code, now=now_ts, window=1)
        if not ok or step is None:
            raise ValueError("6 位动态验证码不正确，请核对手机验证器时间后重试")
    # Compute 8 scrypt recovery hashes outside _TOTP_LOCK to avoid blocking concurrent checks.
    plain_codes = generate_recovery_codes(RECOVERY_CODE_COUNT)
    hashed_codes = [hash_recovery_code(c) for c in plain_codes]
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if state["enabled"]:
            raise ValueError("双重验证已启用")
        if state.get("pending_secret") != pending:
            raise ValueError("待确认密钥已变更，请重新扫码确认")
        new_state = {
            "schema": 1,
            "enabled": True,
            "secret": pending,
            "enabled_at": now_ts,
            "last_used_step": step,
            "recovery_codes": hashed_codes,
            "pending_secret": "",
            "pending_created_at": None,
        }
        _save_raw_locked(data_dir, new_state)
        return {
            **_public_status(new_state),
            "recovery_codes": plain_codes,
        }


def verify_login_code(data_dir: Path, code: str, *, now: int | None = None) -> tuple[bool, str | None]:
    """Verify a login 2FA code (TOTP with anti-replay or single-use recovery code without holding locks during scrypt)."""
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if not state["enabled"]:
            return True, None
        ok, step = verify_totp(
            state["secret"],
            code,
            now=now,
            window=1,
            last_used_step=state.get("last_used_step"),
        )
        if ok and step is not None:
            state["last_used_step"] = step
            _save_raw_locked(data_dir, state)
            return True, "totp"
        codes_snapshot = list(state.get("recovery_codes") or [])
    matched_rec = _match_recovery_snapshot(code, codes_snapshot)
    if matched_rec is None:
        return False, None
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if not state["enabled"]:
            return True, None
        codes = list(state.get("recovery_codes") or [])
        idx = next(
            (i for i, item in enumerate(codes)
             if item["salt"] == matched_rec["salt"] and item["hash"] == matched_rec["hash"]),
            None,
        )
        if idx is None:
            return False, None
        del codes[idx]
        state["recovery_codes"] = codes
        _save_raw_locked(data_dir, state)
        return True, "recovery"


def disable(data_dir: Path, code: str, *, now: int | None = None) -> dict:
    """Disable 2FA after verifying an active TOTP code or one-time recovery code (off-lock scrypt)."""
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if not state["enabled"]:
            raise ValueError("当前未启用双重验证")
        ok, step = verify_totp(
            state["secret"],
            code,
            now=now,
            window=1,
            last_used_step=state.get("last_used_step"),
        )
        if ok and step is not None:
            reset_state = dict(DEFAULT_TOTP_STATE, recovery_codes=[])
            _save_raw_locked(data_dir, reset_state)
            return _public_status(reset_state)
        codes_snapshot = list(state.get("recovery_codes") or [])
    matched_rec = _match_recovery_snapshot(code, codes_snapshot)
    if matched_rec is None:
        raise ValueError("双重验证码或一次性恢复码不正确")
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if not state["enabled"]:
            raise ValueError("当前未启用双重验证")
        still_present = any(
            item["salt"] == matched_rec["salt"] and item["hash"] == matched_rec["hash"]
            for item in (state.get("recovery_codes") or [])
        )
        if not still_present:
            raise ValueError("双重验证码或一次性恢复码不正确")
        reset_state = dict(DEFAULT_TOTP_STATE, recovery_codes=[])
        _save_raw_locked(data_dir, reset_state)
        return _public_status(reset_state)


def regenerate_recovery_codes(data_dir: Path, code: str, *, now: int | None = None) -> dict:
    """Rotate all one-time recovery codes after verifying a valid TOTP code or recovery code (off-lock scrypt)."""
    totp_step: int | None = None
    matched_rec: dict | None = None
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if not state["enabled"]:
            raise ValueError("当前未启用双重验证")
        ok, step = verify_totp(
            state["secret"],
            code,
            now=now,
            window=1,
            last_used_step=state.get("last_used_step"),
        )
        if ok and step is not None:
            totp_step = step
            codes_snapshot = []
        else:
            codes_snapshot = list(state.get("recovery_codes") or [])
    if totp_step is None:
        matched_rec = _match_recovery_snapshot(code, codes_snapshot)
        if matched_rec is None:
            raise ValueError("双重验证码或一次性恢复码不正确")
    plain_codes = generate_recovery_codes(RECOVERY_CODE_COUNT)
    hashed_codes = [hash_recovery_code(c) for c in plain_codes]
    with _TOTP_LOCK:
        state = _load_raw_locked(data_dir)
        if not state["enabled"]:
            raise ValueError("当前未启用双重验证")
        if totp_step is not None:
            if state.get("last_used_step") is not None and totp_step <= int(state["last_used_step"]):
                raise ValueError("双重验证码或一次性恢复码不正确")
            state["last_used_step"] = totp_step
        else:
            still_present = any(
                item["salt"] == matched_rec["salt"] and item["hash"] == matched_rec["hash"]
                for item in (state.get("recovery_codes") or [])
            )
            if not still_present:
                raise ValueError("双重验证码或一次性恢复码不正确")
        state["recovery_codes"] = hashed_codes
        _save_raw_locked(data_dir, state)
        return {
            **_public_status(state),
            "recovery_codes": plain_codes,
        }
