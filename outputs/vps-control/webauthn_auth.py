"""Zero-dependency WebAuthn / Passkey (FIDO2) verification & store (Layer 1, secret tier).

Layer 1 module: depends only on Python standard library, system `openssl` CLI, and `runtime_env`.
Implements:
- Strict minimal RFC 8949 CBOR decoder (bounded size/depth/items, no indefinite length, no trailing bytes, no duplicate keys).
- Pure Python ASN.1 DER SubjectPublicKeyInfo (SPKI) encoder for ES256 (P-256) and RS256 (2048..4096-bit RSA).
- OpenSSL CLI (`openssl dgst -sha256 -verify`) signature verification in a 0700 ephemeral directory (`shell=False`).
- Full attestation & assertion verification with mandatory UP+UV enforcement, RP ID/Origin server-side derivation,
  and signCount anti-cloning checks.
- Fail-closed `<DATA>/passkeys.json` persistence (mode 0o600, symlink-safe, atomic fsync).
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import runtime_env

PASSKEYS_FILENAME = "passkeys.json"
MAX_PASSKEYS = 10
MAX_PASSKEYS_FILE_BYTES = 256 * 1024

MAX_CBOR_BYTES = 16 * 1024
MAX_CBOR_DEPTH = 8
MAX_CBOR_ITEMS = 64

MAX_CLIENT_DATA_BYTES = 4096
MAX_SIGNATURE_BYTES = 1024
MAX_CRED_ID_BYTES = 1023
MAX_NAME_LEN = 40

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
FLAG_ED = 0x80

COSE_KTY_EC2 = 2
COSE_KTY_RSA = 3
COSE_ALG_ES256 = -7
COSE_ALG_RS256 = -257
COSE_CRV_P256 = 1

# NIST P-256 (secp256r1 / prime256v1) curve parameters: y^2 = x^3 - 3x + b (mod p)
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

# Static DER-encoded OIDs
_OID_EC_PUBLIC_KEY = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"   # 1.2.840.10045.2.1
_OID_PRIME256V1 = b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"  # 1.2.840.10045.3.1.7
_OID_RSA_ENCRYPTION = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"  # 1.2.840.113549.1.1.1

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$"
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_ALLOWED_TRANSPORTS = frozenset({"internal", "hybrid", "usb", "nfc", "ble", "smart-card"})

_PASSKEYS_LOCK = threading.Lock()


class PasskeyConfigError(RuntimeError):
    """Raised when an existing passkeys.json is corrupt, symlinked, oversized, or invalid (strict fail-closed)."""


class PasskeyVerificationError(ValueError):
    """Raised when WebAuthn attestation, assertion, CBOR, key, or signCount validation fails."""

    def __init__(self, message: str, *, sign_count_anomaly: bool = False):
        super().__init__(message)
        self.sign_count_anomaly = bool(sign_count_anomaly)


def _reject_json_constant(token: str):
    raise ValueError(f"非法 JSON 常量: {token}")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(raw: object, *, max_bytes: int = MAX_CBOR_BYTES, label: str = "数据") -> bytes:
    if not isinstance(raw, str) or not raw:
        raise PasskeyVerificationError(f"通行密钥{label}格式无效")
    # Upper-bound pre-check before base64 decoding
    max_chars = ((max_bytes + 2) // 3) * 4 + 4
    if len(raw) > max_chars or not _B64URL_RE.fullmatch(raw):
        raise PasskeyVerificationError(f"通行密钥{label}编码格式无效或超出上限")
    stripped = raw.rstrip("=")
    if len(stripped) % 4 == 1:
        raise PasskeyVerificationError(f"通行密钥{label}编码长度无效")
    padded = stripped + ("=" * ((-len(stripped)) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise PasskeyVerificationError(f"通行密钥{label}解码失败") from exc
    if len(decoded) > max_bytes:
        raise PasskeyVerificationError(f"通行密钥{label}大小超出安全上限")
    return decoded


def sanitize_passkey_name(raw: object, *, default: str = "通行密钥") -> str:
    """Sanitize passkey display name (1..40 chars, control chars stripped)."""
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ValueError("通行密钥名称必须为字符串")
    cleaned = _CTRL_RE.sub(" ", raw).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return default
    if len(cleaned) > MAX_NAME_LEN:
        raise ValueError(f"通行密钥名称不能超过 {MAX_NAME_LEN} 个字符")
    return cleaned


def derive_rp_and_origin(host_header: str, proto_header: str = "") -> tuple[str, str]:
    """Derive trusted WebAuthn (rp_id, origin) strictly from server-side Host & X-Forwarded-Proto headers.

    Rejects control characters, invalid hostnames, bare IPv4/IPv6 addresses, and non-HTTPS non-localhost origins.
    """
    if not isinstance(host_header, str):
        raise ValueError("访问主机头缺失，无法启用通行密钥")
    raw_host = host_header.strip()
    if not raw_host or len(raw_host) > 260:
        raise ValueError("访问主机名不合法，无法启用通行密钥")
    if any(ch in raw_host for ch in ("\r", "\n", "\x00", " ", "\t", "/", "@", "?", "#", "\\")):
        raise ValueError("访问主机名包含非法字符，无法启用通行密钥")
    if "[" in raw_host or "]" in raw_host:
        raise ValueError("通行密钥仅支持域名或 localhost 访问，不支持使用裸 IP 地址")

    parts = raw_host.split(":")
    if len(parts) > 2:
        raise ValueError("通行密钥仅支持域名或 localhost 访问，不支持使用裸 IP 地址")
    hostname_raw = parts[0].lower()
    port: int | None = None
    if len(parts) == 2:
        port_str = parts[1]
        if not port_str.isdigit() or (len(port_str) > 1 and port_str.startswith("0")):
            raise ValueError("访问端口格式不合法，无法启用通行密钥")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError("访问端口超出有效范围，无法启用通行密钥")

    if not hostname_raw or hostname_raw.startswith(".") or ".." in hostname_raw:
        raise ValueError("当前访问主机名不合法，无法启用通行密钥")
    hostname = hostname_raw.rstrip(".")
    if not hostname or len(hostname) > 253:
        raise ValueError("当前访问主机名不合法，无法启用通行密钥")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("通行密钥仅支持域名或 localhost 访问，不支持使用裸 IP 地址")

    proto = (proto_header or "").strip().lower()
    if hostname == "localhost":
        scheme = proto if proto in ("http", "https") else "http"
        default_port = 443 if scheme == "https" else 80
        origin = f"{scheme}://localhost" if (port is None or port == default_port) else f"{scheme}://localhost:{port}"
        return "localhost", origin

    if not _DOMAIN_RE.fullmatch(hostname):
        raise ValueError("当前访问主机名不合法，通行密钥仅支持标准域名或 localhost")
    if proto != "https":
        raise ValueError("通行密钥仅支持在 HTTPS 安全连接下使用")
    origin = f"https://{hostname}" if (port is None or port == 443) else f"https://{hostname}:{port}"
    return hostname, origin


# ---------- Minimal RFC 8949 CBOR Decoder ----------

def _cbor_read_uint(data: bytes, offset: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, offset
    if ai == 24:
        if offset + 1 > len(data):
            raise PasskeyVerificationError("CBOR 整数截断")
        return data[offset], offset + 1
    if ai == 25:
        if offset + 2 > len(data):
            raise PasskeyVerificationError("CBOR 16 位整数截断")
        return struct.unpack_from(">H", data, offset)[0], offset + 2
    if ai == 26:
        if offset + 4 > len(data):
            raise PasskeyVerificationError("CBOR 32 位整数截断")
        return struct.unpack_from(">I", data, offset)[0], offset + 4
    if ai == 27:
        if offset + 8 > len(data):
            raise PasskeyVerificationError("CBOR 64 位整数截断")
        return struct.unpack_from(">Q", data, offset)[0], offset + 8
    if ai == 31:
        raise PasskeyVerificationError("拒绝不定长 CBOR 编码")
    raise PasskeyVerificationError("CBOR 附加信息字段非法")


def _cbor_decode_item(data: bytes, offset: int, depth: int):
    if depth > MAX_CBOR_DEPTH:
        raise PasskeyVerificationError("CBOR 嵌套深度超出安全上限")
    if offset >= len(data):
        raise PasskeyVerificationError("CBOR 数据意外截断")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:
        val, offset = _cbor_read_uint(data, offset, ai)
        return val, offset
    if major == 1:
        val, offset = _cbor_read_uint(data, offset, ai)
        return -1 - val, offset
    if major == 2:
        length, offset = _cbor_read_uint(data, offset, ai)
        if offset + length > len(data):
            raise PasskeyVerificationError("CBOR 字节串截断")
        return bytes(data[offset:offset + length]), offset + length
    if major == 3:
        length, offset = _cbor_read_uint(data, offset, ai)
        if offset + length > len(data):
            raise PasskeyVerificationError("CBOR 文本串截断")
        raw_bytes = data[offset:offset + length]
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PasskeyVerificationError("CBOR 文本串非有效 UTF-8") from exc
        return text, offset + length
    if major == 4:
        count, offset = _cbor_read_uint(data, offset, ai)
        if count > MAX_CBOR_ITEMS:
            raise PasskeyVerificationError("CBOR 数组元素数超出安全上限")
        items = []
        for _ in range(count):
            val, offset = _cbor_decode_item(data, offset, depth + 1)
            items.append(val)
        return items, offset
    if major == 5:
        count, offset = _cbor_read_uint(data, offset, ai)
        if count > MAX_CBOR_ITEMS:
            raise PasskeyVerificationError("CBOR 映射键数量超出安全上限")
        mapping = {}
        seen_keys: set[tuple[type, object]] = set()
        for _ in range(count):
            key, offset = _cbor_decode_item(data, offset, depth + 1)
            if type(key) not in (int, str, bytes):
                raise PasskeyVerificationError("CBOR 映射包含不支持的键类型")
            typed_key = (type(key), key)
            if typed_key in seen_keys:
                raise PasskeyVerificationError("CBOR 映射存在重复键")
            seen_keys.add(typed_key)
            val, offset = _cbor_decode_item(data, offset, depth + 1)
            mapping[key] = val
        return mapping, offset
    if major == 7:
        if ai == 20:
            return False, offset
        if ai == 21:
            return True, offset
        if ai == 22:
            return None, offset
        raise PasskeyVerificationError("CBOR 包含不支持的简单值或浮点类型")
    raise PasskeyVerificationError(f"CBOR 包含不支持的主类型: {major}")


def _decode_cbor_prefix(data: bytes, offset: int = 0):
    if not isinstance(data, (bytes, bytearray)):
        raise PasskeyVerificationError("CBOR 输入必须为字节串")
    if len(data) == 0 or len(data) > MAX_CBOR_BYTES:
        raise PasskeyVerificationError("CBOR 输入长度无效或超出安全上限")
    return _cbor_decode_item(bytes(data), offset, 0)


def decode_cbor(data: bytes):
    """Decode a single strictly-bounded RFC 8949 CBOR item with zero trailing bytes."""
    val, end_offset = _decode_cbor_prefix(data, 0)
    if end_offset != len(data):
        raise PasskeyVerificationError("CBOR 数据存在非法尾随字节")
    return val


# ---------- Pure Python ASN.1 DER SPKI Encoder ----------

def _der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length cannot be negative")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def _der_integer(val: int) -> bytes:
    if val < 0:
        raise ValueError("DER integer must be non-negative")
    if val == 0:
        raw = b"\x00"
    else:
        raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_bit_string(content: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + content)


def _der_sequence(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_to_pem(spki_der: bytes) -> str:
    b64 = base64.b64encode(spki_der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def cose_key_to_spki_pem(cose_key: object) -> tuple[str, int, str]:
    """Validate a COSE public key (ES256 P-256 or RS256 2048..4096-bit) and encode as SPKI PEM."""
    if not isinstance(cose_key, dict):
        raise PasskeyVerificationError("COSE 公钥结构无效")
    kty = cose_key.get(1)
    alg = cose_key.get(3)
    if type(kty) is not int or type(alg) is not int:
        raise PasskeyVerificationError("COSE 公钥缺少有效的密钥类型或算法标识")

    if kty == COSE_KTY_EC2 and alg == COSE_ALG_ES256:
        crv = cose_key.get(-1)
        x = cose_key.get(-2)
        y = cose_key.get(-3)
        if type(crv) is not int or crv != COSE_CRV_P256:
            raise PasskeyVerificationError("仅支持 P-256（ES256）椭圆曲线公钥")
        if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise PasskeyVerificationError("P-256 公钥坐标长度必须为 32 字节")
        x_int = int.from_bytes(x, "big")
        y_int = int.from_bytes(y, "big")
        if not (0 < x_int < _P256_P and 0 < y_int < _P256_P):
            raise PasskeyVerificationError("P-256 公钥坐标超出有限域范围")
        lhs = pow(y_int, 2, _P256_P)
        rhs = (pow(x_int, 3, _P256_P) - 3 * x_int + _P256_B) % _P256_P
        if lhs != rhs:
            raise PasskeyVerificationError("P-256 公钥点不在标准曲线上")
        alg_id = _der_sequence(_OID_EC_PUBLIC_KEY, _OID_PRIME256V1)
        spki = _der_sequence(alg_id, _der_bit_string(b"\x04" + x + y))
        return "ES256", COSE_ALG_ES256, _der_to_pem(spki)

    if kty == COSE_KTY_RSA and alg == COSE_ALG_RS256:
        n_bytes = cose_key.get(-1)
        e_bytes = cose_key.get(-2)
        if not isinstance(n_bytes, bytes) or not isinstance(e_bytes, bytes) or not n_bytes or not e_bytes:
            raise PasskeyVerificationError("RSA 公钥缺少模数或指数")
        if len(n_bytes) > 520 or len(e_bytes) > 16:
            raise PasskeyVerificationError("RSA 公钥参数长度超出范围")
        n_int = int.from_bytes(n_bytes, "big")
        e_int = int.from_bytes(e_bytes, "big")
        if not (2048 <= n_int.bit_length() <= 4096) or (n_int % 2) == 0:
            raise PasskeyVerificationError("RSA 公钥模数长度必须介于 2048 至 4096 位")
        if not (3 <= e_int <= (1 << 32)) or (e_int % 2) == 0:
            raise PasskeyVerificationError("RSA 公钥公开指数无效")
        alg_id = _der_sequence(_OID_RSA_ENCRYPTION, b"\x05\x00")
        rsa_pub = _der_sequence(_der_integer(n_int), _der_integer(e_int))
        spki = _der_sequence(alg_id, _der_bit_string(rsa_pub))
        return "RS256", COSE_ALG_RS256, _der_to_pem(spki)

    raise PasskeyVerificationError("不支持的通行密钥算法（仅支持 ES256 与 RS256）")


def _validate_pem_format(pem: object) -> bool:
    if not isinstance(pem, str) or not (64 <= len(pem) <= 4096):
        return False
    stripped = pem.strip()
    if not stripped.startswith("-----BEGIN PUBLIC KEY-----\n") or not stripped.endswith("\n-----END PUBLIC KEY-----"):
        return False
    body = "".join(stripped.splitlines()[1:-1])
    if not body:
        return False
    try:
        raw = base64.b64decode(body.encode("ascii"), validate=True)
    except (ValueError, TypeError):
        return False
    return len(raw) >= 32 and raw[0] == 0x30


# ---------- OpenSSL CLI Signature Verification ----------

def verify_signature_openssl(public_key_pem: str, signed_data: bytes, signature: bytes) -> bool:
    """Verify SHA-256 signature using system `openssl dgst -sha256 -verify` in an ephemeral 0700 temp dir."""
    if not _validate_pem_format(public_key_pem):
        return False
    if not isinstance(signed_data, bytes) or not signed_data:
        return False
    if not isinstance(signature, bytes) or not (1 <= len(signature) <= MAX_SIGNATURE_BYTES):
        return False
    with tempfile.TemporaryDirectory(prefix="vp-webauthn-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        root = Path(tmp_dir)
        pub_path = root / "pub.pem"
        sig_path = root / "sig.bin"
        msg_path = root / "msg.bin"
        pub_path.write_text(public_key_pem, encoding="ascii")
        sig_path.write_bytes(signature)
        msg_path.write_bytes(signed_data)
        try:
            proc = subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(pub_path),
                    "-signature",
                    str(sig_path),
                    str(msg_path),
                ],
                shell=False,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0 and b"Verified OK" in proc.stdout


# ---------- WebAuthn Protocol Verification ----------

def _verify_client_data(
    raw_b64: object,
    *,
    expected_type: str,
    expected_challenge: str,
    expected_origin: str,
) -> bytes:
    client_bytes = b64url_decode(raw_b64, max_bytes=MAX_CLIENT_DATA_BYTES, label="客户端数据")
    try:
        client_json = json.loads(client_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise PasskeyVerificationError("通行密钥客户端数据解析失败") from exc
    if not isinstance(client_json, dict):
        raise PasskeyVerificationError("通行密钥客户端数据格式无效")
    if client_json.get("type") != expected_type:
        raise PasskeyVerificationError("通行密钥操作类型不匹配")
    challenge = client_json.get("challenge")
    if not isinstance(challenge, str) or not challenge or not hmac.compare_digest(challenge, expected_challenge):
        raise PasskeyVerificationError("通行密钥挑战值校验失败")
    origin = client_json.get("origin")
    if not isinstance(origin, str) or origin != expected_origin:
        raise PasskeyVerificationError("通行密钥来源域名（Origin）不匹配")
    cross_origin = client_json.get("crossOrigin")
    if cross_origin is not None and cross_origin is not False:
        raise PasskeyVerificationError("拒绝跨来源（crossOrigin）通行密钥请求")
    return client_bytes


def _sanitize_transports(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str) and item in _ALLOWED_TRANSPORTS and item not in out:
            out.append(item)
    return out


def _format_aaguid(raw16: bytes) -> str:
    h = raw16.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def verify_registration(
    credential: object,
    *,
    expected_challenge: str,
    expected_rp_id: str,
    expected_origin: str,
) -> dict:
    """Verify WebAuthn registration (attestation) payload and extract credential metadata + SPKI PEM."""
    if not isinstance(credential, dict):
        raise PasskeyVerificationError("通行密钥注册凭据格式无效")
    response = credential.get("response")
    if not isinstance(response, dict):
        raise PasskeyVerificationError("通行密钥注册响应缺少 response 字段")

    _verify_client_data(
        response.get("clientDataJSON"),
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )

    att_bytes = b64url_decode(response.get("attestationObject"), max_bytes=MAX_CBOR_BYTES, label="证明对象")
    att_obj = decode_cbor(att_bytes)
    if not isinstance(att_obj, dict):
        raise PasskeyVerificationError("attestationObject 必须为 CBOR 映射")
    auth_data = att_obj.get("authData")
    if not isinstance(auth_data, bytes) or len(auth_data) < 37:
        raise PasskeyVerificationError("authenticatorData 长度不足")

    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data[:32], expected_rp_hash):
        raise PasskeyVerificationError("authenticatorData 的 RP ID 哈希不匹配")

    flags = auth_data[32]
    if not (flags & FLAG_UP):
        raise PasskeyVerificationError("通行密钥注册未确认用户存在（UP）")
    if not (flags & FLAG_UV):
        raise PasskeyVerificationError("通行密钥注册必须通过生物识别或设备 PIN 验证（UV）")
    if not (flags & FLAG_AT):
        raise PasskeyVerificationError("通行密钥注册缺少认证凭据数据标志位（AT）")

    sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    if len(auth_data) < 55:
        raise PasskeyVerificationError("attestedCredentialData 截断")
    aaguid = _format_aaguid(auth_data[37:53])
    cred_id_len = struct.unpack_from(">H", auth_data, 53)[0]
    if not (1 <= cred_id_len <= MAX_CRED_ID_BYTES):
        raise PasskeyVerificationError("凭据 ID 长度超出规范范围（1..1023 字节）")
    cred_id_end = 55 + cred_id_len
    if len(auth_data) <= cred_id_end:
        raise PasskeyVerificationError("attestedCredentialData 缺少公钥数据")
    cred_id_bytes = auth_data[55:cred_id_end]
    cred_id_b64 = b64url_encode(cred_id_bytes)

    # Cross-check credential.id / credential.rawId when provided
    for field_name in ("id", "rawId"):
        supplied = credential.get(field_name)
        if supplied is not None:
            supplied_bytes = b64url_decode(supplied, max_bytes=MAX_CRED_ID_BYTES, label=field_name)
            if not hmac.compare_digest(supplied_bytes, cred_id_bytes):
                raise PasskeyVerificationError(f"凭据 {field_name} 与 authenticatorData 不一致")

    cose_key, next_offset = _decode_cbor_prefix(auth_data, cred_id_end)
    if flags & FLAG_ED:
        if next_offset >= len(auth_data):
            raise PasskeyVerificationError("声明了扩展数据（ED）但未提供扩展内容")
        ext_val, ext_end = _decode_cbor_prefix(auth_data, next_offset)
        if not isinstance(ext_val, dict) or ext_end != len(auth_data):
            raise PasskeyVerificationError("authenticatorData 扩展数据格式无效或含尾随字节")
    else:
        if next_offset != len(auth_data):
            raise PasskeyVerificationError("authenticatorData 存在未声明的尾随多余字节")

    alg_name, cose_alg, spki_pem = cose_key_to_spki_pem(cose_key)
    transports = _sanitize_transports(response.get("transports") if "transports" in response else credential.get("transports"))

    return {
        "id": cred_id_b64,
        "rp_id": expected_rp_id,
        "alg": alg_name,
        "cose_alg": cose_alg,
        "public_key_pem": spki_pem,
        "sign_count": sign_count,
        "aaguid": aaguid,
        "transports": transports,
    }


def verify_assertion(
    credential: object,
    *,
    stored_cred: dict,
    expected_challenge: str,
    expected_rp_id: str,
    expected_origin: str,
) -> int:
    """Verify WebAuthn assertion (login) payload and return new sign_count."""
    if not isinstance(credential, dict):
        raise PasskeyVerificationError("通行密钥登录凭据格式无效")
    response = credential.get("response")
    if not isinstance(response, dict):
        raise PasskeyVerificationError("通行密钥登录响应缺少 response 字段")
    if stored_cred.get("rp_id") != expected_rp_id:
        raise PasskeyVerificationError("通行密钥绑定域名与当前站点不匹配")

    client_bytes = _verify_client_data(
        response.get("clientDataJSON"),
        expected_type="webauthn.get",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )

    auth_data = b64url_decode(response.get("authenticatorData"), max_bytes=MAX_CBOR_BYTES, label="认证器数据")
    if len(auth_data) < 37:
        raise PasskeyVerificationError("authenticatorData 长度不足")
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data[:32], expected_rp_hash):
        raise PasskeyVerificationError("authenticatorData 的 RP ID 哈希不匹配")

    flags = auth_data[32]
    if not (flags & FLAG_UP):
        raise PasskeyVerificationError("通行密钥登录未确认用户存在（UP）")
    if not (flags & FLAG_UV):
        raise PasskeyVerificationError("通行密钥登录必须完成生物识别或设备 PIN 验证（UV）")
    if flags & FLAG_AT:
        raise PasskeyVerificationError("通行密钥登录断言不得包含认证凭据标志位（AT）")
    if flags & FLAG_ED:
        if len(auth_data) <= 37:
            raise PasskeyVerificationError("声明了扩展数据（ED）但未提供扩展内容")
        ext_val, ext_end = _decode_cbor_prefix(auth_data, 37)
        if not isinstance(ext_val, dict) or ext_end != len(auth_data):
            raise PasskeyVerificationError("authenticatorData 扩展数据格式无效或含尾随字节")
    elif len(auth_data) != 37:
        raise PasskeyVerificationError("authenticatorData 存在未声明的尾随多余字节")

    new_sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    signature = b64url_decode(response.get("signature"), max_bytes=MAX_SIGNATURE_BYTES, label="签名")
    signed_payload = auth_data + hashlib.sha256(client_bytes).digest()

    if not verify_signature_openssl(stored_cred["public_key_pem"], signed_payload, signature):
        raise PasskeyVerificationError("通行密钥数字签名验证失败")

    stored_sign_count = int(stored_cred.get("sign_count", 0))
    if (stored_sign_count > 0 or new_sign_count > 0) and new_sign_count <= stored_sign_count:
        raise PasskeyVerificationError(
            "通行密钥签名计数器异常（疑似克隆或重放），已拒绝登录",
            sign_count_anomaly=True,
        )
    return new_sign_count


# ---------- Fail-Closed Persistence (<DATA>/passkeys.json) ----------

def passkeys_path(data_dir: Path) -> Path:
    if not isinstance(data_dir, (str, os.PathLike)):
        raise PasskeyConfigError("通行密钥存储目录路径无效")
    root = Path(data_dir)
    if root.is_symlink():
        raise PasskeyConfigError("通行密钥存储目录路径异常，已拒绝放行")
    path = root / PASSKEYS_FILENAME
    if path.is_symlink():
        raise PasskeyConfigError("通行密钥配置文件路径异常，已拒绝放行")
    return path


def _validate_stored_credential(item: object) -> dict:
    if not isinstance(item, dict):
        raise PasskeyConfigError("通行密钥记录格式损坏")
    cred_id = item.get("id")
    if not isinstance(cred_id, str) or not cred_id or not _B64URL_RE.fullmatch(cred_id) or len(cred_id) > 1500:
        raise PasskeyConfigError("通行密钥凭据 ID 字段损坏")
    name = item.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME_LEN:
        raise PasskeyConfigError("通行密钥名称字段损坏")
    rp_id = item.get("rp_id")
    if not isinstance(rp_id, str) or not rp_id or len(rp_id) > 253 or (rp_id != "localhost" and not _DOMAIN_RE.fullmatch(rp_id)):
        raise PasskeyConfigError("通行密钥 RP ID 字段损坏")
    alg = item.get("alg")
    cose_alg = item.get("cose_alg")
    if (alg, cose_alg) not in (("ES256", COSE_ALG_ES256), ("RS256", COSE_ALG_RS256)):
        raise PasskeyConfigError("通行密钥算法字段损坏")
    pem = item.get("public_key_pem")
    if not _validate_pem_format(pem):
        raise PasskeyConfigError("通行密钥公钥字段损坏")
    sign_count = item.get("sign_count")
    if type(sign_count) is not int or not (0 <= sign_count <= 0xFFFFFFFF):
        raise PasskeyConfigError("通行密钥签名计数器字段损坏")
    created_at = item.get("created_at")
    if type(created_at) is not int or created_at < 0:
        raise PasskeyConfigError("通行密钥创建时间字段损坏")
    last_used_at = item.get("last_used_at")
    if last_used_at is not None and (type(last_used_at) is not int or last_used_at < 0):
        raise PasskeyConfigError("通行密钥最近使用时间字段损坏")
    aaguid = item.get("aaguid", "")
    if not isinstance(aaguid, str) or len(aaguid) > 64:
        raise PasskeyConfigError("通行密钥 AAGUID 字段损坏")
    raw_transports = item.get("transports", [])
    if not isinstance(raw_transports, list) or any(not isinstance(t, str) for t in raw_transports):
        raise PasskeyConfigError("通行密钥传输方式字段损坏")
    transports = _sanitize_transports(raw_transports)
    return {
        "id": cred_id,
        "name": _CTRL_RE.sub(" ", name).strip()[:MAX_NAME_LEN],
        "rp_id": rp_id,
        "alg": alg,
        "cose_alg": cose_alg,
        "public_key_pem": pem,
        "sign_count": sign_count,
        "aaguid": aaguid,
        "transports": transports,
        "created_at": created_at,
        "last_used_at": last_used_at,
    }


def _load_credentials_locked(data_dir: Path) -> list[dict]:
    """Load passkeys.json strictly fail-closed: absent -> [], any existing corruption -> PasskeyConfigError."""
    path = passkeys_path(data_dir)
    if not path.exists() and not path.is_symlink():
        return []
    if not path.is_file():
        raise PasskeyConfigError("通行密钥配置文件类型异常，已拒绝放行")
    try:
        st = path.stat()
    except OSError as exc:
        raise PasskeyConfigError("无法读取通行密钥配置文件状态，已拒绝放行") from exc
    if st.st_size > MAX_PASSKEYS_FILE_BYTES:
        raise PasskeyConfigError("通行密钥配置文件超出安全大小上限，已拒绝放行")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
    except (OSError, ValueError) as exc:
        raise PasskeyConfigError("通行密钥配置文件损坏或无法读取，已拒绝放行") from exc
    if not isinstance(raw, dict) or type(raw.get("schema")) is not int or raw.get("schema") != 1:
        raise PasskeyConfigError("通行密钥配置文件结构异常，已拒绝放行")
    raw_creds = raw.get("credentials")
    if not isinstance(raw_creds, list) or len(raw_creds) > MAX_PASSKEYS:
        raise PasskeyConfigError("通行密钥列表字段异常或超出数量上限，已拒绝放行")
    creds: list[dict] = []
    seen_ids: set[str] = set()
    for item in raw_creds:
        validated = _validate_stored_credential(item)
        if validated["id"] in seen_ids:
            raise PasskeyConfigError("通行密钥配置文件存在重复凭据 ID，已拒绝放行")
        seen_ids.add(validated["id"])
        creds.append(validated)
    return creds


def _save_credentials_locked(data_dir: Path, creds: list[dict]) -> None:
    path = passkeys_path(data_dir)
    if path.exists() and not path.is_file():
        raise PasskeyConfigError("通行密钥配置文件类型异常，已拒绝写入")
    payload = {
        "schema": 1,
        "credentials": creds,
    }
    try:
        runtime_env.atomic_write_json(path, payload, mode=0o600, indent=2)
        os.chmod(path, 0o600)
    except (OSError, ValueError) as exc:
        raise PasskeyConfigError("通行密钥配置写入失败") from exc


def _public_credential(cred: dict) -> dict:
    return {
        "id": cred["id"],
        "name": cred["name"],
        "rp_id": cred["rp_id"],
        "alg": cred["alg"],
        "created_at": cred["created_at"],
        "last_used_at": cred["last_used_at"],
        "transports": list(cred.get("transports") or []),
    }


def has_passkeys_for_rp(data_dir: Path, rp_id: str) -> bool:
    """Return True if at least one passkey is registered for rp_id (raises PasskeyConfigError on corruption)."""
    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        return any(c["rp_id"] == rp_id for c in creds)


def list_passkeys(data_dir: Path) -> list[dict]:
    """Return safe public metadata for all registered passkeys."""
    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        return [_public_credential(c) for c in creds]


def list_credential_ids_for_rp(data_dir: Path, rp_id: str) -> list[str]:
    """Return credential IDs registered for rp_id (for excludeCredentials)."""
    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        return [c["id"] for c in creds if c["rp_id"] == rp_id]


def add_passkey(
    data_dir: Path,
    *,
    credential: object,
    expected_challenge: str,
    expected_rp_id: str,
    expected_origin: str,
    name: object = None,
    now: int | None = None,
) -> dict:
    """Verify registration attestation and atomically append a new passkey to `<DATA>/passkeys.json`."""
    clean_name = sanitize_passkey_name(name, default="通行密钥")
    verified = verify_registration(
        credential,
        expected_challenge=expected_challenge,
        expected_rp_id=expected_rp_id,
        expected_origin=expected_origin,
    )
    now_ts = int(time.time()) if now is None else int(now)
    record = {
        "id": verified["id"],
        "name": clean_name,
        "rp_id": verified["rp_id"],
        "alg": verified["alg"],
        "cose_alg": verified["cose_alg"],
        "public_key_pem": verified["public_key_pem"],
        "sign_count": verified["sign_count"],
        "aaguid": verified["aaguid"],
        "transports": verified["transports"],
        "created_at": now_ts,
        "last_used_at": None,
    }
    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        if len(creds) >= MAX_PASSKEYS:
            raise PasskeyVerificationError(f"最多仅可注册 {MAX_PASSKEYS} 个通行密钥，请先删除旧凭据")
        if any(hmac.compare_digest(c["id"], record["id"]) for c in creds):
            raise PasskeyVerificationError("该通行密钥已注册，请勿重复添加")
        creds.append(record)
        _save_credentials_locked(data_dir, creds)
    return _public_credential(record)


def authenticate_passkey(
    data_dir: Path,
    *,
    credential: object,
    expected_challenge: str,
    expected_rp_id: str,
    expected_origin: str,
    now: int | None = None,
) -> dict:
    """Verify login assertion outside lock (OpenSSL CLI), then atomically update sign_count & last_used_at."""
    if not isinstance(credential, dict):
        raise PasskeyVerificationError("通行密钥登录凭据格式无效")
    raw_id = credential.get("id") or credential.get("rawId")
    cred_id_bytes = b64url_decode(raw_id, max_bytes=MAX_CRED_ID_BYTES, label="凭据 ID")
    cred_id = b64url_encode(cred_id_bytes)

    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        matched = next((dict(c) for c in creds if hmac.compare_digest(c["id"], cred_id)), None)
    if matched is None:
        raise PasskeyVerificationError("未找到匹配的通行密钥，请确认设备或使用管理员密码登录")
    if matched["rp_id"] != expected_rp_id:
        raise PasskeyVerificationError("通行密钥绑定域名与当前站点不匹配")

    new_sign_count = verify_assertion(
        credential,
        stored_cred=matched,
        expected_challenge=expected_challenge,
        expected_rp_id=expected_rp_id,
        expected_origin=expected_origin,
    )
    now_ts = int(time.time()) if now is None else int(now)

    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        target = next((c for c in creds if hmac.compare_digest(c["id"], cred_id)), None)
        if target is None or target["rp_id"] != expected_rp_id:
            raise PasskeyVerificationError("通行密钥已变更或被移除，请重试")
        current_count = int(target["sign_count"])
        if (current_count > 0 or new_sign_count > 0) and new_sign_count <= current_count:
            raise PasskeyVerificationError(
                "通行密钥签名计数器异常（疑似克隆或重放），已拒绝登录",
                sign_count_anomaly=True,
            )
        target["sign_count"] = new_sign_count
        target["last_used_at"] = now_ts
        _save_credentials_locked(data_dir, creds)
        return _public_credential(target)


def rename_passkey(data_dir: Path, cred_id: str, new_name: object) -> dict:
    """Atomically rename a registered passkey without altering key material or counters."""
    if not isinstance(cred_id, str) or not cred_id.strip():
        raise KeyError("指定的通行密钥不存在")
    clean_name = sanitize_passkey_name(new_name, default="")
    if not clean_name:
        raise ValueError("通行密钥名称不能为空")
    target_id = cred_id.strip()
    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        target = next((c for c in creds if hmac.compare_digest(c["id"], target_id)), None)
        if target is None:
            raise KeyError("指定的通行密钥不存在")
        previous_name = target["name"]
        changed = previous_name != clean_name
        if changed:
            target["name"] = clean_name
            _save_credentials_locked(data_dir, creds)
        return {
            "passkey": _public_credential(target),
            "previous_name": previous_name,
            "changed": changed,
            "passkeys": [_public_credential(c) for c in creds],
        }


def delete_passkey(data_dir: Path, cred_id: str) -> dict:
    """Atomically remove a registered passkey by credential ID."""
    if not isinstance(cred_id, str) or not cred_id.strip():
        raise KeyError("指定的通行密钥不存在")
    target_id = cred_id.strip()
    with _PASSKEYS_LOCK:
        creds = _load_credentials_locked(data_dir)
        idx = next((i for i, c in enumerate(creds) if hmac.compare_digest(c["id"], target_id)), None)
        if idx is None:
            raise KeyError("指定的通行密钥不存在")
        removed = creds.pop(idx)
        _save_credentials_locked(data_dir, creds)
        return _public_credential(removed)
