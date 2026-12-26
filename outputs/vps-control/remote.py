"""Executed on a selected Linux host over SSH via stdin; no public management API.

ARCHITECTURE INVARIANT: Single-file standalone module using Python 3.10+ standard library ONLY.
Never import sibling workspace modules here so `ssh ... 'python3 -'` stdin delivery always works.
"""
import base64
import calendar
from concurrent.futures import ThreadPoolExecutor
import copy
from contextlib import contextmanager
import datetime as dt
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Constants, helpers & state schema validation
# ---------------------------------------------------------------------------
ROOT = Path("/etc/vps-control")
STATE = ROOT / "state.json"
CONFIG = ROOT / "xray.json"
USAGE_FILE = ROOT / "usage.json"
CERT_FILE = None  # Resolved dynamically via _detect_site_cert_file() unless patched by tests
XRAY = "/usr/local/bin/xray"
SERVICE = "vps-xray"
INBOUND_TAG = "reality"
API_ADDR = "127.0.0.1:10085"
CST = dt.timezone(dt.timedelta(hours=8))

DEFAULT_IPV4_DOMAINS = (
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "challenges.cloudflare.com",
    "cloudflare.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
)
DEFAULT_WARP_ENDPOINT = "engage.cloudflareclient.com:2408"
DEFAULT_WARP_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
MAX_ROUTING_DOMAINS = 100
_ROUTING_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ROUTING_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_FORBIDDEN_ENDPOINT_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")
_GITHUB_ALLOWED_HOSTS = frozenset({
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})
XRAY_META_MAX_BYTES = 512 * 1024
XRAY_MAX_ZIP_BYTES = 64 * 1024 * 1024
XRAY_MAX_ELF_BYTES = 120 * 1024 * 1024
_ELF_MACHINE_BY_ARCH = {"x86_64": 62, "aarch64": 183}
_XRAY_VER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")


def _validate_github_https_url(url, allowed_hosts=_GITHUB_ALLOWED_HOSTS):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("下载地址不能为空")
    raw = url.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError("下载地址包含非法控制字符")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError("仅允许通过 HTTPS 下载 Xray 发行包")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("下载地址不得包含内嵌凭据")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("下载地址端口格式非法") from None
    if port not in (None, 443):
        raise ValueError("仅允许通过标准 HTTPS 443 端口下载 Xray 发行包")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host not in allowed_hosts:
        raise ValueError(f"下载地址主机不在安全白名单内: {host or '未知'}")
    return raw


class _GitHubSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, allowed_hosts=_GITHUB_ALLOWED_HOSTS):
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_github_https_url(resolved, allowed_hosts=self._allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _safe_https_fetch(url, *, timeout=10, max_bytes=XRAY_MAX_ZIP_BYTES, allowed_hosts=_GITHUB_ALLOWED_HOSTS):
    clean_url = _validate_github_https_url(url, allowed_hosts=allowed_hosts)
    opener = urllib.request.build_opener(_GitHubSafeRedirectHandler(allowed_hosts))
    req = urllib.request.Request(clean_url, headers={"User-Agent": "VPS-Control"})
    buf = bytearray()
    with opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl() if hasattr(resp, "geturl") else clean_url
        _validate_github_https_url(final_url, allowed_hosts=allowed_hosts)
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError("下载内容超出安全体积限制")
    return bytes(buf)


def _mask_secret_hint(secret):
    if not secret:
        return ""
    if len(secret) >= 8:
        return "****" + secret[-4:]
    return "****"


def _validate_routing_domain(raw):
    if not isinstance(raw, str):
        raise ValueError("分流域名格式错误")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError("分流域名包含非法控制字符")
    val = raw.strip().lower()
    if val.startswith("domain:"):
        val = val[len("domain:"):].strip()
    val = val.rstrip(".")
    if not val or len(val) > 253 or any(ch.isspace() for ch in val):
        raise ValueError("分流域名不能为空或包含空白字符")
    if "/" in val or ":" in val or "*" in val or "," in val:
        raise ValueError(f"分流域名格式不支持: {raw}")
    try:
        ipaddress.ip_address(val)
        raise ValueError(f"分流域名不能是 IP 地址: {raw}")
    except ValueError as exc:
        if "不能是 IP 地址" in str(exc):
            raise
    labels = val.split(".")
    if len(labels) < 2 or any(not _ROUTING_LABEL_RE.fullmatch(lb) for lb in labels) or not _ROUTING_TLD_RE.fullmatch(labels[-1]):
        raise ValueError(f"分流域名格式不合法: {raw}")
    return val


def _validate_domain_list(raw, label):
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label}必须是域名列表")
    if len(raw) > MAX_ROUTING_DOMAINS:
        raise ValueError(f"{label}数量不能超过 {MAX_ROUTING_DOMAINS} 条")
    out = []
    seen = set()
    for item in raw:
        dom = _validate_routing_domain(item)
        if dom not in seen:
            seen.add(dom)
            out.append(dom)
    return out


def _validate_wg_key(raw, label):
    if not isinstance(raw, str):
        raise ValueError(f"{label}必须是文本")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError(f"{label}包含非法控制字符")
    cleaned = raw.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned) or len(cleaned) > 64:
        raise ValueError(f"{label}格式不正确")
    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise ValueError(f"{label}必须是合法的 Base64 WireGuard 密钥") from None
    if len(decoded) != 32:
        raise ValueError(f"{label}解码后必须为 32 字节 WireGuard 密钥")
    return cleaned


def _validate_warp_endpoint(raw):
    if not isinstance(raw, str):
        raise ValueError("WARP Endpoint 必须是文本")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError("WARP Endpoint 包含非法控制字符")
    val = raw.strip()
    if not val or any(ch.isspace() for ch in val) or len(val) > 260:
        raise ValueError("WARP Endpoint 格式不正确")
    if val.startswith("["):
        m = re.fullmatch(r"\[([0-9A-Fa-f:]+)\]:(\d{1,5})", val)
        if not m:
            raise ValueError("WARP IPv6 Endpoint 应为 [IPv6]:端口 格式")
        host, port_s = m.group(1), m.group(2)
    else:
        if val.count(":") != 1:
            raise ValueError("WARP Endpoint 应为 主机:端口 格式")
        host, port_s = val.rsplit(":", 1)
    if not port_s.isdigit():
        raise ValueError("WARP Endpoint 端口不合法")
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ValueError("WARP Endpoint 端口应为 1 到 65535")
    host_l = host.strip().lower().rstrip(".")
    if not host_l or host_l == "localhost" or host_l.endswith(_FORBIDDEN_ENDPOINT_SUFFIXES):
        raise ValueError("WARP Endpoint 禁止指向本机或内网地址")
    try:
        ip = ipaddress.ip_address(host_l)
        check_ip = getattr(ip, "ipv4_mapped", None) or ip
        if (not check_ip.is_global or check_ip.is_private or check_ip.is_loopback
                or check_ip.is_link_local or check_ip.is_multicast or check_ip.is_reserved or check_ip.is_unspecified):
            raise ValueError("WARP Endpoint 禁止使用私网、回环或保留 IP")
        return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    except ValueError as exc:
        if "禁止使用私网" in str(exc):
            raise
    labels = host_l.split(".")
    if len(labels) < 2 or any(not _ROUTING_LABEL_RE.fullmatch(lb) for lb in labels) or not _ROUTING_TLD_RE.fullmatch(labels[-1]):
        raise ValueError("WARP Endpoint 主机域名格式不合法")
    return f"{host_l}:{port}"


def _validate_warp_addresses(raw):
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError("WARP 接口地址必须是 CIDR 列表")
    if len(raw) > 2:
        raise ValueError("WARP 接口地址最多配置 2 条（IPv4/IPv6）")
    out = []
    seen = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip() or "/" not in item:
            raise ValueError(f"WARP 接口地址必须包含 CIDR 前缀: {item!r}")
        if any(ord(c) < 32 or ord(c) == 127 for c in item):
            raise ValueError("WARP 接口地址包含非法控制字符")
        try:
            iface = ipaddress.ip_interface(item.strip())
        except ValueError:
            raise ValueError(f"WARP 接口地址 CIDR 不合法: {item!r}") from None
        if iface.network.prefixlen == 0:
            raise ValueError(f"WARP 接口地址前缀长度不能为 0: {item!r}")
        if iface.ip.is_unspecified or iface.ip.is_loopback or iface.ip.is_multicast:
            raise ValueError(f"WARP 接口地址禁止使用未指定、回环或组播地址: {item!r}")
        norm = str(iface)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _validate_warp_reserved(raw):
    if raw is None or raw == []:
        return []
    if not isinstance(raw, (list, tuple)) or len(raw) != 3:
        raise ValueError("WARP Reserved 必须留空或为 3 个 0–255 的整数")
    out = []
    for item in raw:
        if type(item) is not int or not 0 <= item <= 255:
            raise ValueError("WARP Reserved 每项必须为 0 到 255 的整数")
        out.append(item)
    return out


def default_outbound_routing():
    return {
        "ipv4_domains": list(DEFAULT_IPV4_DOMAINS),
        "warp": {
            "enabled": False,
            "endpoint": DEFAULT_WARP_ENDPOINT,
            "private_key": "",
            "peer_public_key": DEFAULT_WARP_PEER_PUBLIC_KEY,
            "addresses": [],
            "reserved": [],
            "mtu": 1280,
            "domains": [],
        },
    }


def validate_outbound_routing(raw, *, existing=None):
    if not isinstance(raw, dict):
        raise ValueError("出站分流配置格式错误")
    base = copy.deepcopy(existing) if isinstance(existing, dict) else default_outbound_routing()
    base_warp = base.get("warp") if isinstance(base.get("warp"), dict) else default_outbound_routing()["warp"]

    if "ipv4_domains" in raw:
        ipv4_domains = _validate_domain_list(raw["ipv4_domains"], "强制 IPv4 出口域名")
    else:
        ipv4_domains = _validate_domain_list(base.get("ipv4_domains", list(DEFAULT_IPV4_DOMAINS)), "强制 IPv4 出口域名")

    w_in = raw.get("warp")
    if w_in is None:
        w_in = {}
    if not isinstance(w_in, dict):
        raise ValueError("WARP 出站配置格式错误")

    enabled = w_in.get("enabled", base_warp.get("enabled", False))
    if type(enabled) is not bool:
        raise ValueError("WARP 启用开关格式错误")

    ep_raw = w_in.get("endpoint", base_warp.get("endpoint") or DEFAULT_WARP_ENDPOINT)
    ep_val = DEFAULT_WARP_ENDPOINT if (ep_raw is None or (isinstance(ep_raw, str) and not ep_raw.strip())) else ep_raw
    ep = _validate_warp_endpoint(ep_val)

    clear_pk = w_in.get("clear_private_key", False)
    if type(clear_pk) is not bool:
        raise ValueError("清空 WARP 私钥开关格式错误")
    incoming_pk = w_in.get("private_key")
    if clear_pk and incoming_pk not in (None, "") and (not isinstance(incoming_pk, str) or incoming_pk.strip()):
        raise ValueError("不能同时填写新 WARP 私钥与勾选清空私钥")
    if clear_pk:
        private_key = ""
    elif "private_key" in w_in and incoming_pk not in (None, ""):
        private_key = _validate_wg_key(incoming_pk, "WARP 私钥")
    else:
        existing_pk = base_warp.get("private_key") or ""
        private_key = _validate_wg_key(existing_pk, "WARP 私钥") if existing_pk else ""

    peer_raw = w_in.get("peer_public_key", base_warp.get("peer_public_key") or DEFAULT_WARP_PEER_PUBLIC_KEY)
    peer_val = DEFAULT_WARP_PEER_PUBLIC_KEY if (peer_raw is None or (isinstance(peer_raw, str) and not peer_raw.strip())) else peer_raw
    peer_public_key = _validate_wg_key(peer_val, "WARP 对端公钥")

    addresses = _validate_warp_addresses(w_in.get("addresses", base_warp.get("addresses", [])))
    reserved = _validate_warp_reserved(w_in.get("reserved", base_warp.get("reserved", [])))
    mtu = w_in.get("mtu", base_warp.get("mtu", 1280))
    if type(mtu) is not int or not 1280 <= mtu <= 1500:
        raise ValueError("WARP MTU 应为 1280 到 1500 的整数")
    domains = _validate_domain_list(w_in.get("domains", base_warp.get("domains", [])), "WARP 解锁域名")

    if enabled:
        if not private_key:
            raise ValueError("启用 WARP 出站前请先填写合法的 32 字节 WireGuard 私钥")
        if not addresses:
            raise ValueError("启用 WARP 出站前请填写至少 1 个接口 CIDR 地址（如 172.16.0.2/32）")
        if not domains:
            raise ValueError("启用 WARP 出站前请至少填写 1 个需要走 WARP 的目标域名")

    return {
        "ipv4_domains": ipv4_domains,
        "warp": {
            "enabled": enabled,
            "endpoint": ep,
            "private_key": private_key,
            "peer_public_key": peer_public_key,
            "addresses": addresses,
            "reserved": reserved,
            "mtu": mtu,
            "domains": domains,
        },
    }


def sanitize_outbound_routing(raw):
    """Return UI/API-safe outbound_routing view with warp.private_key strictly stripped."""
    cfg = copy.deepcopy(raw) if isinstance(raw, dict) else default_outbound_routing()
    warp = cfg.get("warp") if isinstance(cfg.get("warp"), dict) else default_outbound_routing()["warp"]
    pk = warp.get("private_key") or ""
    return {
        "ipv4_domains": list(cfg.get("ipv4_domains", DEFAULT_IPV4_DOMAINS)),
        "warp": {
            "enabled": bool(warp.get("enabled", False)),
            "endpoint": warp.get("endpoint") or DEFAULT_WARP_ENDPOINT,
            "private_key_configured": bool(pk),
            "private_key_hint": _mask_secret_hint(pk),
            "peer_public_key": warp.get("peer_public_key") or DEFAULT_WARP_PEER_PUBLIC_KEY,
            "addresses": list(warp.get("addresses") or []),
            "reserved": list(warp.get("reserved") or []),
            "mtu": int(warp.get("mtu", 1280) or 1280),
            "domains": list(warp.get("domains") or []),
        },
    }


def cst_dt(ts=None):
    return dt.datetime.fromtimestamp(int(time.time() if ts is None else ts), CST)


def command(args, timeout=60):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout or "命令执行失败")[-2000:])
    return p.stdout.strip()


def fetch(url):
    return urllib.request.urlopen(
        urllib.request.Request(url, headers={"User-Agent": "VPS-Control"}),
        timeout=90,
    ).read()


def text(value, name, maximum=80, allow_empty=False):
    if not isinstance(value, str):
        raise ValueError(name + "格式错误")
    stripped = value.strip()
    if (not allow_empty and not stripped) or len(stripped) > maximum:
        raise ValueError(name + "不能为空或过长")
    if any(ord(c) < 32 for c in stripped):
        raise ValueError(name + "不能包含控制字符")
    return stripped


def endpoint(value):
    value = text(value, "节点地址", 253)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", value):
        raise ValueError("节点地址应为 IP 或域名")
    return value


def validate(s):
    if not isinstance(s, dict) or s.get("schema") != 1:
        raise ValueError("备份格式不受支持")
    if not isinstance(s.get("version"), str) or not re.fullmatch(r"v\d+\.\d+\.\d+", s["version"]):
        raise ValueError("核心版本格式错误")
    s["name"] = text(s["name"], "节点名称")
    # Interface observations belong to the current machine, never to a saved configuration.
    s.pop("public_ipv4", None)
    s.pop("public_ipv6", None)
    s["endpoint"] = endpoint(s["endpoint"])
    raw_v6 = s.get("ipv6_endpoint")
    if raw_v6 is None or (isinstance(raw_v6, str) and not raw_v6.strip()):
        s.pop("ipv6_endpoint", None)
    else:
        value = text(raw_v6, "IPv6 入口", 253).lower()
        if ":" in value:
            addr = ipaddress.IPv6Address(value)
            if not addr.is_global or addr.is_multicast or addr.ipv4_mapped or addr.scope_id:
                raise ValueError("IPv6 入口应为公网 IPv6 地址")
            value = str(addr)
        elif not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]", value):
            raise ValueError("IPv6 入口应为独立域名或公网 IPv6 地址，不带端口")
        if value == s["endpoint"].lower():
            raise ValueError("IPv6 入口应与主连接地址分开")
        s["ipv6_endpoint"] = value
    s["sni"] = endpoint(s["sni"])
    if ":" in s["sni"]:
        raise ValueError("TLS 域名不能带端口")
    if type(s["port"]) is not int or not 1 <= s["port"] <= 65535 or s["port"] == 22:
        raise ValueError("代理端口不合法或与 SSH 默认端口冲突")
    for key in ("private_key", "public_key"):
        if not isinstance(s.get(key), str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", s[key]):
            raise ValueError("REALITY 密钥格式错误")
    if not re.fullmatch(r"[0-9a-f]{16}", s.get("short_id", "")):
        raise ValueError("Short ID 格式错误")
    monitor_enabled = s.get("monitor_enabled", False)
    if type(monitor_enabled) is not bool:
        raise ValueError("监测开关格式错误")
    s["monitor_enabled"] = monitor_enabled
    auto_enforce = s.get("auto_enforce_limits", False)
    if type(auto_enforce) is not bool:
        raise ValueError("配额自动停用开关格式错误")
    s["auto_enforce_limits"] = auto_enforce
    if "monthly_auto_reset" in s:
        monthly_reset = s["monthly_auto_reset"]
        if type(monthly_reset) is not bool:
            raise ValueError("按月自动重置开关格式错误")
    if "monthly_reset_day" in s:
        reset_day = s["monthly_reset_day"]
        if type(reset_day) is not int or not 1 <= reset_day <= 31:
            raise ValueError("月度重置日应为 1 到 31 的整数")
    if "outbound_routing" in s:
        if s["outbound_routing"] is None:
            s.pop("outbound_routing", None)
        else:
            s["outbound_routing"] = validate_outbound_routing(s["outbound_routing"])
    if not isinstance(s.get("users"), list) or not 1 <= len(s["users"]) <= 50:
        raise ValueError("用户数量应为 1 到 50")
    ids = []
    for u in s["users"]:
        u["name"] = text(u["name"], "用户名称", 40)
        u["id"] = str(uuid.UUID(u["id"]))
        if type(u["enabled"]) is not bool:
            raise ValueError("用户状态格式错误")
        u["note"] = text(u.get("note", ""), "用户备注", 80, allow_empty=True)
        u_monitor = u.get("monitor", True)
        if type(u_monitor) is not bool:
            raise ValueError("用户监测开关格式错误")
        u["monitor"] = u_monitor
        quota_gb = u.get("quota_gb", 0)
        if type(quota_gb) not in (int, float) or not 0 <= float(quota_gb) <= 100000:
            raise ValueError("流量配额应为 0 到 100000 GB")
        u["quota_gb"] = round(float(quota_gb), 2) if float(quota_gb) % 1 else int(quota_gb)
        expires_at = u.get("expires_at")
        if expires_at is not None and (type(expires_at) is not int or expires_at < 0):
            raise ValueError("到期时间格式错误")
        u["expires_at"] = expires_at
        if "max_online_ips" in u:
            max_online_ips = u["max_online_ips"]
            if max_online_ips is None:
                u.pop("max_online_ips", None)
            elif type(max_online_ips) is not int or not 0 <= max_online_ips <= 20:
                raise ValueError("在线 IP 提醒上限应为 0 到 20 的整数")
        if "enforced_suspended" in u:
            enforced = u["enforced_suspended"]
            if enforced is None or enforced is False:
                u.pop("enforced_suspended", None)
                u.pop("enforced_reason", None)
            elif enforced is True:
                reason = u.get("enforced_reason")
                if reason not in ("quota", "expired"):
                    raise ValueError("自动熔断原因格式错误")
            else:
                raise ValueError("自动熔断状态格式错误")
        elif "enforced_reason" in u:
            u.pop("enforced_reason", None)
        if "created_at" in u and u["created_at"] is not None:
            if type(u["created_at"]) is not int or u["created_at"] < 0:
                raise ValueError("用户创建时间格式错误")
        if "subscription_token" in u:
            tok = u["subscription_token"]
            if tok is None:
                del u["subscription_token"]
            elif not isinstance(tok, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", tok):
                raise ValueError("订阅令牌格式错误")
        ids.append(u["id"])
    if len(ids) != len(set(ids)):
        raise ValueError("用户凭据不能重复")
    return s


def listener(s):
    path = ROOT / "listener.json"
    if path.exists():
        if s["port"] != 443:
            raise ValueError("当前主机与 HTTPS 共用 443，请保留代理端口 443")
        return json.loads(path.read_text())
    return {"listen": "0.0.0.0", "port": s["port"]}


def _is_user_active_in_xray(u):
    return bool(u.get("enabled")) and not bool(u.get("enforced_suspended"))


def _build_xray_user(u, monitor_on):
    item = {"id": u["id"], "email": u["id"], "flow": "xtls-rprx-vision"}
    if monitor_on:
        item["level"] = 0 if u.get("monitor", True) else 1
    return item


def render(s):
    private_ranges = [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
        "224.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10",
        "ff00::/8",
    ]
    monitor_on = bool(s.get("monitor_enabled"))
    xray_users = [_build_xray_user(u, monitor_on) for u in s["users"] if _is_user_active_in_xray(u)]

    direct = {"tag": "direct", "protocol": "freedom"}
    direct_v4 = {"tag": "direct-v4", "protocol": "freedom"}
    version = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", str(s.get("version", "")))
    if version and tuple(map(int, version.groups())) >= (26, 11, 9):
        direct["streamSettings"] = {"sockopt": {"domainStrategy": "UseIPv4v6"}}
        direct_v4["streamSettings"] = {"sockopt": {"domainStrategy": "UseIPv4"}}
    else:
        direct["settings"] = {"domainStrategy": "UseIPv4v6"}
        direct_v4["settings"] = {"domainStrategy": "UseIPv4"}
    routing_cfg = s.get("outbound_routing") if isinstance(s.get("outbound_routing"), dict) else None
    ipv4_domains = (
        ["domain:" + d for d in routing_cfg.get("ipv4_domains", [])]
        if routing_cfg is not None
        else ["domain:" + d for d in DEFAULT_IPV4_DOMAINS]
    )
    warp_cfg = (routing_cfg or {}).get("warp") if isinstance((routing_cfg or {}).get("warp"), dict) else {}
    warp_enabled = bool(warp_cfg.get("enabled"))
    outbounds = [
        direct,
        direct_v4,
        {"tag": "block", "protocol": "blackhole"},
    ]
    rules = [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
        {"type": "field", "ip": private_ranges, "outboundTag": "block"},
        {"type": "field", "network": "udp", "port": "443", "outboundTag": "block"},
    ]
    if warp_enabled:
        has_v4 = any(ipaddress.ip_interface(a).version == 4 for a in warp_cfg["addresses"])
        has_v6 = any(ipaddress.ip_interface(a).version == 6 for a in warp_cfg["addresses"])
        if has_v4 and has_v6:
            wg_domain_strategy = "ForceIPv4v6"
            allowed_ips = ["0.0.0.0/0", "::/0"]
        elif has_v6:
            wg_domain_strategy = "ForceIPv6"
            allowed_ips = ["::/0"]
        else:
            wg_domain_strategy = "ForceIPv4"
            allowed_ips = ["0.0.0.0/0"]
        wg_settings = {
            "secretKey": warp_cfg["private_key"],
            "address": list(warp_cfg["addresses"]),
            "peers": [{
                "publicKey": warp_cfg["peer_public_key"],
                "allowedIPs": allowed_ips,
                "endpoint": warp_cfg["endpoint"],
            }],
            "mtu": int(warp_cfg.get("mtu", 1280)),
            "domainStrategy": wg_domain_strategy,
            "noKernelTun": True,
        }
        if warp_cfg.get("reserved"):
            wg_settings["reserved"] = list(warp_cfg["reserved"])
        outbounds.append({"tag": "warp", "protocol": "wireguard", "settings": wg_settings})
        if warp_cfg.get("domains"):
            rules.append({
                "type": "field",
                "domain": ["domain:" + d for d in warp_cfg["domains"]],
                "outboundTag": "warp",
            })
    if ipv4_domains:
        rules.append({"type": "field", "domain": ipv4_domains, "outboundTag": "direct-v4"})
    config = {
        "log": {"loglevel": "warning"},
        "api": {
            "tag": "api",
            "listen": API_ADDR,
            "services": ["HandlerService", "StatsService"] if monitor_on else ["HandlerService"],
        },
        "dns": {
            "servers": [
                "https+local://1.1.1.1/dns-query",
                "https+local://8.8.8.8/dns-query",
            ],
            "queryStrategy": "UseIPv4v6",
        },
        "inbounds": [{
            "tag": INBOUND_TAG, **listener(s),
            "protocol": "vless",
            "sniffing": {
                "enabled": True,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": True,
            },
            "settings": {
                "decryption": "none",
                "users": xray_users,
            },
            "streamSettings": {
                "method": "raw", "security": "reality",
                "realitySettings": {
                    "show": False, "target": s["sni"] + ":443", "xver": 0,
                    "serverNames": [s["sni"]], "privateKey": s["private_key"],
                    "shortIds": [s["short_id"]],
                },
                "sockopt": {
                    "tcpKeepAliveIdle": 30,
                    "tcpKeepAliveInterval": 15,
                    "tcpUserTimeout": 25000,
                    "tcpFastOpen": True,
                },
            },
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
        },
        "policy": {
            "levels": {
                "0": {"connIdle": 600},
            },
        },
    }
    if monitor_on:
        config["stats"] = {}
        config["policy"] = {
            "levels": {
                "0": {"connIdle": 600, "statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True},
                "1": {"connIdle": 600, "statsUserUplink": False, "statsUserDownlink": False, "statsUserOnline": False},
            },
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        }
    return config


# ---------------------------------------------------------------------------
# 2. Atomic storage & traffic usage / quota accounting
# ---------------------------------------------------------------------------
def atomic(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"拒绝覆盖符号链接: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".pending", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, indent=2))
            fh.flush()
        os.chmod(tmp, mode)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


_STATE_LOCK_RLOCK = threading.RLock()
_STATE_LOCK_LOCAL = threading.local()


@contextmanager
def _state_lock():
    """Serialize state.json / usage.json read-modify-write across threads and processes (reentrant per thread)."""
    if not ROOT.is_dir():
        yield
        return
    try:
        import fcntl
    except ImportError:
        with _STATE_LOCK_RLOCK:
            yield
        return
    depth = getattr(_STATE_LOCK_LOCAL, "depth", 0)
    if depth > 0:
        _STATE_LOCK_LOCAL.depth = depth + 1
        try:
            yield
        finally:
            _STATE_LOCK_LOCAL.depth = depth
        return
    with _STATE_LOCK_RLOCK:
        lock_path = ROOT / ".state.lock"
        if lock_path.is_symlink():
            raise ValueError("状态锁文件路径异常")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            _STATE_LOCK_LOCAL.depth = 1
            try:
                yield
            finally:
                _STATE_LOCK_LOCAL.depth = 0
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


_ISO_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _clean_coverage_intervals(raw):
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw:
        if (isinstance(item, (list, tuple)) and len(item) == 2
                and type(item[0]) is int and type(item[1]) is int
                and 0 <= item[0] <= item[1]):
            out.append([item[0], item[1]])
    return out


def _clean_snapshot_times(raw):
    if not isinstance(raw, dict):
        return {}
    out = {}
    for uid, ts in raw.items():
        if isinstance(uid, str) and uid and type(ts) is int and ts >= 0:
            out[uid] = ts
    return out


def _clean_span_pair(item):
    if (isinstance(item, (list, tuple)) and len(item) == 2
            and isinstance(item[0], str) and isinstance(item[1], str)
            and _ISO_DAY_RE.fullmatch(item[0]) and _ISO_DAY_RE.fullmatch(item[1])
            and item[0] <= item[1]):
        return [item[0], item[1]]
    return None


def _clean_allocation_spans(raw):
    if isinstance(raw, list):
        pairs = [p for item in raw if (p := _clean_span_pair(item)) is not None]
        return {"*": pairs} if pairs else {}
    if not isinstance(raw, dict):
        return {}
    out = {}
    for uid, items in raw.items():
        if not isinstance(uid, str) or not uid or not isinstance(items, list):
            continue
        pairs = [p for item in items if (p := _clean_span_pair(item)) is not None]
        if pairs:
            out[uid] = pairs
    return out


def _add_allocation_span(spans, uid, first_day, last_day):
    if first_day > last_day:
        return
    bucket = spans.setdefault(uid, [])
    pair = [first_day, last_day]
    if pair not in bucket:
        bucket.append(pair)


def load_usage():
    if USAGE_FILE.exists():
        try:
            data = json.loads(USAGE_FILE.read_text())
            if isinstance(data, dict) and isinstance(data.get("users"), dict):
                if not isinstance(data.get("last_snapshot"), dict):
                    data["last_snapshot"] = {}
                if type(data.get("reset_at")) is not int or data["reset_at"] < 0:
                    data["reset_at"] = int(time.time())
                if not isinstance(data.get("hourly"), dict):
                    data["hourly"] = {}
                if not isinstance(data.get("daily"), dict):
                    data["daily"] = {}
                if "coverage_intervals" in data:
                    data["coverage_intervals"] = _clean_coverage_intervals(data.get("coverage_intervals"))
                if "snapshot_times" in data:
                    data["snapshot_times"] = _clean_snapshot_times(data.get("snapshot_times"))
                if "allocation_spans" in data:
                    data["allocation_spans"] = _clean_allocation_spans(data.get("allocation_spans"))
                if "coverage_last" in data and data["coverage_last"] is not None and type(data["coverage_last"]) is not int:
                    data["coverage_last"] = None
                if "allocation_known_from" in data and data["allocation_known_from"] is not None:
                    if not (isinstance(data["allocation_known_from"], str) and _ISO_DAY_RE.fullmatch(data["allocation_known_from"])):
                        data["allocation_known_from"] = None
                if "last_auto_reset_cycle" in data and data["last_auto_reset_cycle"] is not None:
                    if not (isinstance(data["last_auto_reset_cycle"], str) and re.fullmatch(r"\d{4}-\d{2}", data["last_auto_reset_cycle"])):
                        data["last_auto_reset_cycle"] = None
                return data
        except (ValueError, OSError):
            pass
    return {"users": {}, "last_snapshot": {}, "reset_at": int(time.time()), "hourly": {}, "daily": {}}


def save_usage(data):
    if ROOT.exists():
        atomic(USAGE_FILE, data, mode=0o600)


def sanitize_usage_snapshot(raw, valid_user_ids):
    if not isinstance(raw, dict):
        raise ValueError("备份中的用量数据格式错误")
    valid = set(valid_user_ids)
    now_ts = int(time.time())
    reset_at = raw.get("reset_at", now_ts)
    if type(reset_at) is not int or reset_at < 0:
        raise ValueError("用量重置时间格式错误")

    def clean_counter(val):
        if type(val) is not int or val < 0:
            raise ValueError("流量数值格式错误")
        return val

    users_in = raw.get("users", {})
    if not isinstance(users_in, dict):
        raise ValueError("用户流量汇总格式错误")
    users_out = {}
    for uid, rec in users_in.items():
        if uid not in valid or not isinstance(rec, dict):
            continue
        last_seen = rec.get("last_seen")
        if last_seen is not None and (type(last_seen) is not int or last_seen < 0):
            raise ValueError("用户最后活跃时间格式错误")
        users_out[uid] = {
            "uplink": clean_counter(rec.get("uplink", 0)),
            "downlink": clean_counter(rec.get("downlink", 0)),
            "last_seen": last_seen,
        }

    def clean_buckets(src, key_pattern):
        if src is None:
            return {}
        if not isinstance(src, dict):
            raise ValueError("时段流量数据格式错误")
        out = {}
        for bkey, bval in src.items():
            if not isinstance(bkey, str) or not re.fullmatch(key_pattern, bkey) or not isinstance(bval, dict):
                continue
            cleaned_row = {}
            for uid, pair in bval.items():
                if uid not in valid or not isinstance(pair, dict):
                    continue
                cleaned_row[uid] = {
                    "uplink": clean_counter(pair.get("uplink", 0)),
                    "downlink": clean_counter(pair.get("downlink", 0)),
                }
            if cleaned_row:
                out[bkey] = cleaned_row
        return out

    sanitized = {
        "users": users_out,
        "last_snapshot": {},
        "reset_at": reset_at,
        "hourly": clean_buckets(raw.get("hourly"), r"\d{4}-\d{2}-\d{2} \d{2}"),
        "daily": clean_buckets(raw.get("daily"), r"\d{4}-\d{2}-\d{2}"),
    }
    cycle = raw.get("last_auto_reset_cycle")
    if isinstance(cycle, str) and re.fullmatch(r"\d{4}-\d{2}", cycle):
        sanitized["last_auto_reset_cycle"] = cycle
    return sanitized


DAILY_RETENTION_DAYS = 365
# The hosted sampler sleeps 600 seconds after each pass; allow bounded execution time.
USAGE_SAMPLE_MAX_GAP = 900


def prune_usage_buckets(data, now_ts):
    now_dt = cst_dt(now_ts)
    keep_hours = {(now_dt - dt.timedelta(hours=i)).strftime("%Y-%m-%d %H") for i in range(48)}
    keep_days = {(now_dt - dt.timedelta(days=i)).strftime("%Y-%m-%d") for i in range(DAILY_RETENTION_DAYS)}
    cutoff = int((now_dt.replace(hour=0, minute=0, second=0, microsecond=0) - dt.timedelta(days=DAILY_RETENTION_DAYS - 1)).timestamp())
    intervals = _clean_coverage_intervals(data.get("coverage_intervals", []))
    data["coverage_intervals"] = [[max(start, cutoff), end] for start, end in intervals
                                  if end >= cutoff and start <= end <= now_ts][-40000:]
    spans_map = _clean_allocation_spans(data.get("allocation_spans", {}))
    first_day = cst_dt(cutoff).strftime("%Y-%m-%d")
    today_day = now_dt.strftime("%Y-%m-%d")
    pruned_spans = {}
    for uid, span_list in spans_map.items():
        kept = [span for span in span_list if span[1] >= first_day and span[0] <= today_day]
        if len(kept) > 40000:
            kept = [[min(x[0] for x in kept), max(x[1] for x in kept)]]
        if kept:
            pruned_spans[uid] = kept
    data["allocation_spans"] = pruned_spans
    hourly = data.get("hourly")
    if isinstance(hourly, dict):
        for k in [k for k in hourly if k not in keep_hours]:
            del hourly[k]
    daily = data.get("daily")
    if isinstance(daily, dict):
        for k in [k for k in daily if k not in keep_days]:
            del daily[k]


def query_xray_stats():
    try:
        p = subprocess.run(
            [XRAY, "api", "statsquery", "--server=" + API_ADDR],
            capture_output=True, text=True, timeout=4,
        )
        if p.returncode != 0 or not p.stdout.strip():
            return None
        payload = json.loads(p.stdout)
        counters = {}
        for item in payload.get("stat", []):
            name = item.get("name", "")
            parts = name.split(">>>")
            if len(parts) == 4 and parts[0] == "user" and parts[2] == "traffic":
                uid, direction = parts[1], parts[3]
                if direction in ("uplink", "downlink"):
                    value = int(item.get("value", 0))
                    if value < 0:
                        return None
                    counters.setdefault(uid, {})[direction] = value
        return counters
    except (ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        return None


def query_user_online(uid):
    try:
        p = subprocess.run(
            [XRAY, "api", "statsonline", "--server=" + API_ADDR, "-email", uid],
            capture_output=True, text=True, timeout=3,
        )
        if p.returncode != 0 or not p.stdout.strip():
            return 0
        payload = json.loads(p.stdout)
        return int((payload.get("stat") or {}).get("value", 0))
    except (ValueError, OSError, subprocess.SubprocessError):
        return 0


def _extract_online_user_id(entry):
    if not isinstance(entry, str) or not entry:
        return None
    parts = entry.split(">>>")
    if len(parts) == 3 and parts[0] == "user" and parts[2] == "online":
        return parts[1]
    return entry


def query_all_online_counts(uids, *, active_uids=None):
    """Query online counts via `statsgetallonlineusers` first (0 statsonline when idle); safe full fallback."""
    uid_list = list(dict.fromkeys(uids))
    if not uid_list:
        return {}
    result = {uid: 0 for uid in uid_list}
    targets = None
    try:
        p = subprocess.run(
            [XRAY, "api", "statsgetallonlineusers", "-s", API_ADDR],
            capture_output=True, text=True, timeout=4,
        )
        if p.returncode == 0 and p.stdout.strip():
            payload = json.loads(p.stdout)
            if isinstance(payload, dict) and (
                "users" in payload or (not payload)
            ):
                raw_users = payload.get("users")
                if raw_users is None:
                    raw_users = []
                if isinstance(raw_users, list):
                    online_set = {
                        uid for item in raw_users
                        if (uid := _extract_online_user_id(item)) is not None
                    }
                    targets = [uid for uid in uid_list if uid in online_set]
                    if not targets:
                        return result
    except (ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        targets = None

    # Fallback when the running Xray build does not support statsgetallonlineusers:
    # check all monitored users without omitting newly connected users lacking traffic counters.
    if targets is None:
        targets = uid_list
    if len(targets) <= 2:
        for uid in targets:
            result[uid] = query_user_online(uid)
        return result
    with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
        for uid, count in zip(targets, pool.map(query_user_online, targets)):
            result[uid] = count
    return result


def query_user_online_ips(uid):
    """Query active IP addresses for one user via `xray api statsonlineiplist` (supports dict and list formats)."""
    try:
        p = subprocess.run(
            [XRAY, "api", "statsonlineiplist", "-s", API_ADDR, "-email", str(uid)],
            capture_output=True, text=True, timeout=4,
        )
    except (OSError, subprocess.SubprocessError):
        return False, [], "无法连接 Xray 本地监测接口"
    combined = ((p.stdout or "") + "\n" + (p.stderr or "")).strip()
    lower = combined.lower()
    if p.returncode != 0:
        if any(k in lower for k in ("unknown command", "unknown subcommand", "unimplemented", "unknown service", "flag provided")):
            return False, [], "当前 Xray 版本暂不支持 statsonlineiplist 在线 IP 列表查询"
        if "not found" in lower:
            return True, [], ""
        return False, [], "在线 IP 列表查询暂不可用"
    out_txt = (p.stdout or "").strip()
    if not out_txt:
        return True, [], ""
    try:
        payload = json.loads(out_txt)
    except ValueError:
        if any(k in lower for k in ("unknown command", "unimplemented", "failed to")):
            return False, [], "当前 Xray 版本暂不支持 statsonlineiplist 在线 IP 列表查询"
        return False, [], "在线 IP 列表返回格式无法解析"
    if not isinstance(payload, dict):
        return False, [], "在线 IP 列表返回格式异常"
    raw_ips = payload.get("ips")
    parsed = []
    if isinstance(raw_ips, dict):
        for ip_key, ts_val in raw_ips.items():
            ip_str = str(ip_key or "").strip()
            if not ip_str:
                continue
            ts_int = None
            try:
                if ts_val is not None and not isinstance(ts_val, bool):
                    ts_int = int(ts_val)
            except (ValueError, TypeError):
                ts_int = None
            parsed.append({"ip": ip_str, "last_seen": ts_int})
        parsed.sort(key=lambda item: (-(item["last_seen"] or 0), item["ip"]))
    elif isinstance(raw_ips, list):
        seen = set()
        for item in raw_ips:
            if isinstance(item, dict):
                ip_str = str(item.get("ip") or "").strip()
                ts_raw = item.get("last_seen", item.get("ts"))
                ts_int = None
                try:
                    if ts_raw is not None and not isinstance(ts_raw, bool):
                        ts_int = int(ts_raw)
                except (ValueError, TypeError):
                    ts_int = None
                if ip_str and ip_str not in seen:
                    seen.add(ip_str)
                    parsed.append({"ip": ip_str, "last_seen": ts_int})
            else:
                ip_str = str(item or "").strip()
                if ip_str and ip_str not in seen:
                    seen.add(ip_str)
                    parsed.append({"ip": ip_str, "last_seen": None})
    elif raw_ips is None:
        parsed = []
    else:
        return False, [], "在线 IP 列表字段格式异常"
    return True, parsed, ""


def online_ips_snapshot(s, user_id=None):
    """On-demand real-time online IP snapshot with anti-sharing warning (zero background polling overhead)."""
    now_ts = int(time.time())
    if not s.get("monitor_enabled"):
        return {
            "supported": False,
            "monitor_enabled": False,
            "reason": "当前节点未开启流量与在线监测，开启后可按需查询在线 IP。",
            "queried_at": now_ts,
            "users": [],
        }
    if user_id:
        u = next((item for item in s.get("users", []) if item["id"] == user_id), None)
        if u is None:
            raise ValueError("用户不存在")
        targets = [u]
    else:
        targets = [u for u in s.get("users", []) if _is_user_active_in_xray(u) and u.get("monitor", True)]
    rows = []
    for u in targets:
        max_ips = int(u.get("max_online_ips", 0) or 0)
        if not u.get("monitor", True):
            rows.append({
                "user_id": u["id"],
                "name": u["name"],
                "max_online_ips": max_ips,
                "online_ip_count": 0,
                "sharing_warning": False,
                "monitor_enabled": False,
                "ips": [],
            })
            continue
        supported, ips, reason = query_user_online_ips(u["id"])
        if not supported:
            return {
                "supported": False,
                "monitor_enabled": True,
                "reason": reason or "当前 Xray 版本暂不支持 statsonlineiplist 在线 IP 列表查询。",
                "queried_at": now_ts,
                "users": [],
            }
        count = len(ips)
        rows.append({
            "user_id": u["id"],
            "name": u["name"],
            "max_online_ips": max_ips,
            "online_ip_count": count,
            "sharing_warning": bool(max_ips > 0 and count > max_ips),
            "monitor_enabled": True,
            "ips": ips,
        })
    return {
        "supported": True,
        "monitor_enabled": True,
        "queried_at": now_ts,
        "users": rows,
    }


def _clamp_monthly_reset_day(year, month, configured_day):
    last_day = calendar.monthrange(year, month)[1]
    return max(1, min(int(configured_day or 1), last_day))


def _maybe_monthly_auto_reset(s, data, now_ts):
    """Idempotently zero per-cycle user counters on/after the CST monthly reset day while preserving history."""
    if not s.get("monthly_auto_reset"):
        return False
    now_dt = cst_dt(now_ts)
    reset_day = _clamp_monthly_reset_day(now_dt.year, now_dt.month, s.get("monthly_reset_day", 1))
    if now_dt.day < reset_day:
        return False
    cycle_key = now_dt.strftime("%Y-%m")
    if data.get("last_auto_reset_cycle") == cycle_key:
        return False
    users_usage = data.setdefault("users", {})
    for u in s.get("users", []):
        uid = u["id"]
        prev_seen = (users_usage.get(uid) or {}).get("last_seen")
        users_usage[uid] = {"uplink": 0, "downlink": 0, "last_seen": prev_seen}
    data["reset_at"] = int(now_ts)
    data["last_auto_reset_cycle"] = cycle_key
    return True


def reconcile_user_enforcement(s, usage_data, now_ts, *, persist=True):
    """Auto-suspend quota-exceeded or expired enabled users (hot-removing them), and auto-restore once cleared."""
    if not persist or not s.get("auto_enforce_limits"):
        return {"changed": False, "suspended": [], "restored": [], "hot_reloaded": None}
    users_usage = (usage_data or {}).get("users") or {}
    to_remove = []
    to_add = []
    reason_updated = False
    for u in s.get("users", []):
        # Never touch or auto-restore users manually disabled by an administrator.
        if not u.get("enabled"):
            continue
        rec = users_usage.get(u["id"], {})
        _, _, quota_exceeded, expired = user_limits_state(u, rec, now_ts)
        reason = "expired" if expired else ("quota" if quota_exceeded else None)
        if reason is not None:
            if not u.get("enforced_suspended"):
                u["enforced_suspended"] = True
                u["enforced_reason"] = reason
                to_remove.append(u)
            elif u.get("enforced_reason") != reason:
                u["enforced_reason"] = reason
                reason_updated = True
        elif u.get("enforced_suspended"):
            u.pop("enforced_suspended", None)
            u.pop("enforced_reason", None)
            to_add.append(u)

    if to_remove or to_add:
        delta_res = apply_user_delta(
            s,
            added_users=to_add,
            removed_users=to_remove,
            collect_tail=False,
            return_status=False,
        )
        hot = (delta_res or {}).get("hot_reloaded")
        if hot is False:
            _STATE_LOCK_LOCAL.enforce_restarted = True
        return {
            "changed": True,
            "suspended": [u["id"] for u in to_remove],
            "restored": [u["id"] for u in to_add],
            "hot_reloaded": hot,
        }
    if reason_updated and STATE.exists():
        atomic(STATE, validate(s))
        return {"changed": True, "suspended": [], "restored": [], "hot_reloaded": True}
    return {"changed": False, "suspended": [], "restored": [], "hot_reloaded": None}


def collect_usage(s, persist=True, *, data=None, enforce=True):
    if data is None:
        data = load_usage()
    users_usage = data["users"]
    now = int(time.time())
    # Older coverage did not record ambiguous midnight allocations.
    if data.get("allocation_version") != 1:
        data["coverage_intervals"] = []
        data["coverage_last"] = None
        data["allocation_spans"] = {}
        data["snapshot_times"] = {}
        data["allocation_version"] = 1
        data["allocation_known_from"] = (cst_dt(now) + dt.timedelta(days=1)).strftime("%Y-%m-%d")
    else:
        data["allocation_spans"] = _clean_allocation_spans(data.get("allocation_spans", {}))
        data["snapshot_times"] = _clean_snapshot_times(data.get("snapshot_times", {}))
        data["coverage_intervals"] = _clean_coverage_intervals(data.get("coverage_intervals", []))
    if not s.get("monitor_enabled"):
        dirty = False
        if persist and data.get("coverage_last") is not None:
            data["coverage_last"] = None
            dirty = True
        if persist and _maybe_monthly_auto_reset(s, data, now):
            dirty = True
        if persist and dirty:
            save_usage(data)
        if persist and enforce:
            reconcile_user_enforcement(s, data, now, persist=True)
        return {uid: {**vals, "online": 0} for uid, vals in users_usage.items()}

    counters = query_xray_stats()
    now_dt = cst_dt(now)
    hour_key = now_dt.strftime("%Y-%m-%d %H")
    day_key = now_dt.strftime("%Y-%m-%d")
    hourly = data.setdefault("hourly", {})
    daily = data.setdefault("daily", {})
    changed = False
    counter_reset = False
    online_map = {}

    if counters is not None:
        last_snap = data["last_snapshot"]
        snapshot_times = data.setdefault("snapshot_times", {})
        spans = data.setdefault("allocation_spans", {})
        eligible_uids = []
        active_counter_uids = set()
        for u in s["users"]:
            uid = u["id"]
            if not (_is_user_active_in_xray(u) and u.get("monitor", True)):
                continue
            cur = counters.get(uid)
            prev = last_snap.get(uid, {"uplink": 0, "downlink": 0})
            if cur is None:
                # Fresh Xray restart: users without traffic yet have no counter entries until first packet.
                # Only treat absence as an incomplete sample if we had a non-zero live baseline in this cycle.
                if int(prev.get("uplink", 0)) > 0 or int(prev.get("downlink", 0)) > 0:
                    continue
                eligible_uids.append(uid)
                snapshot_times[uid] = now
                continue
            # A partial counter (only uplink or only downlink) is not a restart; keep the last complete baseline.
            if "uplink" not in cur or "downlink" not in cur:
                continue
            active_counter_uids.add(uid)
            eligible_uids.append(uid)
            rec = users_usage.setdefault(uid, {"uplink": 0, "downlink": 0, "last_seen": None})
            previous_time = snapshot_times.get(uid)
            has_delta = any(int(cur[d]) != int(prev.get(d, 0)) and int(cur[d]) > 0 for d in ("uplink", "downlink"))
            user_counter_reset = any(int(cur[d]) < int(prev.get(d, 0)) for d in ("uplink", "downlink"))
            if has_delta:
                if not isinstance(previous_time, int):
                    # Mark only today's span for this user without rewriting established history.
                    known_from = data.get("allocation_known_from")
                    if not known_from or day_key >= known_from:
                        _add_allocation_span(spans, uid, day_key, day_key)
                elif previous_time < now:
                    first = cst_dt(previous_time).strftime("%Y-%m-%d")
                    had_gap = (now - previous_time) > USAGE_SAMPLE_MAX_GAP or data.get("coverage_last") is None
                    if first < day_key and (had_gap or user_counter_reset):
                        _add_allocation_span(spans, uid, first, day_key)
            snapshot_times[uid] = now
            for d in ("uplink", "downlink"):
                c_val = int(cur.get(d, 0))
                p_val = int(prev.get(d, 0))
                if c_val < p_val:
                    counter_reset = True
                delta = c_val - p_val if c_val >= p_val else c_val
                if delta > 0:
                    rec[d] = int(rec.get(d, 0)) + delta
                    rec["last_seen"] = now
                    h_rec = hourly.setdefault(hour_key, {}).setdefault(uid, {"uplink": 0, "downlink": 0})
                    h_rec[d] = int(h_rec.get(d, 0)) + delta
                    d_rec = daily.setdefault(day_key, {}).setdefault(uid, {"uplink": 0, "downlink": 0})
                    d_rec[d] = int(d_rec.get(d, 0)) + delta
                    changed = True
            if cur != prev:
                last_snap[uid] = {"uplink": int(cur.get("uplink", 0)), "downlink": int(cur.get("downlink", 0))}
                changed = True
        if eligible_uids:
            batch_online = query_all_online_counts(eligible_uids, active_uids=active_counter_uids)
            for uid in eligible_uids:
                online = int(batch_online.get(uid, 0))
                online_map[uid] = online
                if online > 0:
                    rec = users_usage.setdefault(uid, {"uplink": 0, "downlink": 0, "last_seen": None})
                    if rec.get("last_seen") != now:
                        rec["last_seen"] = now
                        changed = True
    if persist:
        intervals = data.setdefault("coverage_intervals", [])
        active = [u for u in s["users"] if _is_user_active_in_xray(u) and u.get("monitor", True)]
        complete = bool(active) and counters is not None and len(online_map) == len(active)
        active_ids = hashlib.sha256(json.dumps(sorted(u["id"] for u in active)).encode()).hexdigest()
        last = data.get("coverage_last") if data.get("coverage_users") == active_ids else None
        data["coverage_users"] = active_ids
        if isinstance(last, int) and now < last:
            intervals.clear()
            last = None
        if complete:
            if (not counter_reset and isinstance(last, int) and 0 <= now - last <= USAGE_SAMPLE_MAX_GAP
                    and intervals and intervals[-1][1] == last):
                intervals[-1][1] = now
            else:
                intervals.append([now, now])
            data["coverage_last"] = now
        else:
            data["coverage_last"] = None
        if counters is not None:
            _maybe_monthly_auto_reset(s, data, now)
        prune_usage_buckets(data, now)
        save_usage(data)
        if enforce:
            reconcile_user_enforcement(s, data, now, persist=True)

    return {
        u["id"]: {
            "uplink": int(users_usage.get(u["id"], {}).get("uplink", 0)),
            "downlink": int(users_usage.get(u["id"], {}).get("downlink", 0)),
            "last_seen": users_usage.get(u["id"], {}).get("last_seen"),
            "online": online_map.get(u["id"], 0),
            "sample_ok": u["id"] in online_map,
        }
        for u in s["users"]
    }


def _aggregate_bucket(bucket, user_ids):
    up_total = 0
    down_total = 0
    by_user = {}
    if isinstance(bucket, dict):
        for uid in user_ids:
            vals = bucket.get(uid)
            if not isinstance(vals, dict):
                continue
            up = int(vals.get("uplink", 0) or 0)
            down = int(vals.get("downlink", 0) or 0)
            if up > 0 or down > 0:
                up_total += up
                down_total += down
                by_user[uid] = {"uplink": up, "downlink": down, "total": up + down}
    return {"uplink": up_total, "downlink": down_total, "total": up_total + down_total, "by_user": by_user}


def build_usage_summary(s, data, online_map, now_ts=None):
    now_ts = int(time.time()) if now_ts is None else int(now_ts)
    now_dt = cst_dt(now_ts)
    user_ids = [u["id"] for u in s.get("users", [])]
    hourly_map = data.get("hourly") if isinstance(data.get("hourly"), dict) else {}
    daily_map = data.get("daily") if isinstance(data.get("daily"), dict) else {}
    users_map = data.get("users") if isinstance(data.get("users"), dict) else {}

    series_24h = []
    for i in range(23, -1, -1):
        slot = now_dt - dt.timedelta(hours=i)
        key = slot.strftime("%Y-%m-%d %H")
        agg = _aggregate_bucket(hourly_map.get(key), user_ids)
        series_24h.append({"key": key, "label": slot.strftime("%H:00"), **agg})

    series_14d = []
    for i in range(13, -1, -1):
        slot = now_dt - dt.timedelta(days=i)
        key = slot.strftime("%Y-%m-%d")
        agg = _aggregate_bucket(daily_map.get(key), user_ids)
        series_14d.append({"key": key, "label": slot.strftime("%m-%d"), **agg})

    first_day = (now_dt - dt.timedelta(days=DAILY_RETENTION_DAYS - 1)).strftime("%Y-%m-%d")
    today_key = now_dt.strftime("%Y-%m-%d")
    series_daily = []
    for key in sorted(daily_map):
        if first_day <= key <= today_key:
            agg = _aggregate_bucket(daily_map[key], user_ids)
            if agg["total"]:
                series_daily.append({"key": key, "label": key[5:], **agg})
    last_30_key = (now_dt - dt.timedelta(days=29)).strftime("%Y-%m-%d")
    l30_slots = [item for item in series_daily if item["key"] >= last_30_key]
    l30_up = sum(item["uplink"] for item in l30_slots)
    l30_down = sum(item["downlink"] for item in l30_slots)

    all_up = sum(int((users_map.get(uid) or {}).get("uplink", 0) or 0) for uid in user_ids)
    all_down = sum(int((users_map.get(uid) or {}).get("downlink", 0) or 0) for uid in user_ids)
    today_slot = series_14d[-1]
    l24_up = sum(item["uplink"] for item in series_24h)
    l24_down = sum(item["downlink"] for item in series_24h)
    l7_slots = series_14d[-7:]
    l7_up = sum(item["uplink"] for item in l7_slots)
    l7_down = sum(item["downlink"] for item in l7_slots)

    per_user_recent = {}
    for uid in user_ids:
        today_u = int((today_slot["by_user"].get(uid) or {}).get("total", 0))
        l24_u = sum(int((item["by_user"].get(uid) or {}).get("total", 0)) for item in series_24h)
        l7_u = sum(int((item["by_user"].get(uid) or {}).get("total", 0)) for item in l7_slots)
        per_user_recent[uid] = {
            "today_total": today_u,
            "last_24h_total": l24_u,
            "last_7d_total": l7_u,
            "last_30d_total": sum(int((item["by_user"].get(uid) or {}).get("total", 0)) for item in l30_slots),
        }

    summary = {
        "all_time": {"uplink": all_up, "downlink": all_down, "total": all_up + all_down},
        "today": {"uplink": today_slot["uplink"], "downlink": today_slot["downlink"], "total": today_slot["total"]},
        "last_24h": {"uplink": l24_up, "downlink": l24_down, "total": l24_up + l24_down},
        "last_7d": {"uplink": l7_up, "downlink": l7_down, "total": l7_up + l7_down},
        "last_30d": {"uplink": l30_up, "downlink": l30_down, "total": l30_up + l30_down},
        "series_daily": series_daily,
        "daily_retention": {
            "retention_start": first_day,
            "coverage_known": data.get("allocation_version") == 1 and bool(data.get("coverage_intervals")),
            "intervals": _clean_coverage_intervals(data.get("coverage_intervals", [])) if data.get("allocation_version") == 1 else [],
            "allocation_spans": _clean_allocation_spans(data.get("allocation_spans", {})) if data.get("allocation_version") == 1 else None,
            "allocation_known_from": data.get("allocation_known_from"),
            "sample_max_gap": USAGE_SAMPLE_MAX_GAP,
            "max_date": today_key,
            "now_ts": now_ts,
            "retention_days": DAILY_RETENTION_DAYS,
            "reset_at": data.get("reset_at"),
        },
        "online_total": sum(int((online_map or {}).get(uid, 0) or 0) for uid in user_ids),
        "reset_at": data.get("reset_at"),
        "last_auto_reset_cycle": data.get("last_auto_reset_cycle"),
        "series_24h": series_24h,
        "series_14d": series_14d,
    }
    return summary, per_user_recent


def reset_usage_data(s, user_id=None):
    data = load_usage()
    counters = query_xray_stats() if s.get("monitor_enabled") else None
    now = int(time.time())
    targets = [user_id] if user_id else [u["id"] for u in s["users"]]
    if user_id and not any(u["id"] == user_id for u in s["users"]):
        raise ValueError("用户不存在")
    for user in s["users"]:
        uid = user["id"]
        prev = (data.get("last_snapshot") or {}).get(uid) or {}
        has_prev = int(prev.get("uplink", 0)) > 0 or int(prev.get("downlink", 0)) > 0
        if uid in targets and s.get("monitor_enabled") and user.get("monitor", True) and (_is_user_active_in_xray(user) or has_prev):
            if counters is None:
                raise ValueError("无法获取完整实时计数，未清零。请检查节点监测服务后重试")
            cur = counters.get(uid)
            if cur is None:
                if has_prev:
                    raise ValueError("无法获取完整实时计数，未清零。请检查节点监测服务后重试")
            elif not {"uplink", "downlink"} <= cur.keys():
                raise ValueError("无法获取完整实时计数，未清零。请检查节点监测服务后重试")
    for uid in targets:
        data["users"][uid] = {"uplink": 0, "downlink": 0, "last_seen": None}
        if counters and uid in counters:
            data["last_snapshot"][uid] = {
                "uplink": int(counters[uid].get("uplink", 0)),
                "downlink": int(counters[uid].get("downlink", 0)),
            }
        else:
            data["last_snapshot"][uid] = {"uplink": 0, "downlink": 0}
    if not user_id:
        data["coverage_last"] = None
        data["coverage_intervals"] = []
        data["snapshot_times"] = {
            u["id"]: now for u in s["users"] if u.get("enabled") and u.get("monitor", True)
        }
        data["allocation_spans"] = {}
        data["allocation_known_from"] = (cst_dt(now) + dt.timedelta(days=1)).strftime("%Y-%m-%d")
        data["hourly"] = {}
        data["daily"] = {}
        data["reset_at"] = now
    else:
        snapshot_times = _clean_snapshot_times(data.get("snapshot_times", {}))
        target_user = next(u for u in s["users"] if u["id"] == user_id)
        if s.get("monitor_enabled") and target_user.get("enabled") and target_user.get("monitor", True):
            snapshot_times[user_id] = now
        else:
            snapshot_times.pop(user_id, None)
        data["snapshot_times"] = snapshot_times
        spans_map = _clean_allocation_spans(data.get("allocation_spans", {}))
        spans_map.pop(user_id, None)
        data["allocation_spans"] = spans_map
        for bucket_name in ("hourly", "daily"):
            bmap = data.get(bucket_name)
            if isinstance(bmap, dict):
                for key in list(bmap):
                    if isinstance(bmap[key], dict):
                        bmap[key].pop(user_id, None)
                        if not bmap[key]:
                            del bmap[key]
    save_usage(data)


# ---------------------------------------------------------------------------
# 3. Xray configuration rendering, hot gRPC user delta, atomic apply & provisioning
# ---------------------------------------------------------------------------
def _verify_hot_api_output(output, *, verb, expected_count=1):
    text_out = (output or "").strip()
    lower = text_out.lower()
    expected_marker = f"{verb} {expected_count} user(s) in total."
    if "failed to" in lower or "rpc error" in lower or expected_marker not in text_out:
        raise RuntimeError(f"Xray 热更新未确认生效（期望 {expected_marker!r}）: {text_out[-300:] or '无输出'}")
    return text_out


def xray_hot_add_user(inbound_tag, user_client, *, port=443, listen="127.0.0.1"):
    """Dynamically add one VLESS client to a running inbound via HandlerService (`xray api adu`)."""
    payload = {
        "inbounds": [{
            "tag": inbound_tag,
            "listen": str(listen),
            "port": int(port),
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "clients": [user_client],
            },
        }],
    }
    tmp_dir = str(ROOT) if ROOT.is_dir() else None
    fd, tmp_name = tempfile.mkstemp(prefix=".xray-adu-", suffix=".json", dir=tmp_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False))
            fh.flush()
        os.chmod(tmp_path, 0o600)
        out = command([XRAY, "api", "adu", "-s", API_ADDR, str(tmp_path)], timeout=10)
        return _verify_hot_api_output(out, verb="Added", expected_count=1)
    finally:
        tmp_path.unlink(missing_ok=True)


def xray_hot_remove_user(inbound_tag, email):
    """Dynamically remove one client from a running inbound via HandlerService (`xray api rmu`)."""
    out = command([XRAY, "api", "rmu", "-s", API_ADDR, "-tag", inbound_tag, str(email)], timeout=10)
    return _verify_hot_api_output(out, verb="Removed", expected_count=1)


def _write_candidate_config(s):
    ROOT.mkdir(parents=True, exist_ok=True)
    fd, cand_name = tempfile.mkstemp(prefix="candidate-", suffix=".json", dir=str(ROOT))
    candidate = Path(cand_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(render(s), ensure_ascii=False, indent=2))
            fh.flush()
        os.chmod(candidate, 0o600)
        return candidate
    except BaseException:
        candidate.unlink(missing_ok=True)
        raise


def _prune_departed_usage(s, *, reset_snapshots=False, added_ids=()):
    if not USAGE_FILE.exists():
        return
    usage = load_usage()
    live = {u["id"] for u in s["users"]}
    active_monitored = {u["id"] for u in s["users"] if _is_user_active_in_xray(u) and u.get("monitor", True)}
    added_set = set(added_ids or ())
    now_apply = int(time.time())
    if reset_snapshots:
        usage["last_snapshot"] = {}
        usage["snapshot_times"] = {uid: now_apply for uid in active_monitored}
        usage["coverage_last"] = None
    else:
        snap_times = _clean_snapshot_times(usage.get("snapshot_times", {}))
        # Clear snapshot_times for inactive (disabled/suspended) or deleted users so cross-day reactivation
        # does not pollute allocation_spans, while preserving last_snapshot for live Xray counters.
        for uid in list(snap_times):
            if uid not in active_monitored:
                del snap_times[uid]
        for uid in active_monitored:
            if uid in added_set or uid not in snap_times:
                snap_times[uid] = now_apply
        usage["snapshot_times"] = snap_times
        if isinstance(usage.get("last_snapshot"), dict):
            for uid in list(usage["last_snapshot"]):
                if uid not in live:
                    del usage["last_snapshot"][uid]
    if isinstance(usage.get("allocation_spans"), dict):
        for uid in list(usage["allocation_spans"]):
            if uid != "*" and uid not in live:
                del usage["allocation_spans"][uid]
    for uid in usage["users"].keys() - live:
        del usage["users"][uid]
    for buckets in (usage["hourly"], usage["daily"]):
        for key, row in list(buckets.items()):
            for uid in row.keys() - live:
                del row[uid]
            if not row:
                del buckets[key]
    save_usage(usage)


def _apply_core(s):
    with _state_lock():
        validate(s)
        if STATE.exists():
            try:
                previous_state = json.loads(STATE.read_text())
                if previous_state.get("monitor_enabled"):
                    collect_usage(previous_state, persist=True, enforce=False)
            except (ValueError, OSError):
                pass
        candidate = _write_candidate_config(s)
        try:
            command([XRAY, "run", "-test", "-config", str(candidate)])
            previous = CONFIG.read_bytes() if CONFIG.exists() else None
            candidate.replace(CONFIG)
            CONFIG.chmod(0o640)
            os.chown(CONFIG, 0, pwd.getpwnam("vps-xray").pw_gid)
        finally:
            candidate.unlink(missing_ok=True)
        try:
            command(["systemctl", "restart", SERVICE])
            time.sleep(1)
            command(["systemctl", "is-active", SERVICE])
            with socket.create_connection(("127.0.0.1", listener(s)["port"]), timeout=4):
                pass
        except Exception:
            if previous is not None:
                CONFIG.write_bytes(previous)
                CONFIG.chmod(0o640)
                command(["systemctl", "restart", SERVICE])
            raise
        # Keep the last working configuration until the new process has passed its checks.
        if STATE.exists():
            shutil.copyfile(STATE, ROOT / "previous-state.json")
            (ROOT / "previous-state.json").chmod(0o600)
        atomic(STATE, s)
        # Xray restarted. Only prune departed users after their new configuration committed.
        _prune_departed_usage(s, reset_snapshots=True)


def apply_user_delta(s, added_users=(), removed_users=(), *, collect_tail=True, return_status=True):
    """Apply client-only state updates via zero-downtime gRPC HandlerService; fail-safe to full apply()."""
    with _state_lock():
        validate(s)
        added = list(added_users or ())
        removed = list(removed_users or ())

        def _fallback():
            if not return_status:
                _apply_core(s)
                return {"hot_reloaded": False}
            return apply(s)

        try:
            active = subprocess.run(["systemctl", "is-active", SERVICE], capture_output=True, text=True, timeout=5)
            if active.returncode != 0:
                return _fallback()
        except (OSError, subprocess.SubprocessError):
            return _fallback()

        if collect_tail and removed and STATE.exists():
            try:
                previous_state = json.loads(STATE.read_text())
                if previous_state.get("monitor_enabled") and any(u.get("monitor", True) for u in removed):
                    collect_usage(previous_state, persist=True, enforce=False)
            except (ValueError, OSError):
                pass

        candidate = _write_candidate_config(s)
        try:
            command([XRAY, "run", "-test", "-config", str(candidate)])
            previous_config = CONFIG.read_bytes() if CONFIG.exists() else None
            candidate.replace(CONFIG)
            CONFIG.chmod(0o640)
            os.chown(CONFIG, 0, pwd.getpwnam("vps-xray").pw_gid)
        finally:
            candidate.unlink(missing_ok=True)

        monitor_on = bool(s.get("monitor_enabled"))
        inbound_port = int(listener(s)["port"])
        try:
            for ru in removed:
                xray_hot_remove_user(INBOUND_TAG, ru["id"])
            for au in added:
                xray_hot_add_user(INBOUND_TAG, _build_xray_user(au, monitor_on), port=inbound_port)
        except Exception:
            if previous_config is not None:
                try:
                    CONFIG.write_bytes(previous_config)
                    CONFIG.chmod(0o640)
                except OSError:
                    pass
            return _fallback()

        if STATE.exists():
            shutil.copyfile(STATE, ROOT / "previous-state.json")
            (ROOT / "previous-state.json").chmod(0o600)
        atomic(STATE, s)
        _prune_departed_usage(s, reset_snapshots=False, added_ids=[au["id"] for au in added])
        if not return_status:
            return {"hot_reloaded": True}
    res = status()
    if isinstance(res, dict) and res.get("hot_reloaded") is not False:
        res["hot_reloaded"] = True
    return res


def apply(s):
    _apply_core(s)
    res = status()
    if isinstance(res, dict):
        res["hot_reloaded"] = False
    return res


def _parse_xray_version_output(text_out):
    m = re.search(r"Xray\s+(\d+\.\d+\.\d+)", str(text_out or ""))
    return f"v{m.group(1)}" if m else ""


def _semver_tuple(ver):
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", str(ver or "").strip())
    return tuple(int(g) for g in m.groups()) if m else None


def _xray_prev_path():
    return Path(XRAY).with_name("xray.prev")


def _inspect_xray_binary(bin_path):
    p = Path(bin_path)
    if p.is_symlink() or not p.is_file():
        return False, ""
    if not os.access(p, os.R_OK | os.X_OK):
        return False, ""
    try:
        proc = subprocess.run([str(p), "version"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False, ""
    if proc.returncode != 0:
        return False, ""
    ver = _parse_xray_version_output(proc.stdout)
    return bool(ver), ver


def _verify_elf_for_arch(raw, machine=None):
    arch_name = machine or platform.machine()
    expected_machine = _ELF_MACHINE_BY_ARCH.get(arch_name)
    if expected_machine is None:
        raise ValueError("当前仅支持 x86_64 和 ARM64 主机")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 24:
        raise ValueError("Xray 二进制文件损坏或过小")
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise ValueError("Xray 二进制不是合法的 64 位小端 ELF 可执行文件")
    actual_machine = int.from_bytes(raw[18:20], "little")
    if actual_machine != expected_machine:
        raise ValueError(f"Xray 二进制 ELF 架构不匹配（期望 {arch_name}）")


def _verify_xray_dgst(archive_bytes, dgst_text):
    actual = hashlib.sha256(archive_bytes).hexdigest().lower()
    text_val = str(dgst_text or "")
    labeled = [
        re.sub(r"\s", "", m.group(1)).lower()
        for m in re.finditer(r"(?i)SHA2?-?256(?:\s*\([^)]*\))?\s*[:=]\s*([a-f0-9]{64})\b", text_val)
    ]
    if labeled:
        if actual not in labeled:
            raise RuntimeError("Xray SHA-256 完整性校验失败，已中止升级")
        return actual
    plain = [
        m.group(1).lower()
        for m in re.finditer(r"(?im)^\s*([a-f0-9]{64})(?:\s+\S.*)?$", text_val)
    ]
    if actual not in plain:
        raise RuntimeError("Xray SHA-256 完整性校验失败，已中止升级")
    return actual


def _extract_xray_from_zip(archive_bytes, *, max_bytes=XRAY_MAX_ELF_BYTES):
    try:
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("Xray 发行包 ZIP 格式损坏") from exc
    with zf:
        xray_info = None
        for info in zf.infolist():
            fname = info.filename or ""
            norm = fname.replace("\\", "/")
            if norm.startswith("/") or ".." in norm.split("/"):
                raise ValueError("Xray 发行包包含不安全路径（ZipSlip 拦截）")
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError("Xray 发行包禁止包含符号链接成员")
            if fname == "xray":
                if xray_info is not None:
                    raise ValueError("Xray 发行包包含重复的 xray 成员")
                xray_info = info
        if xray_info is None:
            raise ValueError("Xray 发行包缺少 xray 主程序")
        if xray_info.file_size > max_bytes:
            raise ValueError("Xray 主程序声明体积超出安全上限")
        buf = bytearray()
        with zf.open(xray_info, "r") as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise ValueError("Xray 主程序解压体积超出安全上限")
        return bytes(buf)


def _atomic_copy_executable(src_path, dst_path):
    src = Path(src_path)
    dst = Path(dst_path)
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"源文件异常或为符号链接: {src}")
    if dst.is_symlink():
        raise ValueError(f"目标路径为符号链接，拒绝写入: {dst}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent))
    tmp = Path(tmp_name)
    try:
        with src.open("rb") as rfh, os.fdopen(fd, "wb") as wfh:
            shutil.copyfileobj(rfh, wfh, 65536)
            wfh.flush()
            os.fsync(wfh.fileno())
        os.chmod(tmp, 0o755)
        tmp.replace(dst)
    finally:
        tmp.unlink(missing_ok=True)


def _restart_and_verify_xray(s=None):
    command(["systemctl", "restart", SERVICE])
    time.sleep(1)
    command(["systemctl", "is-active", SERVICE])
    if s is not None:
        with socket.create_connection(("127.0.0.1", listener(s)["port"]), timeout=4):
            pass


def xray_version_info(*, check_latest=False):
    """Read-only inspection of installed Xray version, rollback backup, and optional GitHub latest release."""
    xray_path = Path(XRAY)
    ok_cur, cur_ver = _inspect_xray_binary(xray_path)
    if not ok_cur and STATE.exists():
        try:
            cur_ver = str(json.loads(STATE.read_text()).get("version") or "")
        except (ValueError, OSError):
            cur_ver = ""
    prev_path = _xray_prev_path()
    has_backup, backup_ver = _inspect_xray_binary(prev_path)
    info = {
        "current_version": cur_ver,
        "arch": platform.machine(),
        "has_backup": bool(has_backup),
        "backup_version": backup_ver if has_backup else "",
        "latest_version": "",
        "latest_published_at": "",
        "update_available": False,
        "check_error": "",
    }
    if check_latest:
        try:
            raw = _safe_https_fetch(
                "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
                timeout=10,
                max_bytes=XRAY_META_MAX_BYTES,
            )
            rel = json.loads(raw.decode("utf-8"))
            tag = str(rel.get("tag_name") or "").strip()
            if not _XRAY_VER_TAG_RE.fullmatch(tag):
                raise ValueError("GitHub 返回的版本号格式无效")
            info["latest_version"] = tag
            info["latest_published_at"] = str(rel.get("published_at") or "")[:32]
            cur_t = _semver_tuple(cur_ver)
            lat_t = _semver_tuple(tag)
            if cur_t is not None and lat_t is not None:
                info["update_available"] = lat_t > cur_t
            elif tag and tag != cur_ver:
                info["update_available"] = True
        except Exception as exc:
            info["check_error"] = f"无法查询最新版本：{str(exc)[:160]}"
    return info


def _atomic_write_xray_config_bytes(raw_bytes):
    if CONFIG.is_symlink():
        raise ValueError("配置文件路径异常（符号链接）")
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".xray.json.", suffix=".tmp", dir=str(CONFIG.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as wfh:
            wfh.write(raw_bytes)
            wfh.flush()
            os.fsync(wfh.fileno())
        os.chmod(tmp, 0o640)
        try:
            os.chown(tmp, 0, pwd.getpwnam("vps-xray").pw_gid)
        except (KeyError, PermissionError, OSError):
            pass
        tmp.replace(CONFIG)
    finally:
        tmp.unlink(missing_ok=True)


def _sync_hosted_xray_symlink(version, *, bin_root=None):
    """Best-effort sync of /var/lib/vps-web/bin/<version>/xray symlink when hosted bin dir exists."""
    try:
        ver = str(version or "").strip()
        if not _XRAY_VER_TAG_RE.fullmatch(ver):
            return
        root = Path(bin_root) if bin_root is not None else Path("/var/lib/vps-web/bin")
        if not root.is_dir() or root.is_symlink():
            return
        ver_dir = root / ver
        if ver_dir.is_symlink():
            return
        ver_dir.mkdir(parents=True, exist_ok=True)
        link = ver_dir / "xray"
        if link.exists() and not link.is_symlink():
            return
        tmp_link = ver_dir / f".xray.link.{os.getpid()}"
        tmp_link.unlink(missing_ok=True)
        os.symlink(str(Path(XRAY)), tmp_link)
        tmp_link.replace(link)
    except OSError:
        pass


def upgrade_xray(target_version=None):
    """Safely upgrade Xray core with SHA-256 verification, ELF/ZipSlip checks, config re-render preflight, and auto-rollback."""
    with _state_lock():
        arch_name = platform.machine()
        arch = {"x86_64": "64", "aarch64": "arm64-v8a"}.get(arch_name)
        if not arch:
            raise ValueError("当前仅支持 x86_64 和 ARM64 主机")
        xray_path = Path(XRAY)
        prev_path = _xray_prev_path()
        if xray_path.is_symlink() or prev_path.is_symlink():
            raise ValueError("Xray 程序或备份路径为符号链接，已拒绝升级")
        if not xray_path.is_file():
            raise ValueError("当前主机未找到已安装的 Xray 程序")

        _, prev_ver = _inspect_xray_binary(xray_path)
        s = json.loads(STATE.read_text()) if STATE.exists() else None
        if not prev_ver and s:
            prev_ver = str(s.get("version") or "")

        if target_version is not None and str(target_version).strip():
            tag = str(target_version).strip()
            if not _XRAY_VER_TAG_RE.fullmatch(tag):
                raise ValueError("目标版本号格式应为 vX.Y.Z（例如 v26.1.1）")
        else:
            raw_meta = _safe_https_fetch(
                "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
                timeout=10,
                max_bytes=XRAY_META_MAX_BYTES,
            )
            tag = str(json.loads(raw_meta.decode("utf-8")).get("tag_name") or "").strip()
            if not _XRAY_VER_TAG_RE.fullmatch(tag):
                raise ValueError("无法识别最新 Xray 稳定版本号")

        if prev_ver and tag == prev_ver:
            has_bak, bak_ver = _inspect_xray_binary(prev_path)
            return {
                "upgraded": False,
                "already_current": True,
                "rolled_back": False,
                "previous_version": prev_ver,
                "current_version": prev_ver,
                "target_version": tag,
                "has_backup": bool(has_bak),
                "backup_version": bak_ver if has_bak else "",
            }

        zip_name = f"Xray-linux-{arch}.zip"
        base_dl = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/{zip_name}"
        archive = _safe_https_fetch(base_dl, timeout=90, max_bytes=XRAY_MAX_ZIP_BYTES)
        dgst_bytes = _safe_https_fetch(base_dl + ".dgst", timeout=30, max_bytes=65536)
        sha256_hex = _verify_xray_dgst(archive, dgst_bytes.decode("utf-8", errors="replace"))
        binary = _extract_xray_from_zip(archive, max_bytes=XRAY_MAX_ELF_BYTES)
        _verify_elf_for_arch(binary, machine=arch_name)

        tmp_dir = Path(tempfile.mkdtemp(prefix=".xray-upgrade-", dir=str(xray_path.parent)))
        os.chmod(tmp_dir, 0o700)
        try:
            staged = tmp_dir / "xray"
            staged.write_bytes(binary)
            os.chmod(staged, 0o755)
            ver_out = command([str(staged), "version"], timeout=10)
            new_ver = _parse_xray_version_output(ver_out) or tag
            if prev_ver and new_ver == prev_ver:
                has_bak, bak_ver = _inspect_xray_binary(prev_path)
                return {
                    "upgraded": False,
                    "already_current": True,
                    "rolled_back": False,
                    "previous_version": prev_ver,
                    "current_version": prev_ver,
                    "target_version": tag,
                    "has_backup": bool(has_bak),
                    "backup_version": bak_ver if has_bak else "",
                }

            target_state = None
            rendered_cfg_bytes = None
            if s is not None:
                target_state = copy.deepcopy(s)
                target_state["version"] = new_ver
                validate(target_state)
                rendered_cfg_bytes = json.dumps(render(target_state), ensure_ascii=False, indent=2).encode("utf-8")
                staged_cfg = tmp_dir / "xray.json"
                staged_cfg.write_bytes(rendered_cfg_bytes)
                command([str(staged), "run", "-test", "-config", str(staged_cfg)], timeout=15)
            elif CONFIG.exists():
                command([str(staged), "run", "-test", "-config", str(CONFIG)], timeout=15)

            if s and s.get("monitor_enabled"):
                try:
                    collect_usage(s, persist=True, enforce=False)
                except Exception:
                    pass

            saved_prev = tmp_dir / "xray.prev.orig"
            had_prev_before = prev_path.is_file()
            if had_prev_before:
                _atomic_copy_executable(prev_path, saved_prev)
            saved_cfg_bytes = CONFIG.read_bytes() if CONFIG.exists() else None

            _atomic_copy_executable(xray_path, prev_path)
            _atomic_copy_executable(staged, xray_path)
            if rendered_cfg_bytes is not None:
                _atomic_write_xray_config_bytes(rendered_cfg_bytes)
            try:
                _restart_and_verify_xray(target_state or s)
            except Exception as restart_err:
                rollback_err = None
                try:
                    _atomic_copy_executable(prev_path, xray_path)
                    if saved_cfg_bytes is not None:
                        _atomic_write_xray_config_bytes(saved_cfg_bytes)
                    _restart_and_verify_xray(s)
                    if s is not None:
                        _prune_departed_usage(s, reset_snapshots=True)
                    if had_prev_before and saved_prev.is_file():
                        _atomic_copy_executable(saved_prev, prev_path)
                    else:
                        prev_path.unlink(missing_ok=True)
                except Exception as rerr:
                    rollback_err = str(rerr)
                has_bak, bak_ver = _inspect_xray_binary(prev_path)
                return {
                    "upgraded": False,
                    "already_current": False,
                    "rolled_back": rollback_err is None,
                    "previous_version": prev_ver,
                    "current_version": prev_ver if rollback_err is None else new_ver,
                    "target_version": tag,
                    "has_backup": bool(has_bak),
                    "backup_version": bak_ver if has_bak else "",
                    "error": f"升级后服务启动校验失败，已自动回滚：{restart_err}" if rollback_err is None else f"升级失败且自动回滚异常：{rollback_err}",
                }

            if target_state is not None:
                atomic(STATE, target_state)
                _prune_departed_usage(target_state, reset_snapshots=True)
            _sync_hosted_xray_symlink(new_ver)
            has_bak, bak_ver = _inspect_xray_binary(prev_path)
            return {
                "upgraded": True,
                "already_current": False,
                "rolled_back": False,
                "previous_version": prev_ver,
                "current_version": new_ver,
                "target_version": tag,
                "sha256": sha256_hex,
                "has_backup": bool(has_bak),
                "backup_version": bak_ver if has_bak else prev_ver,
                "status": status() if target_state is not None else None,
            }
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


def rollback_xray():
    """Roll back Xray core to `/usr/local/bin/xray.prev` with ELF check, config re-render, and bidirectional backup swap."""
    with _state_lock():
        xray_path = Path(XRAY)
        prev_path = _xray_prev_path()
        if xray_path.is_symlink() or prev_path.is_symlink():
            raise ValueError("Xray 程序或备份路径为符号链接，已拒绝回滚")
        if not prev_path.is_file():
            raise ValueError("未找到可回滚的上一版本备份（xray.prev）")
        if prev_path.stat().st_size > XRAY_MAX_ELF_BYTES:
            raise ValueError("备份文件 xray.prev 体积超出安全上限，已拒绝回滚")
        with prev_path.open("rb") as fh:
            head = fh.read(64)
        _verify_elf_for_arch(head)
        ok_prev, backup_ver = _inspect_xray_binary(prev_path)
        if not ok_prev or not backup_ver:
            raise ValueError("备份文件 xray.prev 无法通过版本自检，已拒绝回滚")

        _, cur_ver = _inspect_xray_binary(xray_path)
        s = json.loads(STATE.read_text()) if STATE.exists() else None
        if not cur_ver and s:
            cur_ver = str(s.get("version") or "")

        tmp_dir = Path(tempfile.mkdtemp(prefix=".xray-rollback-", dir=str(xray_path.parent)))
        os.chmod(tmp_dir, 0o700)
        try:
            target_state = None
            rendered_cfg_bytes = None
            if s is not None:
                target_state = copy.deepcopy(s)
                target_state["version"] = backup_ver
                validate(target_state)
                rendered_cfg_bytes = json.dumps(render(target_state), ensure_ascii=False, indent=2).encode("utf-8")
                staged_cfg = tmp_dir / "xray.json"
                staged_cfg.write_bytes(rendered_cfg_bytes)
                command([str(prev_path), "run", "-test", "-config", str(staged_cfg)], timeout=15)
            elif CONFIG.exists():
                command([str(prev_path), "run", "-test", "-config", str(CONFIG)], timeout=15)

            if s and s.get("monitor_enabled"):
                try:
                    collect_usage(s, persist=True, enforce=False)
                except Exception:
                    pass

            saved_cur = tmp_dir / "xray.current"
            if xray_path.is_file():
                _atomic_copy_executable(xray_path, saved_cur)
            saved_cfg_bytes = CONFIG.read_bytes() if CONFIG.exists() else None

            _atomic_copy_executable(prev_path, xray_path)
            if rendered_cfg_bytes is not None:
                _atomic_write_xray_config_bytes(rendered_cfg_bytes)
            try:
                _restart_and_verify_xray(target_state or s)
            except Exception as err:
                if saved_cur.is_file():
                    try:
                        _atomic_copy_executable(saved_cur, xray_path)
                        if saved_cfg_bytes is not None:
                            _atomic_write_xray_config_bytes(saved_cfg_bytes)
                        _restart_and_verify_xray(s)
                        if s is not None:
                            _prune_departed_usage(s, reset_snapshots=True)
                    except Exception:
                        pass
                raise RuntimeError(f"回滚后服务启动校验失败，已恢复原内核：{err}") from err

            if saved_cur.is_file() and cur_ver and cur_ver != backup_ver:
                _atomic_copy_executable(saved_cur, prev_path)
            else:
                prev_path.unlink(missing_ok=True)

            if target_state is not None:
                atomic(STATE, target_state)
                _prune_departed_usage(target_state, reset_snapshots=True)
            _sync_hosted_xray_symlink(backup_ver)
            has_bak, next_bak_ver = _inspect_xray_binary(prev_path)
            return {
                "rolled_back": True,
                "previous_version": cur_ver,
                "current_version": backup_ver,
                "has_backup": bool(has_bak),
                "backup_version": next_bak_ver if has_bak else "",
                "status": status() if target_state is not None else None,
            }
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


def install_binary():
    arch = {"x86_64": "64", "aarch64": "arm64-v8a"}.get(platform.machine())
    if not arch:
        raise ValueError("当前仅支持 x86_64 和 ARM64 主机")
    release = json.loads(fetch("https://api.github.com/repos/XTLS/Xray-core/releases/latest"))
    name = "Xray-linux-" + arch + ".zip"
    urls = {a["name"]: a["browser_download_url"] for a in release["assets"]}
    archive = fetch(urls[name])
    digest = fetch(urls[name + ".dgst"]).decode()
    expected = re.search(r"(?i)SHA2?-?256\s*[:=]\s*([a-f0-9\s]{64,})", digest)
    actual = hashlib.sha256(archive).hexdigest()
    # Releases use one digest per line, with both OpenSSL and sha256sum formats.
    hashes = re.findall(r"(?i)\b[a-f0-9]{64}\b", digest)
    if actual not in [h.lower() for h in hashes]:
        if not expected or re.sub(r"\s", "", expected[1]).lower() != actual:
            raise RuntimeError("Xray 下载校验失败")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        binary = z.read("xray")
    path = Path(XRAY)
    candidate = path.with_suffix(".new")
    candidate.write_bytes(binary)
    candidate.chmod(0o755)
    command([str(candidate), "version"])
    candidate.replace(path)
    return release["tag_name"]


def provision(request):
    release_info = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            release_info[k] = v.strip('"')
    supported = (release_info.get("ID") == "debian" and
                 int(release_info.get("VERSION_ID", "0").split(".")[0]) >= 12)
    supported |= (release_info.get("ID") == "ubuntu" and
                  float(release_info.get("VERSION_ID", "0")) >= 22.04)
    if not supported:
        raise ValueError("一键部署支持 Debian 12/13 和 Ubuntu 22.04 及更新版本")
    if STATE.exists():
        return status()
    wanted_port = int(request.get("port", 443))
    with socket.socket() as sock:
        sock.bind(("0.0.0.0", wanted_port))
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    for args in (["apt-get", "update", "-qq"],
                 ["apt-get", "install", "-y", "-qq", "ca-certificates", "curl"]):
        p = subprocess.run(args, capture_output=True, text=True, env=env, timeout=300)
        if p.returncode:
            raise RuntimeError((p.stderr or p.stdout)[-1500:])
    version = install_binary()
    try:
        pwd.getpwnam("vps-xray")
    except KeyError:
        command(["useradd", "--system", "--no-create-home", "--shell",
                 "/usr/sbin/nologin", "vps-xray"])
    ROOT.mkdir(mode=0o750, exist_ok=True)
    ROOT.chmod(0o750)
    os.chown(ROOT, 0, pwd.getpwnam("vps-xray").pw_gid)
    unit = """[Unit]
Description=VPS Control - Xray REALITY
After=network-online.target
Wants=network-online.target
[Service]
User=vps-xray
Group=vps-xray
ExecStart=/usr/local/bin/xray run -config /etc/vps-control/xray.json
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
LimitNOFILE=65536
MemoryMax=384M
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/vps-xray.service").write_text(unit)
    command(["systemctl", "daemon-reload"])
    keys = {}
    for line in command([XRAY, "x25519"]).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            keys[k.lower().replace(" ", "")] = v.strip()
    s = {
        "schema": 1, "name": request.get("name", "VPS"),
        "endpoint": endpoint(request["endpoint"]), "port": wanted_port,
        "sni": request.get("sni", "www.microsoft.com"),
        "private_key": keys["privatekey"],
        "public_key": keys.get("password(publickey)") or keys.get("password") or keys.get("publickey"),
        "short_id": secrets.token_hex(8), "version": version,
        "monitor_enabled": True,
        "users": [{"name": "我的设备", "id": str(uuid.uuid4()), "enabled": True,
                   "note": "", "monitor": True, "created_at": int(time.time())}],
    }
    check_tls(s["sni"])
    result = apply(s)
    command(["systemctl", "enable", SERVICE])
    return result


# ---------------------------------------------------------------------------
# 4. System diagnostics, TLS probe, network tuning & log sanitization
# ---------------------------------------------------------------------------
def check_tls(host):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_connection((host, 443), timeout=12) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as conn:
            return {"tls": conn.version(), "alpn": conn.selected_alpn_protocol()}


NETWORK_TUNING_SYSCTL = (
    ("net.core.default_qdisc", "fq"),
    ("net.ipv4.tcp_congestion_control", "bbr"),
    ("net.core.rmem_max", "16777216"),
    ("net.core.wmem_max", "16777216"),
    ("net.core.rmem_default", "262144"),
    ("net.core.wmem_default", "262144"),
    ("net.ipv4.tcp_rmem", "4096 262144 16777216"),
    ("net.ipv4.tcp_wmem", "4096 262144 16777216"),
    ("net.core.netdev_max_backlog", "4096"),
    ("net.ipv4.tcp_slow_start_after_idle", "0"),
    ("net.ipv4.tcp_mtu_probing", "1"),
    ("net.ipv4.tcp_notsent_lowat", "131072"),
    ("net.ipv4.tcp_fastopen", "3"),
    ("net.ipv4.tcp_max_syn_backlog", "4096"),
    ("net.ipv4.tcp_fin_timeout", "15"),
    ("net.ipv4.tcp_keepalive_time", "120"),
    ("net.ipv4.tcp_keepalive_intvl", "15"),
    ("net.ipv4.tcp_keepalive_probes", "5"),
    ("net.ipv4.tcp_tw_reuse", "1"),
    ("net.ipv4.tcp_ecn", "0"),
    ("vm.swappiness", "10"),
)


def _sysctl_proc_path(key):
    return Path("/proc/sys") / key.replace(".", "/")


def _default_net_ifaces():
    ifaces = []
    for flag in ("-4", "-6"):
        p = subprocess.run(["ip", flag, "route", "show", "default"], capture_output=True, text=True)
        if p.returncode != 0 or not p.stdout.strip():
            continue
        for line in p.stdout.splitlines():
            parts = line.split()
            if "dev" in parts and parts.index("dev") + 1 < len(parts):
                dev = parts[parts.index("dev") + 1]
                if dev not in ifaces:
                    ifaces.append(dev)
    return ifaces


def _default_net_iface():
    ifaces = _default_net_ifaces()
    return ifaces[0] if ifaces else ""


ROUTE_TUNING_UNIT = Path("/etc/systemd/system/vps-route-tuning.service")
ROUTE_TUNING_CONTENT = """[Unit]
Description=VPS Control - FQ queue and dual-stack route initcwnd tuning
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for fam in -4 -6; do route=$(ip $fam route show default 2>/dev/null | head -n 1); if [ -n "$route" ]; then dev=$(printf "%s\\n" "$route" | awk "{for(i=1;i<=NF;i++) if(\\$i==\\"dev\\") {print \\$(i+1); exit}}"); if [ -n "$dev" ]; then tc qdisc replace dev "$dev" root fq limit 20000 flow_limit 1000 initial_quantum 15140 2>/dev/null || true; fi; ip $fam route replace $route initcwnd 20 initrwnd 20 2>/dev/null || true; fi; done'

[Install]
WantedBy=multi-user.target
"""


def _apply_route_initcwnd():
    for flag in ("-4", "-6"):
        p = subprocess.run(["ip", flag, "route", "show", "default"], capture_output=True, text=True)
        if p.returncode != 0 or not p.stdout.strip():
            continue
        parts = p.stdout.splitlines()[0].split()
        cleaned = []
        i = 0
        while i < len(parts):
            if parts[i] in ("initcwnd", "initrwnd") and i + 1 < len(parts):
                i += 2
                continue
            cleaned.append(parts[i])
            i += 1
        if cleaned:
            subprocess.run(["ip", flag, "route", "replace", *cleaned, "initcwnd", "20", "initrwnd", "20"],
                           capture_output=True, text=True)


def network_settings():
    return {
        "congestion_control": Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip(),
        "available": Path("/proc/sys/net/ipv4/tcp_available_congestion_control").read_text().strip(),
        "qdisc": Path("/proc/sys/net/core/default_qdisc").read_text().strip(),
        "can_revert": (ROOT / "network-before.json").exists(),
    }


def tune_network(revert=False):
    saved = ROOT / "network-before.json"
    config = Path("/etc/sysctl.d/99-vps-control-bbr.conf")
    module = Path("/etc/modules-load.d/vps-control-bbr.conf")
    if revert:
        if not saved.exists():
            raise ValueError("没有本面板保存的网络原配置")
        before = json.loads(saved.read_text())
        for key, value in before.get("sysctl", {}).items():
            if _sysctl_proc_path(key).exists():
                subprocess.run(["sysctl", "-w", f"{key}={value}"], capture_output=True, text=True)
        command(["sysctl", "-w", "net.ipv4.tcp_congestion_control=" + before["congestion_control"]])
        config.unlink(missing_ok=True)
        module.unlink(missing_ok=True)
        if before.get("route_tuning_installed") and ROUTE_TUNING_UNIT.is_file():
            subprocess.run(["systemctl", "disable", "--now", "vps-route-tuning.service"], capture_output=True, text=True)
            ROUTE_TUNING_UNIT.unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True)
        for iface in _default_net_ifaces():
            if before.get("qdisc"):
                subprocess.run(["tc", "qdisc", "replace", "dev", iface, "root", before["qdisc"]], capture_output=True, text=True)
        saved.unlink()
    else:
        before = network_settings()
        if before["congestion_control"] == "bbr" and before.get("qdisc") == "fq" and config.is_file() and ROUTE_TUNING_UNIT.is_file():
            return before
        command(["modprobe", "tcp_bbr"])
        if "bbr" not in network_settings()["available"].split():
            raise RuntimeError("当前内核无法启用 BBR，未替换内核或修改网络参数")
        prev_sysctl = {}
        for key, _ in NETWORK_TUNING_SYSCTL:
            p = _sysctl_proc_path(key)
            if p.exists():
                prev_sysctl[key] = " ".join(p.read_text().split())
        route_tuning_preexisting = ROUTE_TUNING_UNIT.is_file()
        if not saved.exists():
            atomic(saved, {
                "congestion_control": before["congestion_control"],
                "qdisc": before.get("qdisc", "fq_codel"),
                "sysctl": prev_sysctl,
                "route_tuning_installed": not route_tuning_preexisting,
            })
        lines = []
        for key, value in NETWORK_TUNING_SYSCTL:
            if _sysctl_proc_path(key).exists():
                command(["sysctl", "-w", f"{key}={value}"])
                lines.append(f"{key} = {value}")
        config.write_text("\n".join(lines) + "\n")
        module.write_text("tcp_bbr\n")
        for iface in _default_net_ifaces():
            subprocess.run(
                ["tc", "qdisc", "replace", "dev", iface, "root", "fq",
                 "limit", "20000", "flow_limit", "1000", "initial_quantum", "15140"],
                capture_output=True, text=True,
            )
        _apply_route_initcwnd()
        if not route_tuning_preexisting and ROUTE_TUNING_UNIT.parent.is_dir():
            ROUTE_TUNING_UNIT.write_text(ROUTE_TUNING_CONTENT)
            ROUTE_TUNING_UNIT.chmod(0o644)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True)
            subprocess.run(["systemctl", "enable", "vps-route-tuning.service"], capture_output=True, text=True)
    # Passive TCP sockets inherit the listener's congestion control at creation.
    command(["systemctl", "restart", SERVICE])
    command(["systemctl", "is-active", SERVICE])
    return network_settings()


def _cert_summary_from_file(cert_path, source=None):
    p = Path(cert_path)
    if not p.exists():
        return None
    try:
        out = command(["openssl", "x509", "-in", str(p), "-noout", "-enddate"], timeout=5)
        raw = out.split("=", 1)[1].strip()
        expiry = dt.datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
        days_left = round((expiry - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400, 1)
        res = {"not_after_utc": expiry.isoformat(), "days_left": days_left}
        if source:
            res["source"] = source
        return res
    except Exception:
        return None


def _detect_site_nginx_conf(conf_dir="/etc/nginx/conf.d"):
    root = Path(conf_dir) if isinstance(conf_dir, str) else conf_dir
    if not root.is_dir():
        return None
    best = None
    for p in sorted(root.glob("*.conf")):
        if p.is_symlink() or not p.is_file():
            continue
        if p.name in ("vault.conf", "vault-acme.conf") or p.name.startswith("apps-"):
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "127.0.0.1:8080" in txt:
            if p.name == "vps-site.conf":
                return p
            if best is None:
                best = p
    return best


def _detect_stream_nginx_conf(stream_dir="/etc/nginx/streams-enabled"):
    root = Path(stream_dir) if isinstance(stream_dir, str) else stream_dir
    if not root.is_dir():
        return None
    best = None
    for p in sorted(root.glob("*.conf")):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "ssl_preread" in txt or "127.0.0.1:9443" in txt:
            if p.name == "vps-stream.conf":
                return p
            if best is None:
                best = p
    return best


def _detect_primary_domain():
    site_json = Path("/var/lib/vps-web/site.json")
    if site_json.is_file() and not site_json.is_symlink():
        try:
            cfg = json.loads(site_json.read_text(encoding="utf-8"))
            dom = str(cfg.get("domain") or "").strip().lower().rstrip(".")
            if dom and _VAULT_DOMAIN_RE.fullmatch(dom):
                return dom
        except (OSError, ValueError):
            pass
    site_conf = _detect_site_nginx_conf()
    if site_conf is not None:
        try:
            txt = site_conf.read_text(encoding="utf-8", errors="replace")
            cm = re.search(r"\bssl_certificate\s+/etc/letsencrypt/live/([^/;\s]+)/fullchain\.pem\s*;", txt)
            if cm:
                cand = cm.group(1).strip().lower().rstrip(".")
                if _VAULT_DOMAIN_RE.fullmatch(cand):
                    return cand
            sm = re.search(r"\bserver_name\s+([^;]+);", txt)
            if sm:
                for tok in sm.group(1).split():
                    cand = tok.strip().lower().rstrip(".")
                    if _VAULT_DOMAIN_RE.fullmatch(cand):
                        return cand
        except OSError:
            pass
    unit = Path("/etc/systemd/system/vps-web.service")
    if unit.is_file():
        try:
            for line in unit.read_text(encoding="utf-8", errors="replace").splitlines():
                if "VPS_CONTROL_ORIGIN=" in line:
                    raw = line.split("VPS_CONTROL_ORIGIN=", 1)[1].strip().strip("\"'")
                    host = (urllib.parse.urlsplit(raw).hostname or "").strip().lower().rstrip(".")
                    if host and _VAULT_DOMAIN_RE.fullmatch(host):
                        return host
        except OSError:
            pass
    if STATE.is_file():
        try:
            ep = str(json.loads(STATE.read_text(encoding="utf-8")).get("endpoint") or "").strip().lower().rstrip(".")
            for pfx in ("node.", "node-"):
                if ep.startswith(pfx):
                    cand = ep[len(pfx):]
                    if _VAULT_DOMAIN_RE.fullmatch(cand):
                        return cand
        except (OSError, ValueError):
            pass
    return ""


def _detect_site_cert_file():
    if CERT_FILE is not None:
        return Path(CERT_FILE)
    dom = _detect_primary_domain()
    if dom:
        cand = Path("/etc/letsencrypt/live") / dom / "fullchain.pem"
        if cand.exists():
            return cand
    live_root = Path("/etc/letsencrypt/live")
    if live_root.is_dir():
        for entry in sorted(live_root.iterdir()):
            if entry.is_dir() and not entry.is_symlink():
                fullchain = entry / "fullchain.pem"
                if fullchain.exists():
                    return fullchain
    return None


def cert_summary():
    cert_path = _detect_site_cert_file()
    return _cert_summary_from_file(cert_path) if cert_path is not None else None


INFRA_COMPOSE_FILE = Path("/opt/infra/docker-compose.yml")
INFRA_CADDYFILE = Path("/opt/infra/caddy/Caddyfile")
INFRA_VAULT_NGINX_CONF = Path("/etc/nginx/conf.d/vault.conf")
INFRA_VAULT_ACME_CONF = Path("/etc/nginx/conf.d/vault-acme.conf")
INFRA_REQUIRED_CONTAINERS = ("infra-vaultwarden",)
_VAULT_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def parse_infra_compose(compose_path=None):
    path = Path(compose_path) if compose_path is not None else INFRA_COMPOSE_FILE
    if not path.is_file():
        return {"present": False, "mode": None, "containers": ()}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"present": False, "mode": None, "containers": ()}
    names = []
    in_services = False
    svc_indent = None
    cur_svc = None
    cur_has_cname = False
    for raw_line in text.splitlines():
        cleaned = raw_line.split("#", 1)[0].rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.lstrip(" ")
        if indent == 0:
            if cur_svc and not cur_has_cname:
                fallback = f"infra-{cur_svc}"
                if fallback not in names:
                    names.append(fallback)
                cur_svc = None
            if re.fullmatch(r"services\s*:", stripped):
                in_services = True
                continue
            if in_services:
                in_services = False
            continue
        if in_services:
            if svc_indent is None:
                svc_indent = indent
            if indent == svc_indent:
                if cur_svc and not cur_has_cname:
                    fallback = f"infra-{cur_svc}"
                    if fallback not in names:
                        names.append(fallback)
                m_svc = re.fullmatch(r"([A-Za-z0-9._-]+)\s*:", stripped)
                cur_svc = m_svc.group(1) if m_svc else None
                cur_has_cname = False
                continue
        m = re.match(r"^container_name\s*:\s*[\"']?([A-Za-z0-9._-]+)[\"']?$", stripped)
        if m:
            cname = m.group(1)
            cur_has_cname = True
            if cname not in names:
                names.append(cname)
    if cur_svc and not cur_has_cname:
        fallback = f"infra-{cur_svc}"
        if fallback not in names:
            names.append(fallback)
    has_caddy = any("caddy" in n.lower() for n in names) or bool(
        re.search(r"(?m)^\s{2}caddy\s*:", text)
    )
    has_vaultwarden = has_caddy or any("vaultwarden" in n.lower() for n in names) or bool(
        re.search(r"(?m)^\s{2}vaultwarden\s*:", text)
    )
    if not names:
        names = ["infra-caddy", "infra-vaultwarden"] if has_caddy else ["infra-vaultwarden"]
        has_vaultwarden = True
    mode = "caddy" if has_caddy else "nginx"
    return {"present": True, "mode": mode, "containers": tuple(names), "has_vaultwarden": has_vaultwarden}


def _detect_vault_domain():
    for ng_conf in (INFRA_VAULT_NGINX_CONF, INFRA_VAULT_ACME_CONF):
        if ng_conf.is_file():
            try:
                text = ng_conf.read_text(encoding="utf-8", errors="replace")
                m = re.search(r"\bserver_name\s+([^;]+);", text)
                if m:
                    for token in m.group(1).split():
                        cand = token.strip().lower().rstrip(".")
                        if _VAULT_DOMAIN_RE.fullmatch(cand):
                            return cand
            except OSError:
                pass
    if INFRA_CADDYFILE.is_file():
        try:
            for raw_line in INFRA_CADDYFILE.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line or line.startswith(("{", "}", "import ")):
                    continue
                token = line.split()[0].rstrip("{").strip().lower()
                for prefix in ("https://", "http://"):
                    if token.startswith(prefix):
                        token = token[len(prefix):]
                token = token.split(":", 1)[0].rstrip(",")
                if _VAULT_DOMAIN_RE.fullmatch(token):
                    return token
        except OSError:
            pass
    primary = _detect_primary_domain()
    return f"vault.{primary}" if primary else ""


def _local_tls_cert_summary(host_sni, port=18443):
    if not host_sni or not _VAULT_DOMAIN_RE.fullmatch(host_sni.lower()):
        return None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host_sni) as ssock:
                cert = ssock.getpeercert()
                raw_after = cert.get("notAfter") if isinstance(cert, dict) else None
                if not raw_after:
                    return None
                expiry = dt.datetime.strptime(raw_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                days_left = round((expiry - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400, 1)
                return {"not_after_utc": expiry.isoformat(), "days_left": days_left, "source": "caddy"}
    except Exception:
        return None


def _vault_cert_summary(vault_domain, mode="nginx", active=False):
    if not vault_domain or not _VAULT_DOMAIN_RE.fullmatch(vault_domain.lower()):
        return None
    le_cert = Path("/etc/letsencrypt/live") / vault_domain / "fullchain.pem"
    if mode == "caddy":
        if active:
            from_caddy = _local_tls_cert_summary(vault_domain, 18443)
            if from_caddy is not None:
                return from_caddy
        return _cert_summary_from_file(le_cert, source="certbot")
    return _cert_summary_from_file(le_cert, source="certbot")


def inspect_infra_containers(required=None):
    parsed = parse_infra_compose()
    compose_present = parsed["present"]
    mode = parsed["mode"]
    target_names = tuple(required) if required is not None else parsed["containers"]
    docker_active = subprocess.run(
        ["systemctl", "is-active", "docker"], capture_output=True, text=True, timeout=8
    ).returncode == 0
    containers = []
    if compose_present and docker_active:
        for name in target_names:
            try:
                proc = subprocess.run(
                    ["docker", "inspect", "--format",
                     "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                     name],
                    capture_output=True, text=True, timeout=6,
                )
            except (OSError, subprocess.SubprocessError):
                containers.append({"name": name, "state": "error", "health": "none", "ok": False})
                continue
            if proc.returncode != 0:
                containers.append({"name": name, "state": "missing", "health": "none", "ok": False})
                continue
            parts = (proc.stdout.strip() or "unknown|none").split("|", 1)
            c_state = parts[0].strip() or "unknown"
            c_health = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "none"
            ok = (c_state == "running" and c_health != "unhealthy")
            containers.append({"name": name, "state": c_state, "health": c_health, "ok": ok})
    containers_ok = bool(containers) and all(c["ok"] for c in containers)
    return {
        "compose_present": compose_present,
        "mode": mode,
        "has_vaultwarden": bool(parsed.get("has_vaultwarden", False)),
        "docker_active": docker_active,
        "containers": containers,
        "containers_ok": containers_ok,
        "active": bool(compose_present and docker_active and containers_ok),
    }


def _extract_nginx_conf_domain(conf_path):
    p = Path(conf_path)
    if not p.is_file() or p.is_symlink():
        return None
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r"\bserver_name\s+([^;]+);", text)
    if m:
        for token in m.group(1).split():
            cand = token.strip().lower().rstrip(".")
            if _VAULT_DOMAIN_RE.fullmatch(cand):
                return cand
    cm = re.search(r"\bssl_certificate\s+/etc/letsencrypt/live/([^/;\s]+)/fullchain\.pem\s*;", text)
    if cm:
        cand = cm.group(1).strip().lower().rstrip(".")
        if _VAULT_DOMAIN_RE.fullmatch(cand):
            return cand
    return None


def _discover_infra_domains(mode="nginx", active=False, conf_dir=None, has_vaultwarden=None):
    conf_root = Path(conf_dir) if conf_dir is not None else Path("/etc/nginx/conf.d")
    if has_vaultwarden is None:
        parsed_cmp = parse_infra_compose()
        has_vaultwarden = bool(
            parsed_cmp.get("has_vaultwarden")
            or (conf_root / "vault.conf").is_file()
            or (conf_root / "vault-acme.conf").is_file()
            or (not parsed_cmp.get("present"))
        )
    domains = []
    seen = set()
    if has_vaultwarden:
        vault_domain = _detect_vault_domain()
        if vault_domain:
            domains.append({
                "name": "vault",
                "domain": vault_domain,
                "cert": _vault_cert_summary(vault_domain, mode=mode, active=active),
            })
            seen.add(vault_domain)
    if conf_root.is_dir():
        for app_conf in sorted(conf_root.glob("apps-*.conf")):
            if not app_conf.is_file() or app_conf.is_symlink():
                continue
            dom = _extract_nginx_conf_domain(app_conf)
            if not dom or dom in seen:
                continue
            seen.add(dom)
            app_label = app_conf.stem.removeprefix("apps-") or dom.split(".", 1)[0]
            le_cert = Path("/etc/letsencrypt/live") / dom / "fullchain.pem"
            domains.append({
                "name": app_label,
                "domain": dom,
                "cert": _cert_summary_from_file(le_cert, source="certbot"),
            })
    return domains


def _discover_infra_subdomains(conf_dir=None, base_domain=None, has_vaultwarden=None):
    conf_root = Path(conf_dir) if conf_dir is not None else Path("/etc/nginx/conf.d")
    if has_vaultwarden is None:
        parsed_cmp = parse_infra_compose()
        has_vaultwarden = bool(
            parsed_cmp.get("has_vaultwarden")
            or (conf_root / "vault.conf").is_file()
            or (conf_root / "vault-acme.conf").is_file()
            or (not parsed_cmp.get("present"))
        )
    subs = ["vault"] if has_vaultwarden else []
    base = (base_domain or "").strip().lower().rstrip(".")
    if not base and STATE.is_file():
        try:
            ep = str(json.loads(STATE.read_text(encoding="utf-8")).get("endpoint") or "").strip().lower().rstrip(".")
            if ep.startswith("node."):
                base = ep.removeprefix("node.")
            elif ep.startswith("node-"):
                base = ep.removeprefix("node-")
        except (OSError, ValueError, TypeError):
            base = ""
    if not base and has_vaultwarden:
        vdom = _detect_vault_domain()
        if vdom and "." in vdom:
            base = vdom.split(".", 1)[1].strip().lower()
    if conf_root.is_dir():
        for app_conf in sorted(conf_root.glob("apps-*.conf")):
            if not app_conf.is_file() or app_conf.is_symlink():
                continue
            dom = _extract_nginx_conf_domain(app_conf)
            if dom and "." in dom:
                if base and dom.endswith("." + base):
                    sub = dom[: -(len(base) + 1)].strip().lower()
                else:
                    sub = dom.split(".", 1)[0].strip().lower()
                if sub and sub not in ("@", "node", "v6") and sub not in subs:
                    subs.append(sub)
    return subs


def infra_summary():
    if not INFRA_COMPOSE_FILE.is_file():
        return None
    info = inspect_infra_containers()
    backup_timer = subprocess.run(
        ["systemctl", "is-active", "infra-backup.timer"], capture_output=True, text=True, timeout=8
    ).returncode == 0
    certbot_timer = subprocess.run(
        ["systemctl", "is-active", "certbot.timer"], capture_output=True, text=True, timeout=8
    ).returncode == 0
    has_vw = bool(info.get("has_vaultwarden", False))
    domains = _discover_infra_domains(mode=info["mode"], active=info["active"], has_vaultwarden=has_vw)
    vault_entry = next((d for d in domains if d.get("name") == "vault"), None)
    vault_domain = vault_entry["domain"] if vault_entry else None
    vault_cert = vault_entry["cert"] if vault_entry else None
    return {
        "present": True,
        "mode": info["mode"],
        "has_vaultwarden": has_vw,
        "active": info["active"],
        "docker_active": info["docker_active"],
        "containers_ok": info["containers_ok"],
        "containers": info["containers"],
        "backup_timer_active": backup_timer,
        "certbot_timer_active": certbot_timer,
        "vault_domain": vault_domain,
        "vault_cert": vault_cert,
        "domains": domains,
    }


_LOG_SECRET_RE = re.compile(
    r'(?i)(["\']?)\b('
    r'password|passphrase|secret|secretKey|private_key|privateKey|publicKey|public_key|'
    r'shortId|short_id|token|auth_token|subscription_token|authorization|cookie'
    r')\b\1\s*([:=])\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;"\'&}\]]+)'
)
_LOG_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}")
_LOG_BARE_IPV6_RE = re.compile(r"(?<![A-Za-z0-9_./:-])(?:(tcp|udp):)?([0-9a-fA-F]*:[0-9a-fA-F:]+)(?![A-Za-z0-9_./:-])")
_LOG_BARE_B64_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=_-])")
_LOG_BARE_URLSAFE_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_./:-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_./:-])")
_LOG_LEVEL_ERROR_RE = re.compile(r"(?i)\b(error|err|fatal|panic|crit|failed)\b")
_LOG_LEVEL_WARN_RE = re.compile(r"(?i)\b(warn|warning|error|err|fatal|panic|crit|failed)\b")


def _redact_bare_ipv6_match(match):
    proto, cand = match.group(1), match.group(2)
    if cand.count(":") < 2:
        return match.group(0)
    is_v6 = False
    try:
        ipaddress.IPv6Address(cand)
        is_v6 = True
    except ValueError:
        ip_part, _, port_part = cand.rpartition(":")
        if port_part.isdigit() and 1 <= int(port_part) <= 65535 and ip_part.count(":") >= 2:
            try:
                ipaddress.IPv6Address(ip_part)
                is_v6 = True
            except ValueError:
                is_v6 = False
    if not is_v6:
        return match.group(0)
    return "<TARGET>" if proto else "<IPv6>"


def _redact_bare_b64_key_match(match):
    tok = match.group(1)
    try:
        if len(base64.b64decode(tok.encode("ascii"), validate=True)) == 32:
            return "<REDACTED>"
    except (ValueError, UnicodeEncodeError):
        pass
    return tok


def _redact_log_line(line):
    red = re.sub(r"\[[0-9a-fA-F]*:[0-9a-fA-F:]+\](?::\d+)?", "<IPv6>", line)
    red = _LOG_BARE_IPV6_RE.sub(_redact_bare_ipv6_match, red)
    red = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "<IP>", red)
    red = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<UUID>", red)
    red = re.sub(r"(?:tcp|udp):[A-Za-z0-9._-]+:\d+", "<TARGET>", red)
    red = _LOG_BEARER_RE.sub("Bearer <REDACTED>", red)
    red = _LOG_SECRET_RE.sub(r"\1\2\1\3<REDACTED>", red)
    red = _LOG_BARE_B64_KEY_RE.sub(_redact_bare_b64_key_match, red)
    red = _LOG_BARE_URLSAFE_TOKEN_RE.sub("<REDACTED>", red)
    return red


def sanitized_logs(lines=50):
    if type(lines) is not int:
        raise ValueError("日志行数必须是整数")
    n_lines = max(20, min(200, lines))
    raw = command(["journalctl", "-u", SERVICE, "-n", str(n_lines), "--no-pager", "--output=short-iso"])
    return "\n".join(_redact_log_line(line) for line in raw.splitlines())


def filter_sanitized_logs(*, lines=50, level="all", keyword=""):
    """Fetch bounded redacted journalctl logs and filter strictly in Python memory (zero shell injection)."""
    if lines is None:
        n_lines = 50
    elif type(lines) is not int:
        raise ValueError("日志行数必须是 20 到 200 的整数")
    else:
        n_lines = max(20, min(200, lines))
    lvl = str(level if level is not None else "all").strip().lower() or "all"
    if lvl not in ("all", "warn", "error"):
        raise ValueError("日志级别仅支持 all、warn 或 error")
    if keyword is None:
        kw = ""
    elif not isinstance(keyword, str):
        raise ValueError("筛选关键词必须是文本")
    else:
        kw = re.sub(r"[\x00-\x1f\x7f]+", " ", keyword).strip()[:64]

    redacted_text = sanitized_logs(lines=n_lines)
    all_lines = redacted_text.splitlines() if redacted_text else []
    kw_low = kw.lower()
    matched = []
    for line in all_lines:
        if lvl == "error" and not _LOG_LEVEL_ERROR_RE.search(line):
            continue
        if lvl == "warn" and not _LOG_LEVEL_WARN_RE.search(line):
            continue
        if kw_low and kw_low not in line.lower():
            continue
        matched.append(line)
    return {
        "logs": "\n".join(matched),
        "total_lines": len(all_lines),
        "matched_lines": len(matched),
        "lines": n_lines,
        "level": lvl,
        "keyword": kw,
    }


# ---------------------------------------------------------------------------
# 5. Node status snapshot
# ---------------------------------------------------------------------------
def user_limits_state(u, usage_rec, now_ts):
    quota_gb = float(u.get("quota_gb", 0) or 0)
    total_bytes = int(usage_rec.get("uplink", 0)) + int(usage_rec.get("downlink", 0))
    quota_exceeded = quota_gb > 0 and total_bytes >= int(quota_gb * (1024 ** 3))
    expires_at = u.get("expires_at")
    expired = expires_at is not None and now_ts >= int(expires_at)
    return quota_gb, expires_at, quota_exceeded, expired


def status(*, persist_usage=True):
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k, v = line.split(":", 1)
        mem[k] = int(v.strip().split()[0]) * 1024
    disk = shutil.disk_usage("/")
    active = subprocess.run(["systemctl", "is-active", SERVICE], capture_output=True, text=True)
    uptime_seconds = 0
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (ValueError, OSError):
        pass
    data = {
        "installed": STATE.exists(), "active": active.returncode == 0,
        "os": platform.freedesktop_os_release().get("PRETTY_NAME"),
        "uptime_seconds": uptime_seconds,
        "memory_total": mem["MemTotal"],
        "memory_used": mem["MemTotal"] - mem["MemAvailable"],
        "disk_total": disk.total, "disk_used": disk.used,
        "load": os.getloadavg()[0],
        "network": network_settings(),
    }
    cert = cert_summary()
    if cert:
        data["cert"] = cert
    data["infra"] = infra_summary()
    has_xray_bak, xray_bak_ver = _inspect_xray_binary(_xray_prev_path())
    data["xray_backup"] = {
        "has_backup": bool(has_xray_bak),
        "backup_version": xray_bak_ver if has_xray_bak else None,
    }
    if STATE.exists():
        enforce_restarted = False
        with _state_lock():
            _STATE_LOCK_LOCAL.enforce_restarted = False
            s = json.loads(STATE.read_text())
            usage_data = load_usage()
            usage_map = collect_usage(s, persist=persist_usage, data=usage_data)
            enforce_restarted = bool(getattr(_STATE_LOCK_LOCAL, "enforce_restarted", False))
            _STATE_LOCK_LOCAL.enforce_restarted = False
            online_map = {uid: rec.get("online", 0) for uid, rec in usage_map.items()}
            usage_summary, per_user_recent = build_usage_summary(s, usage_data, online_map)
        if enforce_restarted:
            data["hot_reloaded"] = False
        now_ts = int(time.time())
        s.pop("private_key")
        raw_outbound_routing = s.pop("outbound_routing", None)
        s.update(public_node_addresses())
        s["monitor_enabled"] = bool(s.get("monitor_enabled"))
        s["auto_enforce_limits"] = bool(s.get("auto_enforce_limits"))
        s["monthly_auto_reset"] = bool(s.get("monthly_auto_reset"))
        s["monthly_reset_day"] = int(s.get("monthly_reset_day", 1) or 1)
        s["outbound_routing"] = sanitize_outbound_routing(raw_outbound_routing)
        for user in s["users"]:
            user["has_subscription"] = bool(user.pop("subscription_token", None))
            user["note"] = user.get("note", "")
            user["monitor"] = bool(user.get("monitor", True))
            usage_rec = dict(usage_map.get(user["id"], {"uplink": 0, "downlink": 0, "last_seen": None, "online": 0}))
            usage_rec.update(per_user_recent.get(user["id"], {"today_total": 0, "last_24h_total": 0, "last_7d_total": 0}))
            user["usage"] = usage_rec
            quota_gb, expires_at, quota_exceeded, expired = user_limits_state(user, usage_rec, now_ts)
            user["quota_gb"] = quota_gb
            user["expires_at"] = expires_at
            user["quota_exceeded"] = quota_exceeded
            user["expired"] = expired
            user["max_online_ips"] = int(user.get("max_online_ips", 0) or 0)
            user["enforced_suspended"] = bool(user.get("enforced_suspended"))
            user["enforced_reason"] = user.get("enforced_reason") or ""
        data["node"] = s
        usage_summary["sample_ok"] = bool(s["monitor_enabled"]) and all(
            usage_map[u["id"]]["sample_ok"] for u in s["users"] if _is_user_active_in_xray(u) and u["monitor"])
        data["usage_summary"] = usage_summary
    return data


# ---------------------------------------------------------------------------
# 6. Action dispatcher (`run`)
# ---------------------------------------------------------------------------
def public_address(value):
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (addr.is_global and not addr.is_multicast and not getattr(addr, "ipv4_mapped", None)
            and not getattr(addr, "scope_id", None)):
        return addr
    return None


def public_node_addresses():
    """Discover each address family independently. Never reuse an address from a backup."""
    addresses = {4: set(), 6: set()}
    unavailable = {"public_ipv4": "", "public_ipv6": ""}
    if not shutil.which("ip"):
        return unavailable
    try:
        result = subprocess.run(["ip", "-j", "addr", "show", "up", "scope", "global"],
                                capture_output=True, text=True, timeout=3, check=True)
        for link in json.loads(result.stdout):
            for row in link.get("addr_info", []):
                if row.get("preferred_life_time") == 0:
                    continue
                if any(row.get(k) or k in row.get("flags", []) for k in
                       ("temporary", "deprecated", "tentative", "dadfailed", "secondary")):
                    continue
                addr = public_address(row.get("local"))
                if addr:
                    addresses[addr.version].add(str(addr))
    except (OSError, subprocess.SubprocessError, ValueError):
        return unavailable
    return {f"public_ipv{version}": ips.pop() if len(ips) == 1 else "" for version, ips in addresses.items()}


def public_ipv6():
    return public_node_addresses()["public_ipv6"]


def _evaluate_user_enforcement(s, u, usage_users, now_ts):
    """Apply auto_enforce_limits state onto one user dict before persisting/hot-reloading."""
    if not u.get("enabled") or not s.get("auto_enforce_limits"):
        u.pop("enforced_suspended", None)
        u.pop("enforced_reason", None)
        return
    rec = (usage_users or {}).get(u["id"], {})
    _, _, quota_exceeded, expired = user_limits_state(u, rec, now_ts)
    reason = "expired" if expired else ("quota" if quota_exceeded else None)
    if reason is not None:
        u["enforced_suspended"] = True
        u["enforced_reason"] = reason
    else:
        u.pop("enforced_suspended", None)
        u.pop("enforced_reason", None)


def _check_expected_user(s, request):
    if "expected_user" in request:
        actual = next((u for u in s["users"] if u["id"] == request["user_id"]), None)
        if actual != request["expected_user"]:
            raise ValueError("配置已变化，请刷新后重试")


def run(request):
    if os.geteuid() != 0:
        raise PermissionError("部署和管理需要 root SSH 账号")
    operation = request["action"]
    if operation == "website_presence":
        unit = subprocess.run(["systemctl", "show", "vps-web.service", "-p", "LoadState", "--value"],
                              capture_output=True, text=True, timeout=8)
        load = unit.stdout.strip()
        files = [Path("/opt/vps-control/hosted.py"), Path("/var/lib/vps-web/admin.json")]
        if load == "loaded" and all(path.is_file() for path in files):
            return {"presence": "installed"}
        website_paths = (
            Path("/opt/vps-control"), Path("/var/lib/vps-web"), Path("/var/www/vps-acme"),
            Path("/etc/systemd/system/vps-web.service"), Path("/etc/sudoers.d/vps-control-web"),
            Path("/usr/local/sbin/vps-control-helper"), Path("/etc/nginx/conf.d/vps-site.conf"),
            Path("/etc/nginx/conf.d/vault.conf"), Path("/etc/nginx/conf.d/vault-acme.conf"),
            Path("/etc/nginx/streams-enabled/vps-stream.conf"), Path("/etc/vps-control/listener.json"),
            Path("/etc/vps-control/staged-website.json"),
            Path("/etc/systemd/system/nginx.service.d/50-vps-recovery.conf"),
        )
        conf_d = Path("/etc/nginx/conf.d")
        has_app_confs = conf_d.is_dir() and any(p.exists() or p.is_symlink() for p in conf_d.glob("apps-*.conf"))
        has_detected_nginx = (_detect_site_nginx_conf() is not None) or (_detect_stream_nginx_conf() is not None)
        if load == "not-found" and not has_app_confs and not has_detected_nginx and not any(p.exists() or p.is_symlink() for p in website_paths):
            return {"presence": "absent"}
        return {"presence": "unknown"}
    if operation == "inspect_retirement":
        active = subprocess.run(["systemctl", "is-active", "nginx", "vps-web", SERVICE],
                                capture_output=True, text=True)
        web_data = Path("/var/lib/vps-web")
        hosts_file = web_data / "hosts.json"
        local_subscription = False
        if hosts_file.is_file() and STATE.is_file():
            hosts = json.loads(hosts_file.read_text())["hosts"]
            source = web_data / "subscription-host.json"
            if source.is_file():
                selected = json.loads(source.read_text())["host_id"]
                local_subscription = any(h.get("local") and h["id"] == selected for h in hosts)
            else:
                local_subscription = any(h.get("local") for h in hosts)
        state = json.loads(STATE.read_text()) if STATE.is_file() else {}
        ipv6 = public_ipv6()
        if ipv6 and (request.get("preview_aaaa") or (state.get("ipv6_endpoint") and request.get("verify_ipv6"))):
            v6_sni = _detect_primary_domain()
            if not v6_sni:
                raise RuntimeError("未能解析站点主域名，无法执行 IPv6 HTTPS 登录页复验")
            connection = http.client.HTTPSConnection(v6_sni, timeout=10)
            connection._create_connection = lambda _, *args: socket.create_connection((ipv6, 443), *args)
            try:
                connection.request("GET", "/panel/login")
                if connection.getresponse().status != 200:
                    raise RuntimeError("目标机 IPv6 HTTPS 登录页复验未通过")
            finally:
                connection.close()
        unit = Path("/etc/systemd/system/vps-route-tuning.service")
        tuning = subprocess.run(["systemctl", "is-active", "vps-route-tuning.service"],
                                capture_output=True, text=True, timeout=8)
        infra_info = inspect_infra_containers()
        infra_active = infra_info["active"]
        hardening_services = {
            "nftables": subprocess.run(["systemctl", "is-active", "nftables"], capture_output=True, text=True, timeout=8).returncode == 0,
            "fail2ban": subprocess.run(["systemctl", "is-active", "fail2ban"], capture_output=True, text=True, timeout=8).returncode == 0,
            "unattended_upgrades": subprocess.run(["systemctl", "is-active", "unattended-upgrades"], capture_output=True, text=True, timeout=8).returncode == 0,
            "gai_conf": Path("/etc/gai.conf").is_file() and "precedence ::ffff:0:0/96" in Path("/etc/gai.conf").read_text(errors="replace"),
        }
        records = []
        if hosts_file.is_file():
            for host in json.loads(hosts_file.read_text())["hosts"]:
                records.append({k: host.get(k) for k in ("id", "host", "local", "managed_identity", "revocation")})
        _node_ep = str(state.get("endpoint") or "").strip().lower().rstrip(".")
        _base_dom = (
            _node_ep.removeprefix("node.")
            if _node_ep.startswith("node.")
            else (_node_ep.removeprefix("node-") if _node_ep.startswith("node-") else "")
        )
        return {"services_active": active.stdout.splitlines() == ["active"] * 3,
                "local_subscription": local_subscription, "node_endpoint": state.get("endpoint"),
                "ipv6_endpoint": state.get("ipv6_endpoint") or "", "public_ipv6": ipv6,
                "route_tuning_active": tuning.returncode == 0,
                "route_tuning_sha256": hashlib.sha256(unit.read_bytes()).hexdigest() if unit.is_file() else "",
                "infra_active": infra_active,
                "infra_mode": infra_info["mode"],
                "infra_containers_ok": infra_info["containers_ok"],
                "infra_containers": infra_info["containers"],
                "infra_subdomains": _discover_infra_subdomains(base_domain=_base_dom or None, has_vaultwarden=infra_info.get("has_vaultwarden", False)) if infra_info["compose_present"] else [],
                "infra_domains": [d["domain"] for d in _discover_infra_domains(mode=infra_info["mode"], active=infra_active, has_vaultwarden=infra_info.get("has_vaultwarden", False))] if infra_info["compose_present"] else [],
                "hardening_services": hardening_services,
                "panel_records": records}
    if operation == "inspect_migration":
        active = subprocess.run(["systemctl", "is-active", SERVICE], capture_output=True, text=True)
        return {"installed": STATE.exists(), "active": active.returncode == 0,
                "os": platform.freedesktop_os_release().get("PRETTY_NAME"),
                "free_bytes": shutil.disk_usage("/").free, "public_ipv6": public_ipv6()}
    if operation == "status":
        return status()
    if operation == "status_readonly":
        return status(persist_usage=False)
    if operation == "install":
        return provision(request)
    if not STATE.exists():
        raise ValueError("请先部署节点")
    if operation == "backup":
        with _state_lock():
            s = json.loads(STATE.read_text())
            if s.get("monitor_enabled"):
                try:
                    collect_usage(s, persist=True, enforce=False)
                except Exception:
                    pass
            exported = copy.deepcopy(s)
            if USAGE_FILE.exists():
                usage_snap = load_usage()
                usage_snap["last_snapshot"] = {}
                exported["usage"] = usage_snap
            return exported
    if operation == "collect_usage":
        with _state_lock():
            s = json.loads(STATE.read_text())
            collect_usage(s, persist=True)
        return {"collected_at": int(time.time())}
    if operation == "subscription_config":
        s = json.loads(STATE.read_text())
        token = request.get("token", "")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            raise ValueError("订阅不存在或已停用")
        u = next((u for u in s["users"] if u["enabled"] and
                  hmac.compare_digest(u.get("subscription_token", ""), token)), None)
        if u is None:
            raise ValueError("订阅不存在或已停用")
        usage_map = collect_usage(s, persist=False)
        usage_data = load_usage()
        _, per_user_recent = build_usage_summary(s, usage_data, {})
        usage_rec = dict(usage_map.get(u["id"], {"uplink": 0, "downlink": 0, "last_seen": None, "online": 0}))
        usage_rec.update(per_user_recent.get(u["id"], {"today_total": 0, "last_24h_total": 0, "last_7d_total": 0}))
        s.pop("private_key")
        s.pop("outbound_routing", None)
        s.update(public_node_addresses())
        s["monitor_enabled"] = bool(s.get("monitor_enabled"))
        user_out = {k: v for k, v in u.items() if k != "subscription_token"}
        user_out["note"] = user_out.get("note", "")
        user_out["quota_gb"] = user_out.get("quota_gb", 0)
        user_out["expires_at"] = user_out.get("expires_at")
        user_out["enforced_suspended"] = bool(u.get("enforced_suspended"))
        user_out["enforced_reason"] = u.get("enforced_reason") or ""
        user_out["usage"] = usage_rec
        s["users"] = [user_out]
        return s
    if operation == "tls":
        s = json.loads(STATE.read_text())
        return check_tls(s["sni"])
    if operation == "logs":
        return filter_sanitized_logs(
            lines=request.get("lines", 50),
            level=request.get("level", "all"),
            keyword=request.get("keyword", ""),
        )
    if operation == "online_ips":
        s = json.loads(STATE.read_text())
        return online_ips_snapshot(s, request.get("user_id") or None)
    if operation == "xray_version_info":
        return xray_version_info(check_latest=bool(request.get("check_latest")))
    if operation == "upgrade_xray":
        return upgrade_xray(request.get("version"))
    if operation == "rollback_xray":
        return rollback_xray()
    if operation in ("optimize", "revert_network"):
        return tune_network(operation == "revert_network")

    with _state_lock():
        s = json.loads(STATE.read_text())
        _check_expected_user(s, request)
        if operation in ("subscription", "subscription_reset"):
            u = next((u for u in s["users"] if u["id"] == request["user_id"] and u["enabled"]), None)
            if u is None:
                raise ValueError("用户不存在或已停用")
            if operation == "subscription_reset" or not u.get("subscription_token"):
                u["subscription_token"] = secrets.token_urlsafe(32)
                atomic(STATE, validate(s))
            return {"token": u["subscription_token"]}
        if operation == 'set_subscription_token':
            user = next((u for u in s['users'] if u['id'] == request['user_id']), None)
            if user is None:
                raise ValueError('用户不存在')
            user['subscription_token'] = request['token']
            atomic(STATE, validate(s))
            return {'updated': True}
        if operation == "reset_usage":
            enforce_res = None
            reset_usage_data(s, request.get("user_id") or None)
            if s.get("auto_enforce_limits"):
                enforce_res = reconcile_user_enforcement(s, load_usage(), int(time.time()), persist=True)
            res = status()
            if isinstance(res, dict) and enforce_res and enforce_res.get("changed") and enforce_res.get("hot_reloaded") is not None:
                res["hot_reloaded"] = enforce_res["hot_reloaded"]
            return res
        if operation == "set_monitoring":
            enabled = request.get("enabled")
            if type(enabled) is not bool:
                raise ValueError("监测开关格式错误")
            s["monitor_enabled"] = enabled
            return apply(s)
        if operation == "set_outbound_routing":
            raw_cfg = request.get("outbound_routing") if "outbound_routing" in request else request
            s["outbound_routing"] = validate_outbound_routing(raw_cfg, existing=s.get("outbound_routing"))
            return apply(s)
        if operation == "set_automation_policy":
            prev_enforce = bool(s.get("auto_enforce_limits"))
            prev_monthly = bool(s.get("monthly_auto_reset"))
            if "auto_enforce_limits" in request:
                val = request["auto_enforce_limits"]
                if type(val) is not bool:
                    raise ValueError("配额自动停用开关格式错误")
                s["auto_enforce_limits"] = val
            if "monthly_auto_reset" in request:
                val = request["monthly_auto_reset"]
                if type(val) is not bool:
                    raise ValueError("按月自动重置开关格式错误")
                s["monthly_auto_reset"] = val
            if "monthly_reset_day" in request:
                val = request["monthly_reset_day"]
                if type(val) is not int or not 1 <= val <= 31:
                    raise ValueError("月度重置日应为 1 到 31 的整数")
                s["monthly_reset_day"] = val
            validate(s)
            now_ts = int(time.time())
            # When enabling monthly_auto_reset mid-cycle (today >= reset_day), anchor the current cycle
            # so enabling the toggle does not unexpectedly wipe the current month's usage immediately.
            if not prev_monthly and bool(s.get("monthly_auto_reset")):
                now_dt = cst_dt(now_ts)
                reset_day = _clamp_monthly_reset_day(now_dt.year, now_dt.month, s.get("monthly_reset_day", 1))
                if now_dt.day >= reset_day:
                    cycle_key = now_dt.strftime("%Y-%m")
                    usage_anchor = load_usage()
                    if usage_anchor.get("last_auto_reset_cycle") != cycle_key:
                        usage_anchor["last_auto_reset_cycle"] = cycle_key
                        save_usage(usage_anchor)
            to_add = []
            to_remove = []
            if prev_enforce and not s["auto_enforce_limits"]:
                for u in s["users"]:
                    if u.get("enforced_suspended"):
                        u.pop("enforced_suspended", None)
                        u.pop("enforced_reason", None)
                        if u.get("enabled"):
                            to_add.append(u)
            elif s["auto_enforce_limits"]:
                usage_data = load_usage()
                for u in s["users"]:
                    if not u.get("enabled"):
                        continue
                    rec = (usage_data.get("users") or {}).get(u["id"], {})
                    _, _, quota_exceeded, expired = user_limits_state(u, rec, now_ts)
                    reason = "expired" if expired else ("quota" if quota_exceeded else None)
                    if reason is not None:
                        if not u.get("enforced_suspended"):
                            u["enforced_suspended"] = True
                            u["enforced_reason"] = reason
                            to_remove.append(u)
                        elif u.get("enforced_reason") != reason:
                            u["enforced_reason"] = reason
                    elif u.get("enforced_suspended"):
                        u.pop("enforced_suspended", None)
                        u.pop("enforced_reason", None)
                        to_add.append(u)
            if to_add or to_remove:
                return apply_user_delta(s, added_users=to_add, removed_users=to_remove)
            atomic(STATE, s)
            return status()
        if operation == 'import_subscription_user':
            user = copy.deepcopy(request['user'])
            # Strip transient enforcement state from source host; re-evaluate on target policy.
            user.pop('enforced_suspended', None)
            user.pop('enforced_reason', None)
            if any(u['id'] == user['id'] or u.get('subscription_token') == user.get('subscription_token') for u in s['users']):
                raise ValueError('目标已有同一用户或订阅令牌，拒绝覆盖')
            _evaluate_user_enforcement(s, user, (load_usage().get("users") or {}), int(time.time()))
            s['users'].append(user)
            added = [user] if _is_user_active_in_xray(user) else []
            return apply_user_delta(s, added_users=added, removed_users=[])
        elif operation == "add_user":
            quota_gb = request.get("quota_gb", 0)
            expires_at = request.get("expires_at")
            max_online_ips = request.get("max_online_ips", 0)
            if max_online_ips is None:
                max_online_ips = 0
            if type(max_online_ips) is not int or not 0 <= max_online_ips <= 20:
                raise ValueError("在线 IP 提醒上限应为 0 到 20 的整数")
            now_ts = int(time.time())
            new_user = {
                "name": text(request["name"], "用户名称", 40),
                "id": str(uuid.uuid4()),
                "enabled": True,
                "note": text(request.get("note", ""), "用户备注", 80, allow_empty=True),
                "monitor": bool(request.get("monitor", True)),
                "quota_gb": float(quota_gb or 0),
                "expires_at": int(expires_at) if expires_at is not None else None,
                "max_online_ips": max_online_ips,
                "subscription_token": secrets.token_urlsafe(32),
                "created_at": now_ts,
            }
            _evaluate_user_enforcement(s, new_user, {}, now_ts)
            s["users"].append(new_user)
            added = [new_user] if _is_user_active_in_xray(new_user) else []
            if not added:
                atomic(STATE, validate(s))
                res = status()
                if isinstance(res, dict) and res.get("hot_reloaded") is not False:
                    res["hot_reloaded"] = True
                return res
            return apply_user_delta(s, added_users=added, removed_users=[])
        elif operation == "update_user":
            u = next((u for u in s["users"] if u["id"] == request["user_id"]), None)
            if u is None:
                raise ValueError("用户不存在")
            u["name"] = text(request["name"], "用户名称", 40)
            if "note" in request:
                u["note"] = text(request["note"], "用户备注", 80, allow_empty=True)
            if "quota_gb" in request:
                u["quota_gb"] = float(request["quota_gb"] or 0)
            if "expires_at" in request:
                u["expires_at"] = int(request["expires_at"]) if request["expires_at"] is not None else None
            if "max_online_ips" in request:
                max_ips = request["max_online_ips"]
                if max_ips is None:
                    max_ips = 0
                if type(max_ips) is not int or not 0 <= max_ips <= 20:
                    raise ValueError("在线 IP 提醒上限应为 0 到 20 的整数")
                u["max_online_ips"] = max_ips
            prev_monitor = bool(u.get("monitor", True))
            if "monitor" in request:
                if type(request["monitor"]) is not bool:
                    raise ValueError("用户监测开关格式错误")
                u["monitor"] = request["monitor"]
            validate(s)
            # Reconcile enforcement immediately when quota/expiry updates lift or trigger suspension.
            added_users = []
            removed_users = []
            if u.get("enabled"):
                usage_rec = (load_usage().get("users") or {}).get(u["id"], {})
                _, _, quota_exceeded, expired = user_limits_state(u, usage_rec, int(time.time()))
                reason = "expired" if expired else ("quota" if quota_exceeded else None)
                if u.get("enforced_suspended"):
                    if not s.get("auto_enforce_limits") or reason is None:
                        u.pop("enforced_suspended", None)
                        u.pop("enforced_reason", None)
                        added_users.append(u)
                    elif u.get("enforced_reason") != reason:
                        u["enforced_reason"] = reason
                elif s.get("auto_enforce_limits") and reason is not None:
                    u["enforced_suspended"] = True
                    u["enforced_reason"] = reason
                    removed_users.append(u)
            # Changing monitor level while monitoring is active requires full apply() to sync policy level.
            if s.get("monitor_enabled") and prev_monitor != bool(u.get("monitor", True)):
                return apply(s)
            if added_users or removed_users:
                return apply_user_delta(s, added_users=added_users, removed_users=removed_users)
            atomic(STATE, s)
            return status()
        elif operation in {"delete_user", "rollback_subscription_import"}:
            imported = request["user"] if operation == "rollback_subscription_import" else None
            user_id = imported["id"] if imported is not None else request["user_id"]
            idx = next((i for i, u in enumerate(s["users"]) if u["id"] == user_id), None)
            if idx is None:
                # A cross-host retry may reach a target that already completed deletion.
                return status()
            if imported is not None:
                expected = copy.deepcopy(s)
                clean_imported = copy.deepcopy(imported)
                clean_imported.pop("enforced_suspended", None)
                clean_imported.pop("enforced_reason", None)
                expected["users"][idx] = clean_imported
                actual_cmp = {k: v for k, v in s["users"][idx].items() if k not in ("enforced_suspended", "enforced_reason")}
                expected_cmp = {k: v for k, v in validate(expected)["users"][idx].items() if k not in ("enforced_suspended", "enforced_reason")}
                if actual_cmp != expected_cmp:
                    raise ValueError("目标配置已变化，未删除")
            if len(s["users"]) <= 1:
                raise ValueError("至少保留一位用户")
            remaining_enabled = sum(1 for i, u in enumerate(s["users"]) if i != idx and u["enabled"])
            if remaining_enabled == 0:
                raise ValueError("至少保留一位已启用用户，以免断连锁定自己")
            removed = s["users"].pop(idx)
            removed_active = [removed] if _is_user_active_in_xray(removed) else []
            return apply_user_delta(s, added_users=[], removed_users=removed_active)
        elif operation == "toggle_user":
            u = next((u for u in s["users"] if u["id"] == request["user_id"]), None)
            if u is None:
                raise ValueError("用户不存在")
            was_active = _is_user_active_in_xray(u)
            u["enabled"] = not u["enabled"]
            _evaluate_user_enforcement(s, u, (load_usage().get("users") or {}), int(time.time()))
            now_active = _is_user_active_in_xray(u)
            if was_active and not now_active:
                return apply_user_delta(s, added_users=[], removed_users=[u])
            if not was_active and now_active:
                return apply_user_delta(s, added_users=[u], removed_users=[])
            atomic(STATE, validate(s))
            res = status()
            if isinstance(res, dict) and res.get("hot_reloaded") is not False:
                res["hot_reloaded"] = True
            return res
        elif operation == 'set_user_enabled':
            if type(request.get('enabled')) is not bool:
                raise ValueError('用户状态格式错误')
            u = next((u for u in s['users'] if u['id'] == request['user_id']), None)
            if u is None:
                raise ValueError('用户不存在')
            was_active = _is_user_active_in_xray(u)
            u['enabled'] = request['enabled']
            _evaluate_user_enforcement(s, u, (load_usage().get("users") or {}), int(time.time()))
            now_active = _is_user_active_in_xray(u)
            if was_active and not now_active:
                return apply_user_delta(s, added_users=[], removed_users=[u])
            if not was_active and now_active:
                return apply_user_delta(s, added_users=[u], removed_users=[])
            atomic(STATE, validate(s))
            res = status()
            if isinstance(res, dict) and res.get("hot_reloaded") is not False:
                res["hot_reloaded"] = True
            return res
        elif operation == "configure":
            if "name" in request:
                s["name"] = request["name"]
            for key in ("endpoint", "port", "sni"):
                s[key] = request[key]
            if "ipv6_endpoint" in request:
                raw_v6 = request.get("ipv6_endpoint")
                if raw_v6 is None or (isinstance(raw_v6, str) and not raw_v6.strip()):
                    s.pop("ipv6_endpoint", None)
                else:
                    s["ipv6_endpoint"] = raw_v6
            check_tls(endpoint(s["sni"]))
        elif operation == "restore":
            installed_version = s["version"]
            raw_backup = copy.deepcopy(request["backup"])
            if not isinstance(raw_backup, dict):
                raise ValueError("备份格式错误")
            usage_raw = raw_backup.pop("usage", None)
            s = raw_backup
            s["version"] = installed_version
            s["endpoint"] = endpoint(request["endpoint"])
            validate(s)
            restored_usage = sanitize_usage_snapshot(usage_raw, [u["id"] for u in s["users"]]) if usage_raw is not None else None
            check_tls(s["sni"])
            result = apply(s)
            if restored_usage is not None:
                save_usage(restored_usage)
                return status()
            return result
        elif operation == "restart":
            pass
        else:
            raise ValueError("不支持的操作")
        return apply(s)
