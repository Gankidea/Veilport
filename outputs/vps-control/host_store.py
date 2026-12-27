"""Host inventory storage, validation, provider text parsing, SSH key/fingerprint management, and remote execution.

Layer 1 module: depends only on Python standard library, remote, and runtime_env.
Receives the runtime context (`ctx`, typically `app`) explicitly for testability and zero circular imports.
"""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import socket
import stat
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import remote
import runtime_env

COUNTRY_NAMES = {
    "AU": "澳大利亚", "CA": "加拿大", "CN": "中国", "DE": "德国", "FI": "芬兰",
    "FR": "法国", "GB": "英国", "HK": "中国香港", "JP": "日本", "KR": "韩国",
    "NL": "荷兰", "SG": "新加坡", "TW": "中国台湾", "US": "美国",
}
CITY_NAMES = {
    "amsterdam": "阿姆斯特丹", "frankfurt": "法兰克福", "frankfurt am main": "法兰克福",
    "london": "伦敦", "los angeles": "洛杉矶", "new york": "纽约", "osaka": "大阪",
    "paris": "巴黎", "phoenix": "凤凰城", "san jose": "圣何塞", "seattle": "西雅图",
    "seoul": "首尔", "singapore": "新加坡", "taipei": "台北", "tokyo": "东京",
}


class SSHPasswordUnavailable(ValueError):
    """The SSH server did not offer password or keyboard-interactive authentication."""


def load_hosts(ctx):
    path = ctx.DATA / "hosts.json"
    if path.is_symlink() or ctx.DATA.is_symlink():
        raise ValueError("主机清单路径异常")
    value = json.loads(path.read_text()) if path.exists() else {"hosts": []}
    for host in value["hosts"]:
        managed = ctx.managed_key_path(host)
        if managed:
            host["managed_identity"] = True
            host["identity"] = str(managed)
    return value


def save_hosts(ctx, value):
    runtime_env.atomic_write_json(ctx.DATA / "hosts.json", value, mode=0o600, indent=2)


def ssh_address(value):
    address = remote.endpoint(value)
    if runtime_env.is_hosted_mode():
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise ValueError("公网面板请填写目标的公网 IP；本地面板支持域名") from None
        if not ip.is_global or ip.is_multicast:
            raise ValueError("公网面板仅允许连接目标的公网 IP")
    return address


def validate_host(h, *, require_identity=True):
    h = {k: h[k] for k in ("name", "host", "port", "user", "identity")}
    h["name"] = remote.text(h["name"], "主机名称")
    h["host"] = ssh_address(h["host"])
    h["user"] = remote.text(h["user"], "SSH 用户", 32)
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*", h["user"]):
        raise ValueError("SSH 用户格式错误")
    h["port"] = int(h["port"])
    if not 1 <= h["port"] <= 65535:
        raise ValueError("SSH 端口应为 1 到 65535")
    if require_identity:
        identity = Path(h["identity"]).expanduser().resolve()
        if not identity.is_file():
            raise ValueError("找不到 SSH 私钥，请填写本机私钥的完整路径")
        h["identity"] = str(identity)
    return h


def extract_host_fingerprint(text):
    if not isinstance(text, str):
        return None
    fingerprints = set(re.findall(r"\bSHA256:[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/])", text))
    return fingerprints.pop() if len(fingerprints) == 1 else None


def detect_host_region(host):
    try:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            addresses = {
                ipaddress.ip_address(row[4][0])
                for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            }
            if len(addresses) != 1:
                return ""
            address = addresses.pop()
        if not address.is_global or address.is_multicast:
            return ""
        url = "https://ipinfo.io/" + urllib.parse.quote(str(address), safe=":") + "/json"
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=4) as response:
            info = json.loads(response.read(16384))
        if ipaddress.ip_address(info["ip"]) != address:
            return ""
        code = info["country"]
        if not re.fullmatch(r"[A-Z]{2}", code):
            return ""
        country = COUNTRY_NAMES.get(code, code)
        city = info.get("city") or info.get("region")
        if not city:
            return country
        city = remote.text(city, "地区", 48)
    except (OSError, KeyError, TypeError, ValueError):
        return ""
    if city.casefold() in {"hong kong", "singapore"} and code in {"HK", "SG"}:
        return country
    localized = CITY_NAMES.get(city.casefold())
    return country + localized if localized and localized != country else country + (" " + city if not localized else "")


def parse_vps_text(raw):
    """Extract host, port, user, password and suggested name from provider emails or SSH strings."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("请先粘贴包含主机信息的文本")
    text = raw.strip()[:8192]
    result = {"name": "", "host": "", "port": 22, "user": "root", "password": "", "detected": []}

    ssh_m = re.search(
        r"\bssh\b[^\n]*?\b([a-z_][a-z0-9_-]*)@(\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9.:-]*)",
        text, re.I,
    )
    if ssh_m:
        result["user"] = ssh_m.group(1)
        result["detected"].append("user")
        cand = ssh_m.group(2).strip("[]")
        if cand:
            result["host"] = cand
    p_flag = re.search(r"(?:^|\s)-p\s*(\d{1,5})\b", text)
    if p_flag and 1 <= int(p_flag.group(1)) <= 65535:
        result["port"] = int(p_flag.group(1))
        result["detected"].append("port")

    if not result["host"]:
        for m in re.finditer(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", text):
            try:
                addr = ipaddress.IPv4Address(m.group(1))
                if not (addr.is_loopback or addr.is_private or addr.is_link_local
                        or addr.is_multicast or addr.is_unspecified or str(addr).startswith("255.")):
                    result["host"] = str(addr)
                    break
            except ValueError:
                pass
    if not result["host"]:
        for match in re.finditer(r"(?:IPv6|公网地址)\s*[:：=]\s*\[?([0-9a-f:]+)", text, re.I):
            try:
                address = ipaddress.IPv6Address(match[1])
            except ValueError:
                continue
            if address.is_global and not address.is_multicast:
                result["host"] = str(address)
                break
    if not result["host"]:
        for m in re.finditer(r"\b([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})\b", text):
            try:
                address = ipaddress.IPv6Address(m.group(1))
            except ValueError:
                continue
            if address.is_global and not address.is_multicast:
                result["host"] = str(address)
                break
    if not result["host"]:
        dom_m = re.search(
            r"(?:主机|地址|域名|Host|Hostname|Server|IP)\s*[:：=]\s*([A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,})",
            text, re.I,
        )
        if dom_m:
            result["host"] = dom_m.group(1)
    if result["host"]:
        result["detected"].append("host")

    if "port" not in result["detected"]:
        port_m = re.search(
            r"(?:SSH\s*端口|SSH\s*Port|连接端口|管理端口|端口|Port)\s*[:：=]?\s*(\d{1,5})\b",
            text, re.I,
        )
        if not port_m and result["host"]:
            port_m = re.search(re.escape(result["host"]) + r":(\d{1,5})\b", text)
        if port_m and 1 <= int(port_m.group(1)) <= 65535:
            result["port"] = int(port_m.group(1))
            result["detected"].append("port")

    if "user" not in result["detected"]:
        user_m = re.search(
            r"(?:SSH\s*用户|系统用户|用户名|账号|User(?:name)?)\s*[:：=]\s*([a-z_][a-z0-9_-]{0,31})",
            text, re.I,
        )
        if user_m:
            result["user"] = user_m.group(1)
            result["detected"].append("user")

    pass_m = re.search(
        r"(?:root\s*密码|SSH\s*密码|初始密码|登录密码|密码|Password|Passwd|Pass)\s*[:：=]\s*([^\s'\"<>]+)",
        text, re.I,
    )
    if pass_m:
        result["password"] = pass_m.group(1).strip()
        result["detected"].append("password")
    fingerprint = extract_host_fingerprint(text)
    if fingerprint:
        result["host_key_fingerprint"] = fingerprint
        result["detected"].append("host_key_fingerprint")
    bandwidths = {
        float(amount) * (1000 if unit.lower() == "gbps" else 1)
        for amount, unit in re.findall(
            r"^\s*(?:公网带宽|端口带宽|带宽|Bandwidth(?: limit)?|Port speed)\s*[:：=]\s*"
            r"(\d{1,6}(?:\.\d{1,3})?)\s*(Mbps|Gbps)\b", text, re.I | re.M
        )
    }
    if len(bandwidths) == 1:
        bandwidth = bandwidths.pop()
        if 0 < bandwidth <= 1_000_000:
            result["bandwidth_mbps"] = bandwidth
            result["detected"].append("bandwidth_mbps")

    hints = []
    for kw, label in [
        ("搬瓦工|bandwagon|bwh", "搬瓦工"), ("vultr", "Vultr"), ("hetzner", "Hetzner"),
        ("digitalocean", "DigitalOcean"), ("linode|akamai", "Linode"), ("dedione", "DediOne"),
        ("racknerd", "RackNerd"), ("los angeles|lax|洛杉矶", "洛杉矶"),
        ("phoenix|凤凰城", "凤凰城"), ("san jose|圣何塞|硅谷", "硅谷"),
        ("hong kong|hkg|香港", "香港"), ("tokyo|tyo|东京|日本", "日本"),
        ("singapore|新加坡", "新加坡"), ("frankfurt|德国|法兰克福", "德国"),
    ]:
        if re.search(kw, text, re.I) and label not in hints:
            hints.append(label)
    if hints:
        result["name"] = " ".join(hints[:3])
        result["detected"].append("name")
    elif result["host"]:
        result["name"] = "VPS " + result["host"]
    return result


def host_by_id(ctx, host_id):
    host = next((h for h in ctx.load_hosts()["hosts"] if h["id"] == host_id), None)
    if host is None:
        raise ValueError("主机不存在")
    return host


def managed_key_path(ctx, host):
    identity = Path(host.get("identity", ""))
    keys = ctx.DATA.resolve() / "keys"
    if re.fullmatch(r"(?:key-[A-Za-z0-9._-]+|mac-grant-[A-Za-z0-9_-]{1,64})", identity.name):
        canonical = keys / identity.name
        moved = identity.parent.parts[-3:] == ('vps-control', '.local', 'keys') and not identity.exists()
        if identity.parent == keys or (moved and canonical.is_file() and not runtime_env.is_hosted_mode()):
            return canonical
    return None


def key_name_for(address):
    """按目标地址生成规律的钥名:key-<地址去符号>,便于寻址;无地址时随机后缀兜底。"""
    s = re.sub(r"[^A-Za-z0-9]+", "-", str(address or "")).strip("-")
    return "key-" + (s or secrets.token_hex(8))


def _key_reserved(ctx, identity):
    # A moved project can still have an old absolute path and a missing key.
    pending = ctx.DATA / ("enrollment-" + identity.name + ".json")
    return (pending.is_symlink() or pending.exists() or
            any(Path(h.get("identity", "")).name.casefold() == identity.name.casefold()
                for h in ctx.load_hosts()["hosts"]))


def generate_host_key(ctx, address=None):
    ctx.DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    keys = ctx.DATA.resolve() / "keys"
    keys.mkdir(exist_ok=True, mode=0o700)
    if keys.resolve() != keys:
        raise ValueError("密钥目录不能是符号链接")
    identity = keys / key_name_for(address)
    pub = identity.with_suffix(".pub")
    if _key_reserved(ctx, identity):
        raise ValueError("密钥已分配或有待确认接入，请先核对主机记录")
    if any(p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1))
           for p in (identity, pub)):
        raise ValueError("密钥文件路径异常")
    if identity.is_file() and pub.is_file():
        return {"identity": str(identity), "public_key": pub.read_text().strip(), "reused": True}
    if identity.exists() or pub.exists():
        raise ValueError("已有密钥不完整，请先核对密钥文件")
    ctx.subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(identity), "-q"], check=True)
    identity.chmod(0o600)
    public = identity.with_suffix(".pub").read_text().strip()
    return {"identity": str(identity), "public_key": public}


def scan_host_fingerprint(ctx, host):
    address = ssh_address(host["host"])
    port = int(host.get("port", 22))
    if not 1 <= port <= 65535:
        raise ValueError("SSH 端口应为 1 到 65535")
    scan = ctx.subprocess.run(
        ["ssh-keyscan", "-T", "8", "-t", "ed25519", "-p", str(port), address],
        capture_output=True, text=True, timeout=15,
    )
    keys = {}
    for line in scan.stdout.splitlines():
        parts = line.split()
        if line.startswith("#") or len(parts) != 3 or parts[1] != "ssh-ed25519":
            continue
        try:
            blob = base64.b64decode(parts[2], validate=True)
        except ValueError:
            continue
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        alias = "vps-ed25519-" + hashlib.sha256(blob).hexdigest()
        keys[alias] = {
            "host": address, "port": port, "fingerprint": "SHA256:" + digest,
            "host_key_alias": alias, "public_key": " ".join(parts[1:]),
        }
    if len(keys) != 1:
        raise ValueError("未取得唯一的 SSH Ed25519 指纹，请检查地址、端口和网络后重试")
    result = next(iter(keys.values()))
    saved = [h for h in ctx.load_hosts()["hosts"] if h["host"] == address and int(h["port"]) == port]
    if any(h.get("host_key_alias") and h["host_key_alias"] != result["host_key_alias"] for h in saved):
        raise ValueError("主机指纹与已保存记录不同，已阻止接入；请核实服务器是否重装或地址是否变化")
    result["previously_trusted"] = any(h.get("host_key_alias") == result["host_key_alias"] for h in saved)
    return result


def verify_host_fingerprint(ctx, host, expected):
    expected = extract_host_fingerprint(expected)
    if not expected:
        raise ValueError("请先获取并确认 SSH 指纹，或粘贴已核对的 Ed25519 SHA256 指纹")
    scanned = ctx.scan_host_fingerprint(host)
    if not hmac.compare_digest(scanned["fingerprint"], expected):
        raise ValueError("SSH 指纹与确认值不一致，未发送密码；请重新获取并核实")
    host["host_key_alias"] = scanned["host_key_alias"]
    known = ctx.DATA / "known_hosts"
    ctx.DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    known.touch(mode=0o600, exist_ok=True)
    pin = host["host_key_alias"] + " " + scanned["public_key"]
    previous = known.read_text().splitlines()
    if any(row.split()[0] == host["host_key_alias"] and row != pin for row in previous if row.split()):
        raise ValueError("面板保存的专用主机指纹记录异常，请先核对")
    if pin not in previous:
        with known.open("a") as stream:
            stream.write("\n" + pin + "\n")


def ssh_host_options(ctx, host):
    options = [
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=none",
        "-o", "UpdateHostKeys=no", "-o", "UserKnownHostsFile=" + str(ctx.DATA / "known_hosts"),
    ]
    if host.get("host_key_alias"):
        options += [
            "-o", "HostKeyAlias=" + host["host_key_alias"],
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "CheckHostIP=no",
        ]
    return options


def prepare_host(ctx, raw):
    has_identity = bool(str(raw.get("identity", "")).strip())
    password = raw.get("password", "")
    if not has_identity and not password:
        raise ValueError("请填写本次 SSH 密码，或填写已有私钥的路径")
    if not has_identity and platform.system() == "Windows":
        raise ValueError("Windows 本地面板请使用已授权的 SSH 私钥；仅公钥的新机可在开通时预置公钥")
    raw = dict(raw)
    raw.setdefault("port", 22)
    raw.setdefault("user", "root")
    supplied_name = str(raw.get("name", "")).strip()
    raw["name"] = supplied_name or ("VPS " + str(raw.get("host", "")).strip())[:80]
    host = validate_host(dict(raw, identity=raw.get("identity", "")), require_identity=has_identity)
    if raw.get("fingerprint_source") == "scan" and raw.get("trust_on_first_use") is not True:
        raise ValueError("请确认首次信任扫描到的 SSH 指纹，再授权接入")
    managed = ctx.managed_key_path(host) if has_identity else None
    if managed and _key_reserved(ctx, managed):
        raise ValueError("密钥已分配或有待确认接入，请先核对主机记录")
    ctx.verify_host_fingerprint(host, raw.get("host_key_fingerprint"))
    host["host_key_trust"] = "first_use" if raw.get("fingerprint_source") == "scan" else "supplied"
    if not has_identity:
        if runtime_env.is_hosted_mode():
            local = next((h for h in ctx.load_hosts()["hosts"] if h.get("local")), None)
            if local is None:
                raise ValueError("找不到公网面板的来源 IP，请从 Mac 本地面板接入")
            source_ip = str(ipaddress.ip_address(local["host"]))
            expires = int(time.time()) + 24 * 3600
            expiry = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(expires))
            host.update(key_source=source_ip, key_expires_at=expires)
        # Password enrollment may roll back its own key, never a pre-existing pair.
        preferred = ctx.DATA.resolve() / "keys" / key_name_for(host["host"])
        occupied = _key_reserved(ctx, preferred) or any(
            p.is_symlink() or p.exists() for p in (preferred, preferred.with_suffix(".pub")))
        generated = ctx.generate_host_key(None if occupied else host["host"])
        if generated.get("reused"):
            raise ValueError("密钥已存在，未安装或更改授权，请重新接入")
        host["identity"] = generated["identity"]
        identity = Path(host["identity"])
        key_text = generated["public_key"]
        if host.get("key_source"):
            key_text = f'restrict,from="{host["key_source"]}",expiry-time="{expiry}" ' + key_text
        pending = ctx.DATA / ("enrollment-" + identity.name + ".json")

        def discard_new_pair():
            identity.with_suffix(".pub").unlink(missing_ok=True)
            identity.unlink(missing_ok=True)

        try:
            runtime_env.atomic_write_json(pending, {"host": host, "state": "authorization_unknown"})
        except (OSError, ValueError):
            discard_new_pair()
            raise
        env = dict(
            os.environ, LC_ALL="C", SSH_ASKPASS=str(ctx.BASE / "askpass.py"),
            SSH_ASKPASS_REQUIRE="force", DISPLAY="none",
            VPS_CONTROL_INITIAL_PASSWORD=password,
        )
        authorize = (
            'test "$(id -u)" = 0 || exit 73; '
            "command -v python3 >/dev/null || exit 74; "
            "umask 077; "
            "test ! -L ~/.ssh && test ! -L ~/.ssh/authorized_keys && "
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            "touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
            "printf '%s\\n' " + shlex.quote(key_text) + " >> ~/.ssh/authorized_keys"
        )
        cmd = [
            "ssh", "-T", "-p", str(host["port"]), "-o", "ConnectTimeout=15",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no",
        ] + ctx.ssh_host_options(host) + [host["user"] + "@" + host["host"], authorize]
        try:
            p = ctx.subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
        except (OSError, ctx.subprocess.SubprocessError) as error:
            raise RuntimeError("接入响应中断，授权状态未确认；专用密钥与核对记录已保留：" + pending.name) from error
        if p.returncode:
            denied = re.search(r": Permission denied \(([^()\r\n]*)\)\.$", p.stderr.strip(), re.M) if p.returncode == 255 else None
            if denied or p.returncode in (73, 74):
                discard_new_pair()
                pending.unlink(missing_ok=True)
                if p.returncode == 73:
                    raise ValueError("已登录 SSH，但自动接入需要 root 系统用户")
                if p.returncode == 74:
                    raise ValueError("已登录 SSH，但目标系统缺少 Python 3")
                methods = set(denied[1].split(","))
                if not methods.intersection({"password", "keyboard-interactive"}):
                    raise SSHPasswordUnavailable("目标 SSH 未提供密码登录。首次接入请在本机面板使用已授权的 SSH 密钥。")
                raise ValueError("目标 SSH 拒绝了密码登录，请核对 SSH 用户和开通时的系统密码。")
            raise RuntimeError("SSH 登录失败；已保留专用密钥及授权核对记录，请检查端口、用户名或密码")
    if ctx.managed_key_path(host):
        host["managed_identity"] = True
    try:
        ctx.ssh_run(host, {"action": "status"})
    except (OSError, RuntimeError, ValueError, ctx.subprocess.SubprocessError):
        if has_identity:
            raise
        try:
            ctx.revoke_managed_key(host, identity)
        except (OSError, RuntimeError, ValueError, ctx.subprocess.SubprocessError) as error:
            raise RuntimeError("接入验证失败，已保留待清理的专用密钥 " + identity.name) from error
        discard_new_pair()
        pending.unlink(missing_ok=True)
        raise RuntimeError("接入验证失败，本次公钥授权已撤销") from None
    if not supplied_name:
        name = ctx.detect_host_region(host["host"]) or host["name"]
        bandwidth = raw.get("bandwidth_mbps")
        if type(bandwidth) in (float, int) and 0 < bandwidth <= 1_000_000:
            name += f" {bandwidth:g} Mbps"
        host["name"] = remote.text(name[:80], "主机名称")
    return host


SSH_MUX_PERSIST_SECONDS = 60
# macOS sun_path is 104 bytes (103 usable + NUL) and OpenSSH appends a 17-byte
# random suffix (".XXXXXXXXXXXXXXXX") during atomic ControlMaster bind -> <= 86.
SSH_MUX_MAX_PATH_BYTES = 80
_SSH_MUX_LOCK = threading.Lock()
_SSH_MUX_INFLIGHT: dict[str, int] = {}


def ssh_mux_enabled() -> bool:
    """Return True when OpenSSH ControlMaster connection multiplexing is enabled."""
    if platform.system() == "Windows" or not hasattr(os, "getuid"):
        return False
    raw = str(os.environ.get("VPS_CONTROL_SSH_MUX", "1")).strip().lower()
    return raw not in ("0", "false", "no", "off")


def _ensure_private_mux_dir(directory: Path) -> Path | None:
    try:
        try:
            st = os.lstat(directory)
            if not stat.S_ISDIR(st.st_mode):
                return None
        except FileNotFoundError:
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = os.lstat(directory)
            if not stat.S_ISDIR(st.st_mode):
                return None
        if st.st_uid != os.getuid():
            return None
        if st.st_mode & 0o077:
            os.chmod(directory, 0o700)
        return directory
    except OSError:
        return None


def ssh_mux_dir() -> Path | None:
    """Return a 0700 user-owned non-symlink directory for SSH control sockets."""
    if not ssh_mux_enabled():
        return None
    uid = os.getuid()
    primary = Path(tempfile.gettempdir()) / f"vpsctl-mux-{uid}"
    # Keep Unix domain socket path well below the 104-byte macOS/Linux sun_path limit.
    if len(str(primary / ("m-" + "0" * 16 + ".sock")).encode("utf-8")) >= SSH_MUX_MAX_PATH_BYTES:
        primary = Path("/tmp") / f"vcm-{uid}"
    return _ensure_private_mux_dir(primary)


def _identity_fingerprint(identity) -> str:
    if not identity:
        return "0:0"
    try:
        st = os.stat(str(identity))
        return f"{st.st_ino}:{st.st_mtime_ns}"
    except OSError:
        return "0:0"


def ssh_mux_socket_path(host, *, data_dir=None) -> Path | None:
    """Compute a deterministic short-hashed ControlPath isolated by data_dir and identity file."""
    if not isinstance(host, dict) or host.get("local") or not ssh_mux_enabled():
        return None
    if not host.get("host") or not host.get("user"):
        return None
    mux_dir = ssh_mux_dir()
    if mux_dir is None:
        return None
    identity = str(host.get("identity") or "")
    key_material = "|".join([
        str(data_dir or ""),
        str(host.get("host") or ""),
        str(int(host.get("port", 22) or 22)),
        str(host.get("user") or ""),
        identity,
        _identity_fingerprint(identity),
        str(host.get("host_key_alias") or ""),
    ])
    digest = hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:16]
    sock = mux_dir / f"m-{digest}.sock"
    if len(str(sock).encode("utf-8")) >= SSH_MUX_MAX_PATH_BYTES:
        fallback_dir = _ensure_private_mux_dir(Path("/tmp") / f"vcm-{os.getuid()}")
        if fallback_dir is None:
            return None
        sock = fallback_dir / f"m-{digest[:12]}.sock"
    try:
        st = os.lstat(sock)
        if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
            return None
    except FileNotFoundError:
        pass
    except OSError:
        return None
    return sock


def ssh_mux_options(host, *, data_dir=None) -> list[str]:
    sock = ssh_mux_socket_path(host, data_dir=data_dir)
    if sock is None:
        return []
    return [
        "-o", "ControlMaster=auto",
        "-o", f"ControlPersist={SSH_MUX_PERSIST_SECONDS}",
        "-o", f"ControlPath={sock}",
    ]


def disable_ssh_mux_in_command(cmd) -> list[str]:
    """Prepend ControlMaster=no / ControlPath=none so one-off auth/revoke commands bypass mux."""
    out = list(cmd)
    if out and out[0] == "ssh":
        out[1:1] = ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
    return out


@contextmanager
def _track_ssh_mux(sock: Path | None):
    if sock is None:
        yield
        return
    key = str(sock)
    with _SSH_MUX_LOCK:
        _SSH_MUX_INFLIGHT[key] = _SSH_MUX_INFLIGHT.get(key, 0) + 1
    try:
        yield
    finally:
        with _SSH_MUX_LOCK:
            rem = _SSH_MUX_INFLIGHT.get(key, 1) - 1
            if rem <= 0:
                _SSH_MUX_INFLIGHT.pop(key, None)
            else:
                _SSH_MUX_INFLIGHT[key] = rem


def close_ssh_mux(ctx, host, *, force: bool = True, data_dir=None) -> bool:
    """Cleanly shut down and remove any OpenSSH ControlMaster socket for this host.

    When `force=False`, skips teardown while other concurrent requests are actively using the same socket.
    """
    resolved_data = data_dir if data_dir is not None else getattr(ctx, "DATA", None)
    sock = ssh_mux_socket_path(host, data_dir=resolved_data)
    if sock is None:
        return False
    if not force:
        with _SSH_MUX_LOCK:
            if _SSH_MUX_INFLIGHT.get(str(sock), 0) > 0:
                return False
    closed = False
    try:
        st = os.lstat(sock)
        if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
            return False
        exists = True
    except FileNotFoundError:
        exists = False
    except OSError:
        return False
    if exists:
        try:
            target = f"{host['user']}@{host['host']}"
            ctx.subprocess.run(
                ["ssh", "-O", "exit", "-S", str(sock), target],
                capture_output=True, text=True, timeout=5,
            )
            closed = True
        except (OSError, KeyError, AttributeError, ctx.subprocess.SubprocessError):
            pass
        try:
            st_after = os.lstat(sock)
            if not stat.S_ISLNK(st_after.st_mode) and not stat.S_ISDIR(st_after.st_mode):
                sock.unlink(missing_ok=True)
                closed = True
        except OSError:
            pass
    return closed


def ssh_command(ctx, host):
    return [
        "ssh", "-T", "-i", host["identity"], "-p", str(host["port"]),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15",
        "-o", "ServerAliveInterval=15",
    ] + ssh_mux_options(host, data_dir=getattr(ctx, "DATA", None)) + ctx.ssh_host_options(host) + [host["user"] + "@" + host["host"]]


def local_private_keys(ctx):
    """本机可用的管理私钥:面板 .local/keys 与用户 ~/.ssh 的常见私钥。"""
    keys = []
    d = ctx.DATA / "keys"
    if d.is_dir():
        keys += [p.resolve() for p in d.iterdir() if p.is_file() and not p.name.endswith(".pub")]
    ssh = ctx.Path.home() / ".ssh"
    if ssh.is_dir():
        named = ["id_ed25519", "id_ecdsa", "id_rsa", "id_dsa"]
        for name in named:
            p = ssh / name
            if p.is_file():
                keys.append(p)
        keys += [p for p in sorted(ssh.glob("id_*")) if p.is_file() and not p.name.endswith(".pub")]
    seen, ordered = set(), []
    for k in keys:
        if k not in seen:
            seen.add(k)
            ordered.append(k)
    return ordered


def find_working_key(ctx, host):
    """在已确认指纹(已写入 known_hosts)的主机上,逐个本机私钥试连,返回能登入的那把。"""
    if not host.get("host_key_alias"):
        return None
    for key in ctx.local_private_keys():
        try:
            probe_cmd = disable_ssh_mux_in_command(ctx.ssh_command(dict(host, identity=str(key))))
            p = ctx.subprocess.run(
                probe_cmd + ["true"],
                capture_output=True, text=True, timeout=20,
            )
        except (OSError, ctx.subprocess.SubprocessError):
            continue
        if p.returncode == 0:
            return str(key)
    return None


def auto_locate_key(ctx, host, fingerprint):
    """确认指纹(写 known_hosts)后自动寻址本机私钥;找到返回路径,否则 None。"""
    probe_host = dict(host)
    ctx.verify_host_fingerprint(probe_host, fingerprint)
    return ctx.find_working_key(probe_host)


def managed_public_key(ctx, identity):
    public = identity.with_suffix(".pub")
    if identity.is_symlink() or public.is_symlink():
        raise ValueError("密钥文件路径异常，无法自动清理")
    derived = ctx.subprocess.run(
        ["ssh-keygen", "-y", "-P", "", "-f", str(identity)],
        capture_output=True, text=True, check=True, timeout=10,
    ).stdout.split()[:2]
    if len(derived) != 2 or (public.exists() and derived != public.read_text().split()[:2]):
        raise ValueError("私钥与公钥不匹配，无法自动清理")
    return " ".join(derived)


def revoke_managed_key(ctx, host, identity):
    ctx.revoke_public_key(host, managed_public_key(ctx, identity))


def revoke_public_key(ctx, host, public_key):
    fields = public_key.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/=]+", fields[1]):
        raise ValueError("公钥格式错误，无法撤销")
    script = "key = " + repr([field.encode("ascii") for field in fields[:2]]) + "\n" + r'''
import fcntl, hashlib, json, os, shlex, tempfile, time
from pathlib import Path

path = Path.home() / ".ssh" / "authorized_keys"
if not path.is_file() or path.is_symlink():
    raise SystemExit("无法安全修改当前用户的 authorized_keys")
# Match the key type and blob even when authorized_keys has source or expiry options.
def matches(line):
    fields = [field.encode('utf-8', 'surrogateescape') for field in shlex.split(line.decode('utf-8', 'surrogateescape'), comments=True)]
    for i, field in enumerate(fields[:-1]):
        if field.startswith((b'ssh-', b'ecdsa-', b'sk-')):
            return fields[i:i+2] == key
    return False
with (path.parent / ".vps-control.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    lines = path.read_bytes().splitlines(keepends=True)
    kept = [line for line in lines if not matches(line)]
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as updated:
            updated.writelines(kept)
            updated.flush()
            os.fsync(updated.fileno())
        os.replace(temporary, path)
        receipts = path.parent / "vps-control-revocations"
        receipts.mkdir(exist_ok=True, mode=0o700)
        receipt = receipts / (hashlib.sha256(key[1]).hexdigest() + ".json")
        receipt.write_text(json.dumps({"revoked_at": int(time.time()), "removed": len(lines)-len(kept)}))
        receipt.chmod(0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
'''
    result = ctx.subprocess.run(
        disable_ssh_mux_in_command(ctx.ssh_command(host)) + ["python3 -"], input=script,
        text=True, capture_output=True, timeout=30,
    )
    if result.returncode:
        raise RuntimeError("撤销远端 SSH 公钥失败，主机记录和本地密钥已保留：" + result.stderr.strip()[-500:])


def ssh_run(ctx, host, request):
    if host.get("local"):
        p = ctx.subprocess.run(
            ["sudo", "-n", "/usr/local/sbin/vps-control-helper"],
            input=json.dumps(request), text=True, capture_output=True, timeout=420,
        )
        if p.returncode:
            raise RuntimeError((p.stderr or p.stdout or "本机管理执行失败")[-800:])
        reply = json.loads(p.stdout)
        if not reply["ok"]:
            raise RuntimeError(reply["error"])
        return reply["data"]
    cmd = ctx.ssh_command(host) + ["python3 -c 'import base64,sys;exec(base64.b64decode(sys.stdin.buffer.readline()))'"]
    script = (
        (ctx.BASE / "remote.py").read_text()
        + "\nimport base64, json, sys\ntry:\n"
        + "    print(json.dumps({'ok': True, 'data': run(json.loads(sys.stdin.buffer.read()))}))\n"
        + "except Exception as e:\n"
        + "    print(json.dumps({'ok': False, 'error': str(e)}))\n"
    )
    payload = base64.b64encode(script.encode()).decode() + "\n" + json.dumps(request)
    data_dir = getattr(ctx, "DATA", None)
    mux_sock = ssh_mux_socket_path(host, data_dir=data_dir)
    with _track_ssh_mux(mux_sock):
        p = ctx.subprocess.run(cmd, input=payload, text=True, capture_output=True, timeout=420)
    if p.returncode:
        message = (p.stderr or p.stdout or "SSH 执行失败").strip()
        if ("Permission denied" in message
                or "REMOTE HOST IDENTIFICATION HAS CHANGED" in message
                or "ControlSocket" in message
                or "mux_client_" in message):
            close_ssh_mux(ctx, host, force=False, data_dir=data_dir)
        if "REMOTE HOST IDENTIFICATION HAS CHANGED" in message:
            raise RuntimeError("主机指纹变化，已中止连接；重装系统后请在主机管理中重新添加")
        raise RuntimeError(message[-800:])
    reply = json.loads(p.stdout.strip().splitlines()[-1])
    if not reply["ok"]:
        raise RuntimeError(reply["error"])
    return reply["data"]
