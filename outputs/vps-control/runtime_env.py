"""Shared runtime environment helpers, site config, Nginx auto-detection, atomic JSON IO, TTL cache, and static assets.

Layer 0 module: Python standard library only, zero internal imports.
"""
from collections import OrderedDict
import copy
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import urllib.parse

BASE = Path(__file__).resolve().parent
SITE_CONFIG_FILENAME = "site.json"
DEFAULT_SITE_NGINX_CONF = "/etc/nginx/conf.d/vps-site.conf"
DEFAULT_STREAM_NGINX_CONF = "/etc/nginx/streams-enabled/vps-stream.conf"

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_FQDN_SCAN_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)


def is_hosted_mode() -> bool:
    """Return True when running inside the public HTTPS hosted panel process."""
    return bool(os.environ.get("VPS_CONTROL_ORIGIN"))


def normalize_site_domain(raw: str) -> str:
    """Validate and normalize a primary domain name (e.g. 'ops.example.com')."""
    if not isinstance(raw, str):
        raise ValueError("主域名必须是字符串")
    text = raw.strip().lower().rstrip(".")
    if not text or len(text) > 253 or not _DOMAIN_RE.fullmatch(text):
        raise ValueError("主域名格式不合法，例如 example.com")
    return text


def site_config_path(data_dir: Path) -> Path:
    if not isinstance(data_dir, (str, os.PathLike)):
        raise ValueError("站点配置目录路径无效")
    root = Path(data_dir)
    if root.is_symlink():
        raise ValueError("站点配置目录路径异常")
    path = root / SITE_CONFIG_FILENAME
    if path.is_symlink():
        raise ValueError("站点配置文件路径异常")
    return path


def load_site_config(data_dir: Path | None) -> dict | None:
    """Load optional <DATA>/site.json (mode 0o600) storing primary domain & origin."""
    if data_dir is None:
        return None
    try:
        path = site_config_path(data_dir)
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    raw_domain = (raw.get("domain") or "").strip().lower().rstrip(".")
    raw_origin = (raw.get("origin") or "").strip().rstrip("/")
    if not raw_domain and raw_origin:
        parsed = urllib.parse.urlsplit(raw_origin)
        raw_domain = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_domain or not _DOMAIN_RE.fullmatch(raw_domain):
        return None
    origin = raw_origin if raw_origin.startswith("https://") else f"https://{raw_domain}"
    raw_node = (raw.get("node_domain") or "").strip().lower().rstrip(".")
    node_domain = raw_node if (raw_node and _DOMAIN_RE.fullmatch(raw_node)) else f"node.{raw_domain}"
    return {
        "domain": raw_domain,
        "origin": origin,
        "node_domain": node_domain,
        "updated_at": raw.get("updated_at"),
    }


def save_site_config(data_dir: Path, *, domain: str, node_domain: str = "") -> dict:
    """Atomically persist <DATA>/site.json with mode 0o600."""
    clean_domain = normalize_site_domain(domain)
    clean_node = normalize_site_domain(node_domain) if node_domain else f"node.{clean_domain}"
    record = {
        "domain": clean_domain,
        "origin": f"https://{clean_domain}",
        "node_domain": clean_node,
        "updated_at": int(time.time()),
    }
    atomic_write_json(site_config_path(data_dir), record, mode=0o600, indent=2)
    return record


def _load_dnspod_domain_fallback(data_dir: Path | None) -> str:
    """Read domain from optional <DATA>/dnspod.json without importing dnspod (keeps Layer 0 pure)."""
    if data_dir is None or not isinstance(data_dir, (str, os.PathLike)):
        return ""
    path = Path(data_dir) / "dnspod.json"
    if path.is_symlink() or not path.is_file():
        return ""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(raw, dict):
        return ""
    dom = (raw.get("domain") or "").strip().lower().rstrip(".")
    return dom if (dom and _DOMAIN_RE.fullmatch(dom)) else ""


def _resolve_data_dir(data_dir: Path | None) -> Path | None:
    if data_dir is not None and isinstance(data_dir, (str, os.PathLike)):
        return Path(data_dir)
    env_dir = (os.environ.get("VPS_CONTROL_DATA") or "").strip()
    if env_dir:
        return Path(env_dir)
    return None


def hosted_origin(default: str = "", *, data_dir: Path | None = None) -> str:
    """Resolve public origin in order: VPS_CONTROL_ORIGIN -> <DATA>/site.json -> <DATA>/dnspod.json -> default."""
    env_origin = (os.environ.get("VPS_CONTROL_ORIGIN") or "").strip().rstrip("/")
    if env_origin:
        return env_origin
    resolved_dir = _resolve_data_dir(data_dir)
    site_cfg = load_site_config(resolved_dir)
    if site_cfg and site_cfg.get("origin"):
        return site_cfg["origin"]
    dnspod_dom = _load_dnspod_domain_fallback(resolved_dir)
    if dnspod_dom:
        return f"https://{dnspod_dom}"
    return default


def site_domain(default: str = "", *, data_dir: Path | None = None) -> str:
    """Resolve primary site domain: VPS_CONTROL_ORIGIN -> <DATA>/site.json -> <DATA>/dnspod.json -> default."""
    origin = hosted_origin("", data_dir=data_dir)
    if origin:
        host = (urllib.parse.urlsplit(origin).hostname or "").strip().lower().rstrip(".")
        if host and _DOMAIN_RE.fullmatch(host):
            return host
    return default


def site_node_domain(default: str = "", *, data_dir: Path | None = None, domain: str = "") -> str:
    """Resolve primary node domain from env, site.json, or node.<domain>."""
    env_node = (os.environ.get("VPS_CONTROL_NODE_DOMAIN") or "").strip().lower().rstrip(".")
    if env_node and _DOMAIN_RE.fullmatch(env_node):
        return env_node
    resolved_dir = _resolve_data_dir(data_dir)
    site_cfg = load_site_config(resolved_dir)
    if not domain and site_cfg and site_cfg.get("node_domain"):
        return site_cfg["node_domain"]
    dom = (domain or "").strip().lower().rstrip(".") or site_domain("", data_dir=data_dir)
    if dom:
        return f"node.{dom}"
    return default


def extract_nginx_domain(conf_text: str, *, prefer_ssl_cert: bool = False) -> str | None:
    """Extract primary FQDN from an Nginx site config via ssl_certificate or server_name."""
    if prefer_ssl_cert:
        cert_m = re.search(
            r"\bssl_certificate\s+/etc/letsencrypt/live/([^/;\s]+)/fullchain\.pem\s*;",
            conf_text,
        )
        if cert_m:
            cand = cert_m.group(1).strip().lower().rstrip(".")
            if _FQDN_SCAN_RE.fullmatch(cand):
                return cand
    sm = re.search(r"\bserver_name\s+([^;]+);", conf_text)
    if sm:
        for tok in sm.group(1).split():
            cand = tok.strip().lower().rstrip(".")
            if _FQDN_SCAN_RE.fullmatch(cand):
                return cand
    if not prefer_ssl_cert:
        cert_m = re.search(
            r"\bssl_certificate\s+/etc/letsencrypt/live/([^/;\s]+)/fullchain\.pem\s*;",
            conf_text,
        )
        if cert_m:
            cand = cert_m.group(1).strip().lower().rstrip(".")
            if _FQDN_SCAN_RE.fullmatch(cand):
                return cand
    return None


def detect_site_nginx_conf(
    conf_dir: Path = Path("/etc/nginx/conf.d"),
    *,
    domain: str | None = None,
    fallback: Path | None = None,
) -> Path | None:
    """Auto-detect the hosted panel Nginx config under conf.d by content (proxy_pass 127.0.0.1:8080 / domain)."""
    root = Path(conf_dir)
    clean_domain = (domain or "").strip().lower().rstrip(".")
    candidates: list[tuple[int, Path]] = []
    if root.is_dir():
        for path in sorted(root.glob("*.conf")):
            if path.is_symlink() or not path.is_file():
                continue
            name = path.name
            if name in ("vault.conf", "vault-acme.conf") or name.startswith("apps-"):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            has_panel_upstream = "127.0.0.1:8080" in text
            has_loopback_tls = "127.0.0.1:8443" in text
            extracted = extract_nginx_domain(text) or ""
            domain_match = bool(clean_domain and extracted == clean_domain)
            if has_panel_upstream:
                score = 100 + (20 if domain_match else 0) + (10 if name == "vps-site.conf" else 0)
                candidates.append((score, path))
            elif domain_match and has_loopback_tls:
                candidates.append((60, path))
    if candidates:
        candidates.sort(key=lambda item: (-item[0], item[1].name))
        return candidates[0][1]
    return fallback


def detect_stream_nginx_conf(
    stream_dir: Path = Path("/etc/nginx/streams-enabled"),
    *,
    fallback: Path | None = None,
) -> Path | None:
    """Auto-detect the 443 SNI stream Nginx config under streams-enabled by content."""
    root = Path(stream_dir)
    candidates: list[tuple[int, Path]] = []
    if root.is_dir():
        for path in sorted(root.glob("*.conf")):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "ssl_preread" in text or "127.0.0.1:9443" in text:
                score = 100 + (10 if path.name == "vps-stream.conf" else 0)
                candidates.append((score, path))
    if candidates:
        candidates.sort(key=lambda item: (-item[0], item[1].name))
        return candidates[0][1]
    return fallback


def nginx_supports_http2_directive(version_raw: str) -> bool:
    """Return True if Nginx version >= 1.25.1 (supports standalone `http2 on;`)."""
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", version_raw or "")
    if not match:
        return True
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    return ver >= (1, 25, 1)


def is_supported_debian_release(os_release: dict | str) -> bool:
    """Return True for Debian 12 (Bookworm) or Debian 13 (Trixie)."""
    if isinstance(os_release, dict):
        if (os_release.get("ID") or "").strip().lower() == "debian":
            vid = (os_release.get("VERSION_ID") or "").strip().split(".")[0]
            if vid in ("12", "13"):
                return True
        pretty = str(os_release.get("PRETTY_NAME") or "")
        return pretty.startswith(("Debian GNU/Linux 12", "Debian GNU/Linux 13"))
    text = str(os_release or "").strip()
    if text.startswith(("Debian GNU/Linux 12", "Debian GNU/Linux 13")):
        return True
    parsed = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip().strip('"').strip("'")
    if (parsed.get("ID") or "").lower() == "debian":
        vid = (parsed.get("VERSION_ID") or "").split(".")[0]
        if vid in ("12", "13"):
            return True
    return str(parsed.get("PRETTY_NAME") or "").startswith(("Debian GNU/Linux 12", "Debian GNU/Linux 13"))


def require_local_mode(message: str) -> None:
    """Guard local-only operations against execution in the public hosted process."""
    if is_hosted_mode():
        raise ValueError(message)


def atomic_write_json(path: Path, data, *, mode: int = 0o600, indent: int | None = 2) -> None:
    """Publish a complete JSON document without following a pre-existing temporary link."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("不能覆盖符号链接")
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, ensure_ascii=False, indent=indent)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def local_static_paths(web_dir: Path | None = None) -> dict[str, tuple[str, str]]:
    """Build the URL -> (filename, content_type) map served by the local HTTP handler."""
    root = Path(web_dir) if web_dir is not None else (BASE / "web")
    paths: dict[str, tuple[str, str]] = {
        "/": ("index.html", "text/html; charset=utf-8"),
    }
    if root.is_dir():
        for item in sorted(root.iterdir()):
            if not item.is_file() or item.name.startswith("."):
                continue
            if item.suffix == ".css":
                paths["/" + item.name] = (item.name, "text/css; charset=utf-8")
            elif item.suffix == ".js":
                paths["/" + item.name] = (item.name, "text/javascript; charset=utf-8")
    return paths


class TTLCache:
    """Thread-safe bounded TTL cache with generation fencing to prevent concurrent stale fills."""

    def __init__(self, *, default_ttl: float = 10.0, max_entries: int = 64):
        self._default_ttl = max(0.1, float(default_ttl))
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._entries: OrderedDict = OrderedDict()
        self._generation = 0

    def generation(self) -> int:
        with self._lock:
            return self._generation

    def get(self, key):
        now = time.monotonic()
        with self._lock:
            row = self._entries.get(key)
            if row is None:
                return None
            expires_at, value = row
            if expires_at <= now:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return copy.deepcopy(value)

    def set(self, key, value, *, ttl: float | None = None, expected_gen: int | None = None) -> bool:
        duration = self._default_ttl if ttl is None else max(0.0, float(ttl))
        if duration <= 0:
            self.invalidate(key)
            return False
        expires_at = time.monotonic() + duration
        snapshot = copy.deepcopy(value)
        with self._lock:
            if expected_gen is not None and self._generation != expected_gen:
                return False
            self._entries[key] = (expires_at, snapshot)
            self._entries.move_to_end(key)
            now = time.monotonic()
            for k in list(self._entries):
                if self._entries[k][0] <= now:
                    del self._entries[k]
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True

    def invalidate(self, key) -> None:
        with self._lock:
            self._generation += 1
            self._entries.pop(key, None)

    def invalidate_matching(self, predicate) -> None:
        with self._lock:
            self._generation += 1
            for k in list(self._entries):
                if predicate(k):
                    del self._entries[k]

    def clear(self) -> None:
        with self._lock:
            self._generation += 1
            self._entries.clear()

    def __len__(self) -> int:
        now = time.monotonic()
        with self._lock:
            for k in list(self._entries):
                if self._entries[k][0] <= now:
                    del self._entries[k]
            return len(self._entries)
