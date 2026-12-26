"""Public homepage visual editor configuration (Layer 1, public presentation tier).

Layer 1 module: depends only on Python standard library and runtime_env.
Persists to `<DATA>/home-ui.json` (mode 0o600). Empty/default configuration preserves the
exact byte-identical default `home.html` appearance and copy.
"""
import copy
import json
import re
import unicodedata
import urllib.parse
from pathlib import Path

import runtime_env

HOME_UI_FILENAME = "home-ui.json"
MAX_CUSTOM_LINKS = 8

_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f]")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\ufeff]")
_COMPACT_SEP_RE = re.compile(r"[-_\s\u200b-\u200f\ufeff]+")
_BANNED_TERMS = tuple(
    bytes.fromhex(h).decode("ascii")
    for h in (
        "7670732d726573746f636b",
        "77617463685f726573746f636b",
        "6261726b5f75726c",
        "727573746465736b",
    )
)
_BANNED_COMPACT = tuple(_COMPACT_SEP_RE.sub("", term) for term in _BANNED_TERMS)
_CUSTOM_LINK_KEYS = frozenset({"label", "url", "note"})

DEFAULT_HOME_UI = {
    "schema": 1,
    "brand_name": "",
    "hero_title": "",
    "hero_subtitle": "",
    "bio": "",
    "footer_note": "",
    "show_panel_entry": True,
    "show_vault_entry": False,
    "show_notify_entry": False,
    "show_stats_entry": False,
    "custom_links": [],
}

_ALLOWED_KEYS = frozenset(DEFAULT_HOME_UI.keys())


def default_home_ui() -> dict:
    return copy.deepcopy(DEFAULT_HOME_UI)


def _reject_banned_terms(text: str, field_label: str) -> None:
    decoded = text
    for _ in range(5):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    norm = unicodedata.normalize("NFKC", decoded).lower()
    compact = _COMPACT_SEP_RE.sub("", norm)
    for term, compact_term in zip(_BANNED_TERMS, _BANNED_COMPACT):
        if term in norm or compact_term in compact:
            raise ValueError(f"{field_label}包含已废弃或禁止配置的功能关键词")


def _clean_line(value, *, max_len: int, field_label: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{field_label}必须是文本")
    cleaned = _CTRL_ALL_RE.sub("", value).strip()
    if len(cleaned) > max_len:
        raise ValueError(f"{field_label}不能超过 {max_len} 个字符")
    _reject_banned_terms(cleaned, field_label)
    return cleaned


def _require_bool(value, *, default: bool, field_label: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{field_label}必须是布尔值")
    return value


def validate_public_url(raw) -> str:
    if not isinstance(raw, str):
        raise ValueError("链接地址必须是文本")
    if _CTRL_ALL_RE.search(raw) or _ZERO_WIDTH_RE.search(raw) or any(ch.isspace() for ch in raw.strip()):
        raise ValueError("链接地址不能包含空白、零宽或控制字符")
    url = raw.strip()
    if not url or len(url) > 200:
        raise ValueError("链接地址长度须在 1 到 200 个字符之间")
    if "\\" in url:
        raise ValueError("链接地址不能包含反斜杠")
    _reject_banned_terms(url, "链接地址")
    low = url.lower()
    if low.startswith(("javascript:", "data:", "vbscript:", "http://", "file:", "blob:")):
        raise ValueError("链接地址仅支持安全相对路径（/ 开头）或 https:// 链接")
    if url.startswith("/"):
        if url.startswith("//"):
            raise ValueError("相对路径格式不合法")
        return url
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("外部链接仅支持标准 https:// 地址，且不得包含凭据")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("外部链接端口不合法") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("外部链接端口不合法")
    host = parsed.hostname.lower()
    if host.startswith("rd."):
        raise ValueError("链接地址包含禁止配置的子域名")
    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{port}" if port is not None else host_part
    return urllib.parse.urlunsplit(("https", netloc, parsed.path, parsed.query, parsed.fragment))


def validate_home_ui(raw) -> dict:
    if raw is None:
        return default_home_ui()
    if not isinstance(raw, dict):
        raise ValueError("主页配置格式不正确")
    unknown = set(raw.keys()) - _ALLOWED_KEYS
    if unknown:
        raise ValueError(f"主页配置包含不支持的字段：{', '.join(sorted(unknown))}")

    raw_links = raw.get("custom_links", [])
    if raw_links is None:
        raw_links = []
    if not isinstance(raw_links, list):
        raise ValueError("自定义入口列表格式不正确")
    if len(raw_links) > MAX_CUSTOM_LINKS:
        raise ValueError(f"自定义公开入口最多支持 {MAX_CUSTOM_LINKS} 条")

    clean_links = []
    for item in raw_links:
        if not isinstance(item, dict):
            raise ValueError("自定义入口项格式不正确")
        extra = set(item.keys()) - _CUSTOM_LINK_KEYS
        if extra:
            raise ValueError(f"自定义入口包含不支持的字段：{', '.join(sorted(extra))}")
        label = _clean_line(item.get("label", ""), max_len=28, field_label="入口名称")
        if not label:
            raise ValueError("自定义入口名称不能为空")
        url = validate_public_url(item.get("url", ""))
        note = _clean_line(item.get("note", ""), max_len=60, field_label="入口说明")
        clean_links.append({"label": label, "url": url, "note": note})

    return {
        "schema": 1,
        "brand_name": _clean_line(raw.get("brand_name", ""), max_len=32, field_label="主页品牌名称"),
        "hero_title": _clean_line(raw.get("hero_title", ""), max_len=32, field_label="主页主标题"),
        "hero_subtitle": _clean_line(raw.get("hero_subtitle", ""), max_len=80, field_label="主页副标题"),
        "bio": _clean_line(raw.get("bio", ""), max_len=120, field_label="主页简介"),
        "footer_note": _clean_line(raw.get("footer_note", ""), max_len=120, field_label="页脚说明"),
        "show_panel_entry": _require_bool(raw.get("show_panel_entry"), default=True, field_label="显示控制台入口"),
        "show_vault_entry": _require_bool(raw.get("show_vault_entry"), default=False, field_label="显示密码库快捷入口"),
        "show_notify_entry": _require_bool(raw.get("show_notify_entry"), default=False, field_label="显示通知服务快捷入口"),
        "show_stats_entry": _require_bool(raw.get("show_stats_entry"), default=False, field_label="显示统计服务快捷入口"),
        "custom_links": clean_links,
    }


def is_customized(cfg: dict) -> bool:
    return validate_home_ui(cfg) != DEFAULT_HOME_UI


def home_ui_path(data_dir: Path) -> Path:
    root = Path(data_dir)
    if root.is_symlink():
        raise ValueError("主页配置目录路径异常")
    path = root / HOME_UI_FILENAME
    if path.is_symlink():
        raise ValueError("主页配置文件路径异常")
    return path


def load_home_ui(data_dir: Path) -> dict:
    path = home_ui_path(data_dir)
    if not path.is_file():
        return default_home_ui()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default_home_ui()
    try:
        return validate_home_ui(raw)
    except ValueError:
        return default_home_ui()


def save_home_ui(data_dir: Path, raw: dict) -> dict:
    path = home_ui_path(data_dir)
    clean = validate_home_ui(raw)
    runtime_env.atomic_write_json(path, clean, mode=0o600, indent=2)
    return clean


def reset_home_ui(data_dir: Path) -> dict:
    path = home_ui_path(data_dir)
    path.unlink(missing_ok=True)
    return default_home_ui()


def public_home_ui(data_dir_or_cfg: Path | dict) -> dict:
    """Return strictly sanitized public homepage presentation fields only (accepts Path or loaded cfg dict)."""
    cfg = validate_home_ui(data_dir_or_cfg) if isinstance(data_dir_or_cfg, dict) else load_home_ui(data_dir_or_cfg)
    return {
        "brand_name": cfg["brand_name"],
        "hero_title": cfg["hero_title"],
        "hero_subtitle": cfg["hero_subtitle"],
        "bio": cfg["bio"],
        "footer_note": cfg["footer_note"],
        "show_panel_entry": cfg["show_panel_entry"],
        "show_vault_entry": cfg["show_vault_entry"],
        "show_notify_entry": cfg["show_notify_entry"],
        "show_stats_entry": cfg["show_stats_entry"],
        "custom_links": cfg["custom_links"],
    }
