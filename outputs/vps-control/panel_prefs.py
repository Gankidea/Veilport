"""Panel-level user preferences: subscription UI customization, routing prefs, billing plans, and SNI candidates.

Layer 1 module: depends only on Python standard library and runtime_env.
Persists atomically to `<DATA>/panel-prefs.json` (mode 0o600) with strict allowlists and validation.
Backward compatible: when `panel-prefs.json` does not exist yet, safe defaults are returned.
"""
import copy
import ipaddress
import json
import math
import re
from pathlib import Path

import runtime_env

PREFS_FILENAME = "panel-prefs.json"

DEFAULT_SNI_CANDIDATES = (
    "www.microsoft.com",
    "itunes.apple.com",
    "swdist.apple.com",
)

# Lightweight, offline, self-contained ad/tracker domain suffix list used when routing_prefs.block_ads is enabled.
BUILTIN_AD_DOMAINS = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "adnxs.com",
    "adsrvr.org",
    "criteo.com",
    "criteo.net",
    "outbrain.com",
    "taboola.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "scorecardresearch.com",
    "moatads.com",
    "adform.net",
    "amazon-adsystem.com",
    "ads.yahoo.com",
    "advertising.com",
    "applovin.com",
    "unityads.unity3d.com",
    "vungle.com",
    "pangolin-sdk-toutiao.com",
    "pglstatp-toutiao.com",
    "ad.qq.com",
    "e.qq.com",
    "gdt.qq.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    "hm.baidu.com",
    "tanx.com",
    "mmstat.com",
)

ALLOWED_CURRENCIES = ("USD", "CNY", "EUR", "HKD", "JPY")
MAX_DIRECT_DOMAINS = 200
MAX_SNI_CANDIDATES = 20
MAX_BILLING_PLANS = 128

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f]")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

DEFAULT_SUBSCRIPTION_UI = {
    "brand_title": "",
    "invite_note": "",
    "sub_note": "",
    "support_note": "",
    "show_clash": True,
    "show_shadowrocket": True,
    "show_singbox": True,
    "show_raw_uri": True,
    "show_qrcode": True,
}

DEFAULT_ROUTING_PREFS = {
    "direct_domains": [],
    "block_ads": False,
}

DEFAULT_BILLING_PLAN = {
    "reset_day": 1,
    "monthly_quota_gb": 0.0,
    "monthly_cost": None,
    "currency": "USD",
    "note": "",
    "warn_percent": 80,
}


def default_prefs() -> dict:
    return {
        "schema": 1,
        "subscription_ui": copy.deepcopy(DEFAULT_SUBSCRIPTION_UI),
        "routing_prefs": copy.deepcopy(DEFAULT_ROUTING_PREFS),
        "billing_plans": {},
        "sni_candidates": list(DEFAULT_SNI_CANDIDATES),
    }


def _clean_text(value, *, max_len: int, field_label: str, single_line: bool = False) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{field_label} 必须是文本")
    cleaned = (_CTRL_ALL_RE if single_line else _CTRL_RE).sub("", value)
    if not single_line:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        raise ValueError(f"{field_label} 不能超过 {max_len} 个字符")
    return cleaned


def _require_bool(value, *, default: bool, field_label: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{field_label} 必须是布尔值")
    return value


def _is_valid_fqdn(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        return False
    # TLD must not be all digits
    if labels[-1].isdigit() or len(labels[-1]) < 2:
        return False
    return True


def normalize_routing_domain(raw) -> str:
    if not isinstance(raw, str):
        raise ValueError("直连域名必须是字符串")
    if _CTRL_ALL_RE.search(raw) or any(ch.isspace() for ch in raw.strip()):
        raise ValueError(f"直连域名包含非法空白或控制字符：{raw!r}")
    token = raw.strip().lower().rstrip(".")
    if not token:
        raise ValueError("直连域名不能为空")
    for forbidden in (",", ":", "/", "[", "]", "{", "}", '"', "'", "\\", "#", ";", "@"):
        if forbidden in token:
            raise ValueError(f"直连域名包含非法字符：{raw!r}")
    if token.startswith("*."):
        base = token[2:]
        if "*" in base or not _is_valid_fqdn(base):
            raise ValueError(f"通配直连域名格式不正确：{raw!r}")
        return "*." + base
    if "*" in token or not _is_valid_fqdn(token):
        raise ValueError(f"直连域名格式不正确：{raw!r}")
    return token


def normalize_sni_domain(raw) -> str:
    if not isinstance(raw, str):
        raise ValueError("SNI 候选域名必须是字符串")
    if _CTRL_ALL_RE.search(raw) or any(ch.isspace() for ch in raw.strip()):
        raise ValueError(f"SNI 域名包含非法空白或控制字符：{raw!r}")
    token = raw.strip().lower().rstrip(".")
    if "*" in token or not _is_valid_fqdn(token):
        raise ValueError(f"SNI 域名格式不正确：{raw!r}")
    return token


def validate_subscription_ui(raw) -> dict:
    if raw is None:
        return copy.deepcopy(DEFAULT_SUBSCRIPTION_UI)
    if not isinstance(raw, dict):
        raise ValueError("订阅展示配置格式不正确")
    unknown = set(raw.keys()) - set(DEFAULT_SUBSCRIPTION_UI.keys())
    if unknown:
        raise ValueError(f"订阅展示配置包含不支持的字段：{', '.join(sorted(unknown))}")
    return {
        "brand_title": _clean_text(raw.get("brand_title", ""), max_len=40, field_label="品牌标题", single_line=True),
        "invite_note": _clean_text(raw.get("invite_note", ""), max_len=200, field_label="邀请说明"),
        "sub_note": _clean_text(raw.get("sub_note", ""), max_len=200, field_label="订阅页提示"),
        "support_note": _clean_text(raw.get("support_note", ""), max_len=160, field_label="联系或帮助提示"),
        "show_clash": _require_bool(raw.get("show_clash"), default=True, field_label="显示 Clash / Mihomo"),
        "show_shadowrocket": _require_bool(raw.get("show_shadowrocket"), default=True, field_label="显示 Shadowrocket"),
        "show_singbox": _require_bool(raw.get("show_singbox"), default=True, field_label="显示 Sing-box"),
        "show_raw_uri": _require_bool(raw.get("show_raw_uri"), default=True, field_label="显示单节点 VLESS 链接"),
        "show_qrcode": _require_bool(raw.get("show_qrcode"), default=True, field_label="显示二维码"),
    }


def validate_routing_prefs(raw) -> dict:
    if raw is None:
        return copy.deepcopy(DEFAULT_ROUTING_PREFS)
    if not isinstance(raw, dict):
        raise ValueError("分流偏好配置格式不正确")
    unknown = set(raw.keys()) - set(DEFAULT_ROUTING_PREFS.keys())
    if unknown:
        raise ValueError(f"分流偏好包含不支持的字段：{', '.join(sorted(unknown))}")
    raw_domains = raw.get("direct_domains", [])
    if isinstance(raw_domains, str):
        raw_domains = [line.strip() for line in raw_domains.splitlines() if line.strip()]
    if not isinstance(raw_domains, list):
        raise ValueError("直连域名列表格式不正确")
    normalized = []
    seen = set()
    for item in raw_domains:
        if isinstance(item, str) and not item.strip():
            continue
        dom = normalize_routing_domain(item)
        if dom not in seen:
            seen.add(dom)
            normalized.append(dom)
        if len(normalized) > MAX_DIRECT_DOMAINS:
            raise ValueError(f"直连域名最多支持 {MAX_DIRECT_DOMAINS} 条")
    block_ads = _require_bool(raw.get("block_ads"), default=False, field_label="去广告开关")
    return {
        "direct_domains": normalized,
        "block_ads": block_ads,
    }


def validate_billing_plan(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("账单套餐配置格式不正确")
    unknown = set(raw.keys()) - set(DEFAULT_BILLING_PLAN.keys())
    if unknown:
        raise ValueError(f"账单套餐包含不支持的字段：{', '.join(sorted(unknown))}")

    reset_day = raw.get("reset_day", 1)
    if isinstance(reset_day, bool) or not isinstance(reset_day, int) or not 1 <= reset_day <= 31:
        raise ValueError("月度重置日必须是 1 到 31 的整数")

    quota_raw = raw.get("monthly_quota_gb", 0)
    if quota_raw in (None, ""):
        quota_gb = 0.0
    elif isinstance(quota_raw, bool) or not isinstance(quota_raw, (int, float)) or not math.isfinite(quota_raw):
        raise ValueError("月度流量配额必须是有效数字")
    else:
        quota_gb = round(float(quota_raw), 2)
        if quota_gb < 0 or quota_gb > 1_000_000:
            raise ValueError("月度流量配额必须在 0 到 1000000 GB 之间")

    cost_raw = raw.get("monthly_cost", None)
    if cost_raw in (None, ""):
        monthly_cost = None
    elif isinstance(cost_raw, bool) or not isinstance(cost_raw, (int, float)) or not math.isfinite(cost_raw):
        raise ValueError("月费金额必须是有效数字")
    else:
        monthly_cost = round(float(cost_raw), 2)
        if monthly_cost < 0 or monthly_cost > 1_000_000:
            raise ValueError("月费金额必须在 0 到 1000000 之间")

    currency = str(raw.get("currency") or "USD").strip().upper()
    if currency not in ALLOWED_CURRENCIES:
        raise ValueError(f"货币仅支持：{', '.join(ALLOWED_CURRENCIES)}")

    warn_raw = raw.get("warn_percent", 80)
    if isinstance(warn_raw, bool) or not isinstance(warn_raw, int) or not 10 <= warn_raw <= 100:
        raise ValueError("预警阈值必须是 10 到 100 的整数")

    note = _clean_text(raw.get("note", ""), max_len=120, field_label="套餐备注", single_line=True)
    return {
        "reset_day": reset_day,
        "monthly_quota_gb": quota_gb,
        "monthly_cost": monthly_cost,
        "currency": currency,
        "note": note,
        "warn_percent": warn_raw,
    }


def validate_sni_candidates(raw) -> list[str]:
    if raw is None:
        return list(DEFAULT_SNI_CANDIDATES)
    if isinstance(raw, str):
        raw = [line.strip() for line in raw.splitlines() if line.strip()]
    if not isinstance(raw, list):
        raise ValueError("SNI 候选列表格式不正确")
    normalized = []
    seen = set()
    for item in raw:
        if isinstance(item, str) and not item.strip():
            continue
        dom = normalize_sni_domain(item)
        if dom not in seen:
            seen.add(dom)
            normalized.append(dom)
        if len(normalized) > MAX_SNI_CANDIDATES:
            raise ValueError(f"SNI 候选最多保留 {MAX_SNI_CANDIDATES} 个")
    return normalized


def validate_host_id(host_id) -> str:
    if not isinstance(host_id, str) or not _HOST_ID_RE.fullmatch(host_id.strip()):
        raise ValueError("主机标识格式不正确")
    return host_id.strip()


def validate_prefs(raw) -> dict:
    base = default_prefs()
    if not isinstance(raw, dict):
        return base
    try:
        base["subscription_ui"] = validate_subscription_ui(raw.get("subscription_ui"))
    except ValueError:
        pass
    try:
        base["routing_prefs"] = validate_routing_prefs(raw.get("routing_prefs"))
    except ValueError:
        pass
    if isinstance(raw.get("billing_plans"), dict):
        plans = {}
        for hid, plan in raw["billing_plans"].items():
            if len(plans) >= MAX_BILLING_PLANS:
                break
            try:
                clean_id = validate_host_id(hid)
                plans[clean_id] = validate_billing_plan(plan)
            except ValueError:
                continue
        base["billing_plans"] = plans
    if "sni_candidates" in raw:
        try:
            base["sni_candidates"] = validate_sni_candidates(raw.get("sni_candidates"))
        except ValueError:
            pass
    return base


def prefs_path(data_dir: Path) -> Path:
    return Path(data_dir) / PREFS_FILENAME


def load_prefs(data_dir: Path) -> dict:
    path = prefs_path(data_dir)
    if path.is_symlink() or Path(data_dir).is_symlink():
        raise ValueError("偏好设置路径异常")
    if not path.is_file():
        return default_prefs()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default_prefs()
    return validate_prefs(raw)


def save_prefs(data_dir: Path, prefs: dict) -> dict:
    path = prefs_path(data_dir)
    if path.is_symlink() or Path(data_dir).is_symlink():
        raise ValueError("偏好设置路径异常")
    clean = validate_prefs(prefs)
    runtime_env.atomic_write_json(path, clean, mode=0o600, indent=2)
    return clean


def routing_prefs_signature(routing_prefs: dict | None) -> tuple:
    rp = validate_routing_prefs(routing_prefs)
    return (tuple(rp["direct_domains"]), bool(rp["block_ads"]))


_PUBLIC_SUB_UI_KEYS = (
    "brand_title",
    "sub_note",
    "support_note",
    "show_clash",
    "show_shadowrocket",
    "show_singbox",
    "show_raw_uri",
    "show_qrcode",
)


def public_subscription_ui(raw_or_prefs: dict | None) -> dict:
    """Strip panel-internal fields (such as invite_note) before embedding into public /sub/<token> HTML."""
    src = raw_or_prefs.get("subscription_ui") if (isinstance(raw_or_prefs, dict) and "subscription_ui" in raw_or_prefs) else raw_or_prefs
    clean = validate_subscription_ui(src)
    return {k: clean[k] for k in _PUBLIC_SUB_UI_KEYS}


def cleanup_orphaned_billing_plans(data_dir: Path, removed_host_id: str) -> dict | None:
    """Remove billing plan bound to a deleted host without creating a new prefs file if absent."""
    path = prefs_path(data_dir)
    if path.is_symlink() or Path(data_dir).is_symlink() or not path.is_file():
        return None
    prefs = load_prefs(data_dir)
    plans = dict(prefs.get("billing_plans") or {})
    if removed_host_id not in plans:
        return prefs
    plans.pop(removed_host_id, None)
    prefs["billing_plans"] = plans
    return save_prefs(data_dir, prefs)
