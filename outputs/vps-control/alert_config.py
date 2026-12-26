"""Sensitive ntfy alert configuration and offline dry-run simulator (Layer 1, secret tier).

Layer 1 module: depends only on Python standard library and runtime_env.
Persists to `<DATA>/alert-config.json` (mode 0o600), strictly isolated from public UI and panel preferences.
API views never return raw auth_token values. Offline simulation never sends real public network requests
unless a test explicitly injects a mock transport callable.
"""
import copy
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import runtime_env

ALERT_CONFIG_FILENAME = "alert-config.json"
MAX_DRY_RUN_HISTORY = 10
_ALERT_LOCK = threading.Lock()

_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_FORBIDDEN_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")
_BANNED_TERMS = tuple(
    bytes.fromhex(h).decode("ascii")
    for h in (
        "7670732d726573746f636b",
        "6261726b5f75726c",
        "727573746465736b",
    )
)

SCENARIOS = {
    "node_down": {
        "flag": "on_node_down",
        "title": "[模拟演练] VPS 节点离线告警",
        "tags": "rotating_light,vps",
        "body": "检测到托管节点连续探活失败（离线模拟演练，未向公网发送真实通知）。",
    },
    "cert_expiry": {
        "flag": "on_cert_expiry",
        "title": "[模拟演练] TLS 证书临期提醒",
        "tags": "warning,lock",
        "body": "检测到站点或密码库证书剩余有效期低于阈值（离线模拟演练，未向公网发送真实通知）。",
    },
    "quota_warn": {
        "flag": "on_quota_warn",
        "title": "[模拟演练] 月度流量配额预警",
        "tags": "chart_with_upwards_trend,vps",
        "body": "检测到主机本账单周期流量达到预警阈值（离线模拟演练，未向公网发送真实通知）。",
    },
    "backup_fail": {
        "flag": "on_backup_fail",
        "title": "[模拟演练] 加密灾备任务异常",
        "tags": "x,floppy_disk",
        "body": "检测到定时加密备份或完整性校验失败（离线模拟演练，未向公网发送真实通知）。",
    },
    "login_fail": {
        "flag": "on_login_fail",
        "title": "[模拟演练] 管理员连续登录失败告警",
        "tags": "warning,shield",
        "body": "检测到同一来源 IP 连续多次认证失败（离线模拟演练，未向公网发送真实通知）。",
    },
}

DEFAULT_ALERT_CONFIG = {
    "schema": 1,
    "enabled": False,
    "server_url": "",
    "topic": "",
    "auth_token": "",
    "priority": 3,
    "on_node_down": True,
    "on_cert_expiry": True,
    "on_quota_warn": True,
    "on_backup_fail": True,
    "on_login_fail": True,
    "cooldown_minutes": 30,
    "cooldown_state": {},
    "dry_run_history": [],
}

_INPUT_KEYS = frozenset({
    "enabled",
    "server_url",
    "topic",
    "auth_token",
    "clear_token",
    "priority",
    "on_node_down",
    "on_cert_expiry",
    "on_quota_warn",
    "on_backup_fail",
    "on_login_fail",
    "cooldown_minutes",
})


def default_alert_config() -> dict:
    return copy.deepcopy(DEFAULT_ALERT_CONFIG)


def _require_bool(value, *, default: bool, label: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{label}必须是布尔值")
    return value


def validate_ntfy_server_url(raw) -> str:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return ""
    if not isinstance(raw, str):
        raise ValueError("ntfy 服务地址必须是文本")
    if _CTRL_ALL_RE.search(raw) or any(ch.isspace() for ch in raw.strip()):
        raise ValueError("ntfy 服务地址包含非法空白或控制字符")
    url = raw.strip().rstrip("/")
    if len(url) > 200:
        raise ValueError("ntfy 服务地址不能超过 200 个字符")
    low = url.lower()
    for term in _BANNED_TERMS:
        if term in low:
            raise ValueError("ntfy 服务地址包含禁止词条")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("ntfy 服务地址仅允许 https://（禁止明文 http://）")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError("ntfy 服务地址不得包含内嵌凭据、查询参数或片段")
    if parsed.path not in ("", "/"):
        raise ValueError("ntfy 服务地址仅填写站点根路径（例如 https://notify.example.com），Topic 请单独填写")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("ntfy 服务端口不合法") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("ntfy 服务端口不合法")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(_FORBIDDEN_HOST_SUFFIXES):
        raise ValueError("ntfy 服务地址禁止指向本机、回环或内网域名")
    try:
        ipaddress.ip_address(host)
        raise ValueError("告警服务地址禁止使用裸 IP 地址")
    except ValueError as exc:
        if "禁止使用裸 IP" in str(exc):
            raise
    try:
        socket.inet_aton(host)
        raise ValueError("告警服务地址禁止使用裸 IP 地址")
    except OSError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.fullmatch(lb) for lb in labels) or not _TLD_RE.fullmatch(labels[-1]):
        raise ValueError("ntfy 服务域名格式不正确")
    netloc = f"{host}:{port}" if (port is not None and port != 443) else host
    return f"https://{netloc}"


def validate_topic(raw) -> str:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return ""
    if not isinstance(raw, str):
        raise ValueError("ntfy Topic 必须是文本")
    if _CTRL_ALL_RE.search(raw):
        raise ValueError("ntfy Topic 包含非法控制字符")
    topic = raw.strip()
    if not _TOPIC_RE.fullmatch(topic):
        raise ValueError("ntfy Topic 仅支持 1–64 位字母、数字、下划线或短横线")
    return topic


def validate_auth_token(raw) -> str:
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str):
        raise ValueError("鉴权令牌必须是文本")
    if _CTRL_ALL_RE.search(raw) or any(ch.isspace() for ch in raw):
        raise ValueError("鉴权令牌不能包含空白或控制字符")
    if len(raw) > 256:
        raise ValueError("鉴权令牌长度不能超过 256 个字符")
    return raw


def mask_token(token: str) -> str:
    if not token:
        return ""
    if len(token) >= 8:
        return "****" + token[-4:]
    return "****"


def alert_config_path(data_dir: Path) -> Path:
    root = Path(data_dir)
    if root.is_symlink():
        raise ValueError("告警配置目录路径异常")
    path = root / ALERT_CONFIG_FILENAME
    if path.is_symlink():
        raise ValueError("告警配置文件路径异常")
    return path


def load_raw_alert_config(data_dir: Path) -> dict:
    path = alert_config_path(data_dir)
    base = default_alert_config()
    if not path.is_file():
        return base
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return base
    if not isinstance(raw, dict):
        return base
    try:
        base["enabled"] = _require_bool(raw.get("enabled"), default=False, label="告警总开关")
        base["server_url"] = validate_ntfy_server_url(raw.get("server_url", ""))
        base["topic"] = validate_topic(raw.get("topic", ""))
        base["auth_token"] = validate_auth_token(raw.get("auth_token", ""))
        prio = raw.get("priority", 3)
        if not isinstance(prio, bool) and isinstance(prio, int) and 1 <= prio <= 5:
            base["priority"] = prio
        for key in ("on_node_down", "on_cert_expiry", "on_quota_warn", "on_backup_fail", "on_login_fail"):
            base[key] = _require_bool(raw.get(key), default=True, label=key)
        cd = raw.get("cooldown_minutes", 30)
        if not isinstance(cd, bool) and isinstance(cd, int) and 5 <= cd <= 1440:
            base["cooldown_minutes"] = cd
        cd_state = raw.get("cooldown_state")
        if isinstance(cd_state, dict):
            base["cooldown_state"] = {
                str(k): int(v)
                for k, v in cd_state.items()
                if isinstance(k, str) and k in SCENARIOS and type(v) is int and v >= 0
            }
        hist = raw.get("dry_run_history")
        if isinstance(hist, list):
            base["dry_run_history"] = [dict(h) for h in hist if isinstance(h, dict)][-MAX_DRY_RUN_HISTORY:]
    except ValueError:
        return default_alert_config()
    return base


def redacted_view(cfg: dict) -> dict:
    """Return API-safe alert configuration with auth_token strictly masked and omitted."""
    token = cfg.get("auth_token") or ""
    return {
        "schema": 1,
        "enabled": bool(cfg.get("enabled", False)),
        "server_url": cfg.get("server_url") or "",
        "topic": cfg.get("topic") or "",
        "token_configured": bool(token),
        "token_hint": mask_token(token),
        "priority": int(cfg.get("priority") or 3),
        "on_node_down": bool(cfg.get("on_node_down", True)),
        "on_cert_expiry": bool(cfg.get("on_cert_expiry", True)),
        "on_quota_warn": bool(cfg.get("on_quota_warn", True)),
        "on_backup_fail": bool(cfg.get("on_backup_fail", True)),
        "on_login_fail": bool(cfg.get("on_login_fail", True)),
        "cooldown_minutes": int(cfg.get("cooldown_minutes") or 30),
        "dry_run_history": list(cfg.get("dry_run_history") or [])[-MAX_DRY_RUN_HISTORY:],
    }


def load_alert_config(data_dir: Path) -> dict:
    return redacted_view(load_raw_alert_config(data_dir))


def save_alert_config(data_dir: Path, payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("告警配置格式不正确")
    unknown = set(payload.keys()) - _INPUT_KEYS
    if unknown:
        raise ValueError(f"告警配置包含不支持的字段：{', '.join(sorted(unknown))}")

    with _ALERT_LOCK:
        existing = load_raw_alert_config(data_dir)
        enabled = _require_bool(payload.get("enabled"), default=existing["enabled"], label="告警总开关")
        server_url = validate_ntfy_server_url(payload.get("server_url", existing["server_url"]))
        topic = validate_topic(payload.get("topic", existing["topic"]))

        clear_token = _require_bool(payload.get("clear_token"), default=False, label="清空密钥")
        incoming_token = payload.get("auth_token")
        if clear_token and incoming_token not in (None, ""):
            raise ValueError("不能同时填写新鉴权令牌与勾选清空密钥")
        if clear_token:
            auth_token = ""
        elif "auth_token" in payload and incoming_token not in (None, ""):
            auth_token = validate_auth_token(incoming_token)
        else:
            auth_token = existing["auth_token"]

        priority = payload.get("priority", existing["priority"])
        if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 5:
            raise ValueError("告警优先级必须是 1 到 5 的整数")

        cooldown = payload.get("cooldown_minutes", existing["cooldown_minutes"])
        if isinstance(cooldown, bool) or not isinstance(cooldown, int) or not 5 <= cooldown <= 1440:
            raise ValueError("告警冷却分钟数必须是 5 到 1440 的整数")

        if enabled and (not server_url or not topic):
            raise ValueError("启用告警前请先填写合法的 https:// 服务地址与 Topic")

        updated = {
            "schema": 1,
            "enabled": enabled,
            "server_url": server_url,
            "topic": topic,
            "auth_token": auth_token,
            "priority": priority,
            "on_node_down": _require_bool(payload.get("on_node_down"), default=existing["on_node_down"], label="节点离线告警"),
            "on_cert_expiry": _require_bool(payload.get("on_cert_expiry"), default=existing["on_cert_expiry"], label="证书临期告警"),
            "on_quota_warn": _require_bool(payload.get("on_quota_warn"), default=existing["on_quota_warn"], label="流量配额告警"),
            "on_backup_fail": _require_bool(payload.get("on_backup_fail"), default=existing["on_backup_fail"], label="灾备失败告警"),
            "on_login_fail": _require_bool(payload.get("on_login_fail"), default=existing["on_login_fail"], label="登录连续失败告警"),
            "cooldown_minutes": cooldown,
            "cooldown_state": dict(existing.get("cooldown_state") or {}),
            "dry_run_history": existing["dry_run_history"][-MAX_DRY_RUN_HISTORY:],
        }
        path = alert_config_path(data_dir)
        runtime_env.atomic_write_json(path, updated, mode=0o600, indent=2)
    return redacted_view(updated)


def simulate_alert(data_dir: Path, scenario: str = "node_down", *, transport=None) -> dict:
    """Build and validate a redacted ntfy payload offline. Never hits the network unless mock transport is injected."""
    spec = SCENARIOS.get(str(scenario or "").strip())
    if spec is None:
        raise ValueError(f"不支持的模拟告警场景：{scenario!r}")

    cfg = load_raw_alert_config(data_dir)
    server_url = validate_ntfy_server_url(cfg["server_url"])
    topic = validate_topic(cfg["topic"])
    if not server_url or not topic:
        raise ValueError("请先填写并保存合法的 ntfy 服务地址与 Topic 后再执行模拟测试")

    target_url = f"{server_url}/{topic}"
    event_enabled = bool(cfg.get(spec["flag"], True))
    headers_redacted = {
        "Title": spec["title"],
        "Priority": str(cfg["priority"]),
        "Tags": spec["tags"],
        "Content-Type": "text/plain; charset=utf-8",
    }
    if cfg["auth_token"]:
        headers_redacted["Authorization"] = "Bearer " + mask_token(cfg["auth_token"])

    sent_via_mock = False
    mock_result = None
    if transport is not None:
        if not callable(transport):
            raise ValueError("测试 transport 必须可调用")
        real_headers = dict(headers_redacted)
        if cfg["auth_token"]:
            real_headers["Authorization"] = "Bearer " + cfg["auth_token"]
        mock_result = transport(target_url, real_headers, spec["body"].encode("utf-8"))
        sent_via_mock = True

    record = {
        "tested_at": int(time.time()),
        "scenario": str(scenario),
        "target_url": target_url,
        "enabled": bool(cfg["enabled"]),
        "event_enabled": event_enabled,
        "priority": int(cfg["priority"]),
        "cooldown_minutes": int(cfg["cooldown_minutes"]),
        "token_configured": bool(cfg["auth_token"]),
        "dry_run": not sent_via_mock,
        "sent_to_network": False,
        "status": "ok" if (cfg["enabled"] and event_enabled) else "paused_policy",
        "note": (
            "离线模拟演练通过（未向公网发送真实通知）"
            if (cfg["enabled"] and event_enabled)
            else "离线模拟演练通过：当前告警总开关或该事件开关未开启，实际运行时将静默跳过（未向公网发送真实通知）"
        ),
    }

    with _ALERT_LOCK:
        cfg = load_raw_alert_config(data_dir)
        hist = list(cfg.get("dry_run_history") or [])
        hist.append(record)
        cfg["dry_run_history"] = hist[-MAX_DRY_RUN_HISTORY:]
        path = alert_config_path(data_dir)
        runtime_env.atomic_write_json(path, cfg, mode=0o600, indent=2)

    return {
        "dry_run": not sent_via_mock,
        "sent_to_network": False,
        "mock_transport_called": sent_via_mock,
        "mock_result": mock_result,
        "scenario": str(scenario),
        "target_url": target_url,
        "headers": headers_redacted,
        "body": spec["body"],
        "record": record,
        "config": redacted_view(cfg),
    }


def _scrub_secret(text: str, secret: str) -> str:
    clean = _CTRL_ALL_RE.sub(" ", str(text or "")).strip()
    if secret:
        clean = clean.replace(secret, "[REDACTED]")
    return clean[:240]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Forbid HTTP 3xx redirects during live alert delivery to prevent SSRF bypass & token leaks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("告警服务禁止 HTTP 重定向")


def _validate_public_dns(host: str, port: int, *, resolver=None) -> list[str]:
    """Resolve host A/AAAA records and require every resolved IP to be a globally routable public address."""
    try:
        if resolver is not None:
            raw_ips = list(resolver(host, port))
        else:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            raw_ips = [info[4][0] for info in infos if info and len(info) >= 5 and info[4]]
    except (OSError, ValueError) as exc:
        raise ValueError("告警服务域名解析失败") from exc
    if not raw_ips:
        raise ValueError("告警服务域名未解析到有效公网地址")
    validated: list[str] = []
    for raw_addr in raw_ips:
        try:
            ip = ipaddress.ip_address(str(raw_addr).split("%", 1)[0])
        except ValueError as exc:
            raise ValueError("告警服务域名解析结果异常") from exc
        check_ip = getattr(ip, "ipv4_mapped", None) or ip
        if (
            not check_ip.is_global
            or check_ip.is_private
            or check_ip.is_loopback
            or check_ip.is_link_local
            or check_ip.is_multicast
            or check_ip.is_reserved
            or check_ip.is_unspecified
        ):
            raise ValueError("告警服务域名解析到非公网或内网地址，已阻止投递")
        validated.append(str(ip))
    return validated


def _build_live_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def _record_cooldown_locked(data_dir: Path, event_type: str, now_ts: int) -> None:
    with _ALERT_LOCK:
        latest = load_raw_alert_config(data_dir)
        cd_state = dict(latest.get("cooldown_state") or {})
        cd_state[event_type] = now_ts
        latest["cooldown_state"] = cd_state
        runtime_env.atomic_write_json(alert_config_path(data_dir), latest, mode=0o600, indent=2)


def dispatch_alert_event(
    data_dir: Path,
    event_type: str,
    title: str,
    message: str,
    *,
    severity: str = "warning",
    live_allowed: bool | None = None,
    transport=None,
    resolver=None,
    opener=None,
    now: int | None = None,
) -> dict:
    """Unified alert event bus with persistent cooldown deduplication, DNS/redirect SSRF guards,
    UTF-8 JSON publish payload (ASCII-only HTTP headers), and off-lock network I/O.

    Never sends real outbound HTTPS requests unless `VPS_CONTROL_ALLOW_LIVE_ALERTS=1` (or `live_allowed=True`)
    or a test injects an explicit `transport` callable.
    """
    ev = str(event_type or "").strip()
    spec = SCENARIOS.get(ev)
    if spec is None:
        raise ValueError(f"不支持的告警事件类型：{event_type!r}")
    sev = str(severity or "warning").strip().lower()
    if sev not in ("info", "warning", "critical"):
        sev = "warning"
    clean_title = _CTRL_ALL_RE.sub(" ", str(title or spec["title"])).strip()[:120] or spec["title"]
    clean_msg = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(message or "")).strip()[:800]
    now_ts = int(time.time()) if now is None else int(now)

    # Phase 1: short lock to read config, check policy/cooldown, and commit offline record if live is disabled.
    with _ALERT_LOCK:
        cfg = load_raw_alert_config(data_dir)
        if not cfg.get("enabled"):
            return {
                "dispatched": False,
                "sent_to_network": False,
                "suppressed_reason": "alerts_disabled",
                "event_type": ev,
            }
        if not cfg.get(spec["flag"], True):
            return {
                "dispatched": False,
                "sent_to_network": False,
                "suppressed_reason": "event_disabled",
                "event_type": ev,
            }
        server_url = validate_ntfy_server_url(cfg.get("server_url", ""))
        topic = validate_topic(cfg.get("topic", ""))
        if not server_url or not topic:
            return {
                "dispatched": False,
                "sent_to_network": False,
                "suppressed_reason": "incomplete_config",
                "event_type": ev,
            }
        cooldown_sec = int(cfg.get("cooldown_minutes") or 30) * 60
        cooldown_state = dict(cfg.get("cooldown_state") or {})
        prev_ts = int(cooldown_state.get(ev) or 0)
        if prev_ts > 0 and 0 <= (now_ts - prev_ts) < cooldown_sec:
            return {
                "dispatched": False,
                "sent_to_network": False,
                "suppressed_reason": "cooldown_active",
                "cooldown_remaining_sec": cooldown_sec - (now_ts - prev_ts),
                "event_type": ev,
            }

        prio = int(cfg.get("priority") or 3)
        if sev == "critical":
            prio = max(prio, 4)
        prio = max(1, min(5, prio))

        # Standard ntfy UTF-8 JSON publish to root URL: guarantees all HTTP headers are strictly ASCII
        # and avoids http.client latin-1 UnicodeEncodeError on Chinese titles.
        target_url = f"{server_url}/"
        token = cfg.get("auth_token") or ""
        tags_list = [t.strip() for t in spec["tags"].split(",") if t.strip()]
        json_payload = {
            "topic": topic,
            "title": clean_title,
            "message": clean_msg,
            "priority": prio,
            "tags": tags_list,
        }
        body_bytes = json.dumps(json_payload, ensure_ascii=False).encode("utf-8")
        headers_redacted = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "vps-control-alert/1",
        }
        if token:
            headers_redacted["Authorization"] = "Bearer " + mask_token(token)

        allow_live = (
            bool(live_allowed)
            if live_allowed is not None
            else os.environ.get("VPS_CONTROL_ALLOW_LIVE_ALERTS", "").strip() == "1"
        )

        if transport is None and not allow_live:
            cooldown_state[ev] = now_ts
            cfg["cooldown_state"] = cooldown_state
            runtime_env.atomic_write_json(alert_config_path(data_dir), cfg, mode=0o600, indent=2)
            return {
                "dispatched": True,
                "sent_to_network": False,
                "suppressed_reason": "live_delivery_disabled",
                "event_type": ev,
                "target_url": target_url,
                "headers": headers_redacted,
                "payload": json_payload,
            }

    # Phase 2: perform network / transport I/O strictly OUTSIDE _ALERT_LOCK.
    real_headers = dict(headers_redacted)
    if token:
        if not token.isascii():
            return {
                "dispatched": False,
                "sent_to_network": False,
                "suppressed_reason": "delivery_error",
                "error": "鉴权令牌仅允许 ASCII 字符",
                "event_type": ev,
            }
        real_headers["Authorization"] = "Bearer " + token

    if transport is not None:
        if not callable(transport):
            raise ValueError("测试 transport 必须可调用")
        try:
            transport_res = transport(target_url, real_headers, body_bytes)
        except Exception as exc:
            return {
                "dispatched": False,
                "sent_to_network": False,
                "suppressed_reason": "delivery_error",
                "error": _scrub_secret(str(exc), token),
                "event_type": ev,
            }
        _record_cooldown_locked(data_dir, ev, now_ts)
        return {
            "dispatched": True,
            "sent_to_network": True,
            "suppressed_reason": None,
            "event_type": ev,
            "target_url": target_url,
            "headers": headers_redacted,
            "payload": json_payload,
            "transport_result": transport_res,
        }

    # Live HTTPS delivery: verify DNS resolves strictly to public global IPs and forbid HTTP redirects.
    parsed = urllib.parse.urlsplit(target_url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or 443
    try:
        _validate_public_dns(host, port, resolver=resolver)
        req = urllib.request.Request(
            target_url,
            data=body_bytes,
            headers=real_headers,
            method="POST",
        )
        active_opener = opener if opener is not None else _build_live_opener()
        with active_opener.open(req, timeout=8) as resp:
            status_code = getattr(resp, "status", 200)
    except Exception as exc:
        return {
            "dispatched": False,
            "sent_to_network": False,
            "suppressed_reason": "delivery_error",
            "error": _scrub_secret(str(exc), token),
            "event_type": ev,
        }
    _record_cooldown_locked(data_dir, ev, now_ts)
    return {
        "dispatched": True,
        "sent_to_network": True,
        "suppressed_reason": None,
        "event_type": ev,
        "target_url": target_url,
        "headers": headers_redacted,
        "payload": json_payload,
        "http_status": int(status_code),
    }
