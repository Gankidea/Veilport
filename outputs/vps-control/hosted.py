"""HTTPS reverse-proxy backend; bind to loopback, never expose this HTTP port."""
from collections import OrderedDict
import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import tempfile
import time
import urllib.parse
from http.cookies import SimpleCookie, CookieError

import app
import audit_log
import disaster_archive
import restore_transaction
import runtime_env
import session_store
import totp_auth
import webauthn_auth

from pathlib import Path

ORIGIN = runtime_env.hosted_origin(
    "https://example.com",
    data_dir=Path(os.environ["VPS_CONTROL_DATA"]) if os.environ.get("VPS_CONTROL_DATA") else None,
)
_ANALYTICS_ORIGIN_RE = re.compile(
    r"^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def home_analytics_origin() -> str:
    """Optional cookieless GoatCounter origin for GET / only (disabled by default)."""
    raw = (os.environ.get("VPS_HOME_ANALYTICS_ORIGIN") or "").strip().lower().rstrip("/")
    if not raw:
        return ""
    return raw if _ANALYTICS_ORIGIN_RE.fullmatch(raw) else ""


HOME_CUSTOM_FILENAME = "home.custom.html"
HOME_CUSTOM_MAX_BYTES = 512 * 1024


def render_home_html() -> tuple[bytes, dict]:
    raw = None
    try:
        if not app.DATA.is_symlink():
            custom = app.DATA / HOME_CUSTOM_FILENAME
            if custom.is_file() and not custom.is_symlink() and custom.stat().st_size <= HOME_CUSTOM_MAX_BYTES:
                raw = custom.read_bytes()
    except OSError:
        raw = None
    if raw is None:
        raw = (app.BASE / "web" / "home.html").read_bytes()
    cfg = app.home_ui.load_home_ui(app.DATA)
    if app.home_ui.is_customized(cfg):
        pub = app.home_ui.public_home_ui(cfg)
        safe_json = json.dumps(pub, ensure_ascii=False).replace("<", "\\u003c")
        embed = f'  <script id="home-ui-data" type="application/json">{safe_json}</script>\n</body>'.encode("utf-8")
        raw = raw.replace(b"</body>", embed, 1)
    analytics_origin = home_analytics_origin()
    if not analytics_origin:
        return raw, {}
    snippet = (
        f'  <script data-goatcounter="{analytics_origin}/count" async '
        f'src="{analytics_origin}/count.js"></script>\n</head>'
    ).encode("utf-8")
    patched = raw.replace(b"</head>", snippet, 1)
    csp = (
        f"default-src 'self'; img-src 'self' data: {analytics_origin}; style-src 'self'; "
        f"script-src 'self' {analytics_origin}; connect-src 'self' {analytics_origin}; "
        f"frame-ancestors 'none'"
    )
    return patched, {"Content-Security-Policy": csp}
AUTH = app.DATA / "admin.json"
COOKIE = "__Host-vps_session"
SESSIONS = {}
_HYDRATED_DATA_DIR = None
ATTEMPTS = {}
TOTP_ATTEMPTS = {}
TOTP_PROMPT_ATTEMPTS = {}
TOTP_PROMPT_AUDIT_LAST = {}
SENSITIVE_OP_ATTEMPTS = {}
PASSKEY_LOGIN_CHALLENGES = OrderedDict()
PASSKEY_REGISTER_CHALLENGES = OrderedDict()
PASSKEY_LOGIN_ATTEMPTS = {}
PASSKEY_OPTIONS_ATTEMPTS = {}
PASSKEY_CHALLENGE_TTL_SEC = 120
PASSKEY_LOGIN_CHALLENGE_MAX = 64
PASSKEY_REGISTER_CHALLENGE_MAX = 16
AUTH_LOCK = threading.Lock()
ALERT_ASYNC_DISPATCH = True
_ALERT_THREADS = []
_ALERT_THREADS_LOCK = threading.Lock()
DISASTER_LOCK = threading.Lock()
DISASTER_ATTEMPTS = {}
DISASTER_RESTORE_TICKETS = {}
DISASTER_LIMIT = 100 * 1024 * 1024
DISASTER_UPLOAD_DEADLINE_SEC = 180.0
DISASTER_CHUNK_TIMEOUT_SEC = 30.0
DISASTER_EARLY_DRAIN_LIMIT = 65536
DISASTER_ATTEMPT_WINDOW_SEC = 900
DISASTER_ATTEMPT_SESSION_MAX = 5
DISASTER_ATTEMPT_IP_MAX = 10
DISASTER_ATTEMPT_KEY_CAP = 512
SESSION_SECONDS = session_store.DEFAULT_SESSION_SECONDS
REMEMBER_SESSION_SECONDS = session_store.REMEMBER_SESSION_SECONDS
STATIC_CACHE_CONTROL = "public, max-age=0, must-revalidate"
PRIVATE_STATIC_CACHE_CONTROL = "private, no-cache, must-revalidate"
STATIC_GZIP_MIN_BYTES = 512
DRAIN_OVERSIZED_TIMEOUT_SEC = 2.0
_STATIC_CACHE = {}
_STATIC_CACHE_LOCK = threading.Lock()


def _disaster_export_provider():
    """No production collector is trusted for export yet."""
    return None


def _disaster_restore_provider():
    """No production restore target or backend is registered."""
    return None


def _disaster_node_domains() -> tuple[str, ...]:
    """Return allowed node domains matching disaster_archive (both node. and node- prefixes)."""
    base = (urllib.parse.urlsplit(ORIGIN).hostname or "").strip().lower().rstrip(".")
    override = (os.environ.get("VPS_CONTROL_NODE_DOMAIN") or "").strip().lower().rstrip(".")
    candidates = (f"node.{base}", f"node-{base}")
    if override in candidates:
        return (override,)
    return candidates


def _disaster_primary_node_domain() -> str:
    return _disaster_node_domains()[0]


def _prune_disaster_attempts_locked(now: float) -> None:
    cutoff = now - DISASTER_ATTEMPT_WINDOW_SEC
    for k in list(DISASTER_ATTEMPTS):
        recent = [t for t in DISASTER_ATTEMPTS[k] if t > cutoff]
        if recent:
            DISASTER_ATTEMPTS[k] = recent
        else:
            del DISASTER_ATTEMPTS[k]


def _disaster_rate_limited(ip: str, csrf: str) -> bool:
    key = (ip, csrf)
    now = time.time()
    with AUTH_LOCK:
        _prune_disaster_attempts_locked(now)
        if len(DISASTER_ATTEMPTS.get(key, ())) >= DISASTER_ATTEMPT_SESSION_MAX:
            return True
        ip_total = sum(len(stamps) for k, stamps in DISASTER_ATTEMPTS.items() if isinstance(k, tuple) and k[0] == ip)
        return ip_total >= DISASTER_ATTEMPT_IP_MAX


def _record_disaster_attempt(ip: str, csrf: str) -> None:
    key = (ip, csrf)
    now = time.time()
    with AUTH_LOCK:
        _prune_disaster_attempts_locked(now)
        if key not in DISASTER_ATTEMPTS and len(DISASTER_ATTEMPTS) >= DISASTER_ATTEMPT_KEY_CAP:
            oldest = min(DISASTER_ATTEMPTS, key=lambda k: DISASTER_ATTEMPTS[k][-1] if DISASTER_ATTEMPTS[k] else 0)
            del DISASTER_ATTEMPTS[oldest]
        DISASTER_ATTEMPTS.setdefault(key, []).append(now)


def _static_asset_entry(key: str, raw: bytes) -> dict:
    digest = hashlib.sha256(raw).hexdigest()
    tag = digest[:16]
    cache_key = (key, digest)
    with _STATIC_CACHE_LOCK:
        cached = _STATIC_CACHE.get(cache_key)
        if cached is not None:
            return cached
    gz_bytes = gzip.compress(raw, compresslevel=6) if len(raw) >= STATIC_GZIP_MIN_BYTES else None
    entry = {
        "etag_plain": f'"{tag}"',
        "etag_gzip": f'"{tag}-gz"',
        "gzip_bytes": gz_bytes,
    }
    with _STATIC_CACHE_LOCK:
        if len(_STATIC_CACHE) >= 64:
            _STATIC_CACHE.clear()
        _STATIC_CACHE[cache_key] = entry
    return entry


def _etag_matches(if_none_match: str | None, etag: str) -> bool:
    if not if_none_match:
        return False
    target = etag[2:] if etag.startswith("W/") else etag
    for raw_token in if_none_match.split(","):
        token = raw_token.strip()
        if not token:
            continue
        if token == "*":
            return True
        if token.startswith("W/"):
            token = token[2:].strip()
        if token == target:
            return True
    return False


def _sanitize_ip(raw: str) -> str:
    clean = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw or "")).strip()
    return clean[:64] or "unknown"


def summarize_user_agent(raw: str) -> str:
    """Return a clean, bounded browser/OS summary (<=80 chars) safe for UI and audit display."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return "未知设备"
    low = cleaned.lower()
    if "edg/" in low or "edga/" in low or "edgios/" in low:
        browser = "Edge"
    elif "firefox/" in low or "fxios/" in low:
        browser = "Firefox"
    elif "chrome/" in low or "crios/" in low:
        browser = "Chrome"
    elif "safari/" in low:
        browser = "Safari"
    elif "curl/" in low:
        browser = "curl"
    elif "python" in low:
        browser = "Python 客户端"
    else:
        browser = ""
    if "iphone" in low or "ipad" in low or "cpu os" in low:
        os_name = "iOS"
    elif "android" in low:
        os_name = "Android"
    elif "macintosh" in low or "mac os x" in low:
        os_name = "macOS"
    elif "windows" in low:
        os_name = "Windows"
    elif "linux" in low:
        os_name = "Linux"
    else:
        os_name = ""
    if browser and os_name:
        return f"{browser} / {os_name}"[:80]
    if browser:
        return browser[:80]
    return cleaned[:80]


def _prune_rate_bucket_locked(bucket: dict, now: float, *, window_sec: int = 900) -> None:
    cutoff = now - window_sec
    for key in list(bucket):
        stamps = [stamp for stamp in bucket[key] if stamp > cutoff]
        if stamps:
            bucket[key] = stamps
        else:
            del bucket[key]


def _append_rate_bucket_locked(bucket: dict, key: str, now: float, *, cap: int = 512) -> int:
    if key not in bucket and len(bucket) >= cap:
        oldest = min(bucket, key=lambda k: bucket[k][-1] if bucket[k] else 0)
        del bucket[oldest]
    bucket.setdefault(key, []).append(now)
    return len(bucket[key])


def _passkey_challenge_store(purpose: str) -> tuple[OrderedDict, int]:
    if purpose == "register":
        return PASSKEY_REGISTER_CHALLENGES, PASSKEY_REGISTER_CHALLENGE_MAX
    return PASSKEY_LOGIN_CHALLENGES, PASSKEY_LOGIN_CHALLENGE_MAX


def _prune_passkey_challenges_locked(now: float) -> None:
    for store in (PASSKEY_LOGIN_CHALLENGES, PASSKEY_REGISTER_CHALLENGES):
        for cid in list(store):
            if store[cid]["expires_at"] <= now:
                del store[cid]


def _issue_passkey_challenge_locked(
    *,
    purpose: str,
    rp_id: str,
    origin: str,
    now: float,
    session_id: str | None = None,
    name: str | None = None,
) -> tuple[str, str]:
    _prune_passkey_challenges_locked(now)
    store, cap = _passkey_challenge_store(purpose)
    while len(store) >= cap:
        store.popitem(last=False)
    challenge_id = secrets.token_urlsafe(24)
    challenge = webauthn_auth.b64url_encode(secrets.token_bytes(32))
    store[challenge_id] = {
        "challenge": challenge,
        "purpose": purpose,
        "rp_id": rp_id,
        "origin": origin,
        "session_id": session_id,
        "name": name,
        "created_at": now,
        "expires_at": now + PASSKEY_CHALLENGE_TTL_SEC,
    }
    return challenge_id, challenge


def _consume_passkey_challenge_locked(
    challenge_id: object,
    *,
    purpose: str,
    rp_id: str,
    origin: str,
    now: float,
    session_id: str | None = None,
) -> dict | None:
    """Strictly single-use challenge consumption across isolated login/register queues."""
    _prune_passkey_challenges_locked(now)
    if not isinstance(challenge_id, str) or not challenge_id:
        return None
    primary, _ = _passkey_challenge_store(purpose)
    secondary = PASSKEY_LOGIN_CHALLENGES if purpose == "register" else PASSKEY_REGISTER_CHALLENGES
    entry = primary.pop(challenge_id, None)
    if entry is None:
        # Also destroy if a cross-purpose challenge ID was submitted to the wrong endpoint.
        secondary.pop(challenge_id, None)
        return None
    if entry["expires_at"] <= now:
        return None
    if entry["purpose"] != purpose or entry["rp_id"] != rp_id or entry["origin"] != origin:
        return None
    if purpose == "register":
        expected_sid = entry.get("session_id")
        if not session_id or not isinstance(expected_sid, str) or not hmac.compare_digest(expected_sid, session_id):
            return None
    return entry


def _purge_session_passkey_challenges_locked(session_id: str | None = None) -> None:
    for cid in list(PASSKEY_REGISTER_CHALLENGES):
        entry = PASSKEY_REGISTER_CHALLENGES[cid]
        if session_id is None or entry.get("session_id") == session_id:
            del PASSKEY_REGISTER_CHALLENGES[cid]


def reset_sessions_cache() -> None:
    """Clear in-memory sessions and hydration marker (simulates process restart in tests)."""
    global _HYDRATED_DATA_DIR
    with AUTH_LOCK:
        SESSIONS.clear()
        _HYDRATED_DATA_DIR = None


def _hydrate_sessions_locked(now: float) -> None:
    global _HYDRATED_DATA_DIR
    current_dir = str(app.DATA)
    if _HYDRATED_DATA_DIR == current_dir:
        return
    _HYDRATED_DATA_DIR = current_dir
    loaded = session_store.load_remembered_sessions(app.DATA, now=now)
    if loaded:
        for token_hash, sess in loaded.items():
            SESSIONS.setdefault(token_hash, sess)


def _persist_sessions_locked(now: float) -> bool:
    return bool(session_store.save_remembered_sessions(app.DATA, SESSIONS, now=now))


def _sync_revocation_to_disk_locked(now: float) -> tuple[bool, bool]:
    """Persist sessions after revocation; fall back to safe unlink of regular sessions.json."""
    if _persist_sessions_locked(now):
        return True, False
    if session_store.clear_remembered_sessions_file(app.DATA):
        return True, True
    return False, False


def _evict_sessions_if_needed_locked(now: float, *, max_sessions: int = session_store.MAX_SESSIONS) -> bool:
    removed_remembered = False
    for key in list(SESSIONS):
        if SESSIONS[key]["expires"] <= now:
            if SESSIONS[key].get("remembered"):
                removed_remembered = True
            DISASTER_RESTORE_TICKETS.pop(SESSIONS[key].get("csrf"), None)
            del SESSIONS[key]
    while len(SESSIONS) >= max_sessions:
        victim_key = min(
            SESSIONS,
            key=lambda k: (SESSIONS[k].get("last_seen", 0), SESSIONS[k].get("created_at", 0)),
        )
        if SESSIONS[victim_key].get("remembered"):
            removed_remembered = True
        DISASTER_RESTORE_TICKETS.pop(SESSIONS[victim_key].get("csrf"), None)
        del SESSIONS[victim_key]
    return removed_remembered


def _revoke_other_sessions_with_sync_locked(current_session: dict, *, now: float | None = None) -> tuple[int, bool, bool]:
    if not any(v is current_session for v in SESSIONS.values()):
        return 0, True, False
    revoked = 0
    for key in list(SESSIONS):
        if SESSIONS[key] is not current_session:
            DISASTER_RESTORE_TICKETS.pop(SESSIONS[key].get("csrf"), None)
            _purge_session_passkey_challenges_locked(SESSIONS[key].get("id"))
            del SESSIONS[key]
            revoked += 1
    if revoked > 0:
        ok, unlinked = _sync_revocation_to_disk_locked(time.time() if now is None else now)
        return revoked, ok, unlinked
    return 0, True, False


def _revoke_other_sessions_locked(current_session: dict, *, now: float | None = None) -> int:
    revoked, _, _ = _revoke_other_sessions_with_sync_locked(current_session, now=now)
    return revoked


def _run_security_alert_sync(data_dir, event_type: str, title: str, message: str, *, severity: str = "warning", ip: str = ""):
    try:
        res = app.alert_config.dispatch_alert_event(
            data_dir,
            event_type,
            title,
            message,
            severity=severity,
        )
        if res.get("dispatched"):
            audit_log.record_event(
                data_dir,
                "alert.dispatch",
                actor="system",
                ip=ip,
                target=event_type,
                ok=True,
                detail=f"告警事件已处理（network={bool(res.get('sent_to_network'))}, reason={res.get('suppressed_reason') or 'sent'}）",
            )
    except Exception:
        pass


def wait_pending_alerts(timeout: float = 2.0) -> None:
    """Join any in-flight background alert dispatch threads (for deterministic tests)."""
    with _ALERT_THREADS_LOCK:
        pending = [t for t in _ALERT_THREADS if t.is_alive()]
    deadline = time.monotonic() + max(0.1, float(timeout))
    for thread in pending:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        thread.join(timeout=rem)


def _dispatch_security_alert(event_type: str, title: str, message: str, *, severity: str = "warning", ip: str = "", async_dispatch: bool | None = None):
    data_dir = app.DATA
    use_async = ALERT_ASYNC_DISPATCH if async_dispatch is None else bool(async_dispatch)
    if not use_async:
        _run_security_alert_sync(data_dir, event_type, title, message, severity=severity, ip=ip)
        return None
    thread = threading.Thread(
        target=_run_security_alert_sync,
        args=(data_dir, event_type, title, message),
        kwargs={"severity": severity, "ip": ip},
        name="alert-dispatch",
        daemon=True,
    )
    with _ALERT_THREADS_LOCK:
        _ALERT_THREADS[:] = [t for t in _ALERT_THREADS if t.is_alive()][-32:]
        _ALERT_THREADS.append(thread)
    thread.start()
    return thread


def password_record(password):
    salt = secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()
    return {"salt": salt, "hash": digest}


def verify_password(password, record):
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(record["salt"]), n=16384, r=8, p=1).hex()
    return hmac.compare_digest(digest, record["hash"])


def subscription_node(token):
    import subscription_routes
    return subscription_routes.resolve(token)


def _format_subscription(node, fmt, address=None):
    if address == "ip" or (address is None and fmt == "shadowrocket"):
        node = app.client_export.numeric_node(node, data_dir=app.DATA)
    elif address not in (None, "original"):
        raise ValueError("不支持的地址类型")
    user = node["users"][0]
    if fmt == "mihomo":
        return app.mihomo_profile(node, user).encode(), "text/yaml; charset=utf-8"
    if fmt == "singbox":
        return app.singbox_profile(node, user).encode(), "application/json; charset=utf-8"
    if fmt == "vless":
        return ("\n".join(app.client_export.share_uris(node, user)) + "\n").encode(), "text/plain; charset=utf-8"
    if fmt != "shadowrocket":
        raise ValueError("不支持的订阅格式")
    return base64.b64encode(("\n".join(app.client_export.share_uris(node, user)) + "\n").encode()), "text/plain; charset=utf-8"


def _maybe_gzip(raw: bytes, accept_encoding: str, extra: dict) -> bytes:
    if len(raw) >= 4096 and "gzip" in (accept_encoding or "").lower():
        raw = gzip.compress(raw, compresslevel=6)
        extra["Content-Encoding"] = "gzip"
        extra["Vary"] = "Accept-Encoding"
    return raw


def render_sub_portal(node, token):
    user = node["users"][0]
    rocket = app.client_export.numeric_node(node, data_dir=app.DATA)
    sub_url = ORIGIN.rstrip("/") + "/sub/" + token
    vless_uri = app.share_uri(node, user)
    usage = user.get("usage") or {}
    rules_meta = app.client_export.shadowrocket_rules_status(app.DATA)
    sub_ui = app.panel_prefs.public_subscription_ui(app.panel_prefs.load_prefs(app.DATA))
    payload = {
        "user_name": user["name"],
        "note": user.get("note", ""),
        "node_name": node["name"],
        "subscription_ui": sub_ui,
        "endpoint": node["endpoint"],
        "ipv6_endpoint": app.client_export.ipv6_endpoint_of(node) or "",
        "rocket_endpoint": rocket["endpoint"],
        "rocket_ipv6_endpoint": app.client_export.ipv6_endpoint_of(rocket) or "",
        "port": node["port"],
        "sni": node["sni"],
        "monitor_enabled": bool(node.get("monitor_enabled") and user.get("monitor", True)),
        "uplink": int(usage.get("uplink", 0) or 0),
        "downlink": int(usage.get("downlink", 0) or 0),
        "today_total": int(usage.get("today_total", 0) or 0),
        "last_24h_total": int(usage.get("last_24h_total", 0) or 0),
        "last_7d_total": int(usage.get("last_7d_total", 0) or 0),
        "last_30d_total": int(usage.get("last_30d_total", 0) or 0),
        "quota_gb": float(user.get("quota_gb", 0) or 0),
        "expires_at": user.get("expires_at"),
        "enforced_suspended": bool(user.get("enforced_suspended")),
        "enforced_reason": user.get("enforced_reason") or "",
        "sub_url": sub_url,
        "mihomo_url": sub_url + "?format=mihomo",
        "singbox_url": sub_url + "?format=singbox",
        "rules_url": sub_url + "?format=sr-rules",
        "rules_source": rules_meta.get("source") or "johnshall-sr_top500_whitelist_ad",
        "rules_build_time": rules_meta.get("build_time") or "",
        "rules_updated_at": int(rules_meta.get("updated_at") or 0),
        "rules_checked_at": rules_meta["checked_at"],
        "rules_status": rules_meta["status"],
        "vless_uri": vless_uri,
        "numeric_vless_uri": app.share_uri(rocket, user) if rocket["endpoint"] != node["endpoint"] else "",
    }
    safe_json = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c")
    page = (app.BASE / "web/sub.html").read_text(encoding="utf-8")
    return page.replace("__SUB_DATA__", safe_json).encode("utf-8")


def render_panel_html():
    page = (app.BASE / "web/index.html").read_text(encoding="utf-8")
    page = re.sub(r'<form id="host-form".*?</form>', "", page, count=1, flags=re.S)
    page = re.sub(r'href="/([^"]+\.css)"', r'href="/panel/\1"', page)
    page = re.sub(r'src="/([^"]+\.js)"', r'src="/panel/\1"', page)
    page = (page
            .replace('<body>', '<body data-hosted="true">')
            .replace('</head>', '<link rel="stylesheet" href="/panel/hosted.css"></head>'))
    return page


class HostedHandler(app.Handler):
    local_enrollment = False

    def trusted(self):
        return (self.client_address[0] in ("127.0.0.1", "::1") and
                self.headers.get("Host") == urllib.parse.urlsplit(ORIGIN).netloc and
                self.headers.get("X-Forwarded-Proto") == "https")

    def valid_origin(self, origin):
        return origin == ORIGIN

    def _extract_cookie_token(self) -> str:
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            return cookies[COOKIE].value if COOKIE in cookies else ""
        except CookieError:
            return ""

    def _lookup_session_locked(self, value: str, now: float):
        if not value:
            return None
        _hydrate_sessions_locked(now)
        key = hashlib.sha256(value.encode("utf-8")).hexdigest()
        sess = SESSIONS.get(key)
        if sess and sess["expires"] > now:
            now_int = int(now)
            sess["last_seen"] = now_int
            if sess.get("remembered"):
                last_flushed = int(sess.get("last_persisted_seen") or 0)
                if now_int - last_flushed >= session_store.LAST_SEEN_FLUSH_INTERVAL:
                    if _persist_sessions_locked(now):
                        sess["last_persisted_seen"] = now_int
            return sess
        if sess is not None:
            was_remembered = bool(sess.get("remembered"))
            DISASTER_RESTORE_TICKETS.pop(sess.get("csrf"), None)
            SESSIONS.pop(key, None)
            if was_remembered:
                _sync_revocation_to_disk_locked(now)
        return None

    def session(self):
        value = self._extract_cookie_token()
        if not value:
            return None
        now = time.time()
        with AUTH_LOCK:
            return self._lookup_session_locked(value, now)

    def _public_sessions_locked(self, current_session: dict) -> list[dict]:
        now = time.time()
        removed_remembered = False
        for key in list(SESSIONS):
            if SESSIONS[key]["expires"] <= now:
                if SESSIONS[key].get("remembered"):
                    removed_remembered = True
                DISASTER_RESTORE_TICKETS.pop(SESSIONS[key].get("csrf"), None)
                del SESSIONS[key]
        if removed_remembered:
            _sync_revocation_to_disk_locked(now)
        rows = []
        for sess in SESSIONS.values():
            rows.append({
                "id": sess.get("id") or "",
                "created_at": int(sess.get("created_at") or 0),
                "last_seen": int(sess.get("last_seen") or sess.get("created_at") or 0),
                "expires_at": int(sess.get("expires") or 0),
                "remembered": bool(sess.get("remembered")),
                "ip": sess.get("ip") or "unknown",
                "ua_summary": sess.get("ua_summary") or "未知设备",
                "current": sess is current_session,
            })
        rows.sort(key=lambda item: (not item["current"], -item["last_seen"]))
        return rows

    def authorized(self):
        value = self._extract_cookie_token()
        if not value:
            return None
        csrf_header = self.headers.get("X-CSRF-Token", "")
        now = time.time()
        with AUTH_LOCK:
            sess = self._lookup_session_locked(value, now)
            if sess and hmac.compare_digest(csrf_header, sess["csrf"]):
                return sess
        return None

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        if getattr(self, "set_cookie", None):
            self.send_header("Set-Cookie", self.set_cookie)
        super().end_headers()

    def redirect(self, target):
        self.send_response(303)
        self.send_header("Location", target)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def page(self, name):
        value = (app.BASE / "web" / name).read_bytes()
        self.send(200, value, "text/html; charset=utf-8")

    def send_static(
        self,
        raw: bytes,
        content_type: str,
        *,
        key: str = "",
        compressible: bool = True,
        cache_control: str = STATIC_CACHE_CONTROL,
        extra_headers: dict | None = None,
    ):
        entry = _static_asset_entry(key, raw)
        accept = (self.headers.get("Accept-Encoding") or "").lower()
        use_gzip = compressible and entry["gzip_bytes"] is not None and "gzip" in accept
        etag = entry["etag_gzip"] if use_gzip else entry["etag_plain"]
        extra = {
            "Cache-Control": cache_control,
            "ETag": etag,
            **(extra_headers or {}),
        }
        if compressible:
            extra["Vary"] = "Accept-Encoding"
        if _etag_matches(self.headers.get("If-None-Match"), etag):
            return self.send(304, b"", content_type, extra_headers=extra)
        payload = entry["gzip_bytes"] if use_gzip else raw
        if use_gzip:
            extra["Content-Encoding"] = "gzip"
        return self.send(200, payload, content_type, extra_headers=extra)

    def do_GET(self):
        if not self.trusted():
            return self.send(403, {"error": "访问地址不受支持"})
        path = urllib.parse.urlsplit(self.path).path
        if path == "/":
            home_bytes, home_extra = render_home_html()
            return self.send_static(home_bytes, "text/html; charset=utf-8", key="home.html", extra_headers=home_extra)
        if path == "/api/public/home-ui":
            return self.send(200, {"ok": True, "data": app.home_ui.public_home_ui(app.DATA)})
        if path == "/robots.txt":
            return self.send_static(b"User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8", key="robots.txt", compressible=False)
        if path in ("/home.css", "/home.js", "/home-theme.js", "/theme-controls.js"):
            name = path.lstrip("/")
            ctype = "text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8"
            return self.send_static((app.BASE / "web" / name).read_bytes(), ctype, key=name)
        if path == "/panel":
            return self.redirect("/panel/")
        if path == "/panel/login":
            return self.page("login.html") if not self.session() else self.redirect("/panel/")
        if path == "/panel/api/session":
            session = self.session()
            return self.send(200, {"ok": True, "data": {"csrf": session["csrf"]}}) if session else self.send(401, {"error": "请先登录"})
        if path == "/panel/api/totp/status":
            if not self.session():
                return self.send(401, {"error": "请先登录"})
            try:
                data = totp_auth.get_status(app.DATA)
            except totp_auth.TotpConfigError as err:
                return self.send(503, {"ok": False, "error": str(err)})
            return self.send(200, {"ok": True, "data": data})
        if path == "/panel/api/passkeys/available":
            try:
                rp_id, _ = self._passkey_rp_origin()
            except ValueError:
                return self.send(200, {"ok": True, "available": False})
            try:
                available = webauthn_auth.has_passkeys_for_rp(app.DATA, rp_id)
            except webauthn_auth.PasskeyConfigError as err:
                return self.send(503, {"ok": False, "error": str(err)})
            return self.send(200, {"ok": True, "available": bool(available)})
        if path == "/panel/api/passkeys":
            if not self.session():
                return self.send(401, {"error": "请先登录"})
            try:
                rows = webauthn_auth.list_passkeys(app.DATA)
            except webauthn_auth.PasskeyConfigError as err:
                return self.send(503, {"ok": False, "error": str(err)})
            return self.send(200, {"ok": True, "data": {"passkeys": rows, "max_passkeys": webauthn_auth.MAX_PASSKEYS}})
        if path == "/panel/api/sessions":
            session = self.session()
            if not session:
                return self.send(401, {"error": "请先登录"})
            with AUTH_LOCK:
                rows = self._public_sessions_locked(session)
            return self.send(200, {"ok": True, "data": {"sessions": rows}})
        if path == "/panel/api/audit":
            if not self.session():
                return self.send(401, {"error": "请先登录"})
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            raw_limit = qs.get("limit", ["50"])[0]
            event_prefix = qs.get("event", [""])[0]
            q = qs.get("q", [""])[0]
            try:
                events = audit_log.query_events(app.DATA, limit=raw_limit, event_prefix=event_prefix, q=q)
            except (ValueError, OSError) as err:
                return self.send(400, {"ok": False, "error": str(err)})
            return self.send(200, {"ok": True, "data": {"events": events}})
        if path == "/panel/api/disaster/export-capability":
            if not self.session():
                return self.send(401, {"error": "请先登录"})
            return self.send(200, {"ok": True, "data": {"available": _disaster_export_provider() is not None}})
        if path == "/panel/api/disaster/restore-capability":
            if not self.session():
                return self.send(401, {"error": "请先登录"})
            provider = _disaster_restore_provider()
            return self.send(200, {"ok": True, "data": {"available": provider is not None, "target": provider[0] if provider else None}})
        if path in ("/panel/hosted.css", "/panel/login.js", "/panel/home-theme.js", "/panel/theme-controls.js"):
            name = path.rsplit("/", 1)[1]
            ctype = "text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8"
            return self.send_static(
                (app.BASE / "web" / name).read_bytes(),
                ctype,
                key=name,
                cache_control=PRIVATE_STATIC_CACHE_CONTROL,
            )
        if path in ("/sub-assets/hosted.css", "/sub-assets/home-theme.js", "/sub-assets/theme-controls.js", "/sub-assets/style.css", "/sub-assets/qrcode.js", "/sub-assets/sub.js"):
            name = path.rsplit("/", 1)[1]
            ctype = "text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8"
            return self.send_static((app.BASE / "web" / name).read_bytes(), ctype, key=name)
        if path == "/sub-assets/shadowrocket.conf":
            text, meta = app.client_export.get_shadowrocket_rules_payload(
                app.DATA, allow_fetch=True, include_custom_prefs=False
            )
            raw = text.encode("utf-8")
            extra = {
                "Content-Disposition": 'inline; filename="sr_top500_whitelist_ad.conf"',
                "X-Rules-Source": str(meta.get("source") or "builtin-minimal"),
                "X-Rules-Status": meta["status"],
            }
            if meta["checked_at"]:
                extra["X-Rules-Last-Success"] = str(meta["checked_at"])
            if meta.get("build_time"):
                extra["X-Rules-Build-Time"] = str(meta["build_time"])
            raw = _maybe_gzip(raw, self.headers.get("Accept-Encoding") or "", extra)
            return self.send(200, raw, "text/plain; charset=utf-8", extra_headers=extra)
        if path.startswith("/sub/"):
            token = path.removeprefix("/sub/")
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
                return self.send(404, {"error": "订阅不存在或已停用"})
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            explicit_fmt = query.get("format", [None])[0]
            try:
                node = subscription_node(token)
                user = node["users"][0]
                if explicit_fmt == "sr-rules":
                    text, meta = app.client_export.get_shadowrocket_rules_payload(
                        app.DATA, allow_fetch=True, include_custom_prefs=True
                    )
                    raw = text.encode("utf-8")
                    extra = {
                        "Content-Disposition": 'inline; filename="sr_top500_whitelist_ad.conf"',
                        "X-Rules-Source": str(meta.get("source") or "builtin-minimal"),
                        "X-Rules-Status": meta["status"],
                    }
                    if meta["checked_at"]:
                        extra["X-Rules-Last-Success"] = str(meta["checked_at"])
                    if meta.get("build_time"):
                        extra["X-Rules-Build-Time"] = str(meta["build_time"])
                    raw = _maybe_gzip(raw, self.headers.get("Accept-Encoding") or "", extra)
                    return self.send(200, raw, "text/plain; charset=utf-8", extra_headers=extra)
                title = urllib.parse.urlsplit(ORIGIN).hostname
                title_b64 = base64.b64encode(title.encode()).decode()
                sub_headers = {
                    "Subscription-Userinfo": app.subscription_userinfo_header(user),
                    "Profile-Update-Interval": "24",
                    "Profile-Title": "base64:" + title_b64,
                    "Content-Disposition": f'attachment; filename="{title}"',
                }
                if explicit_fmt:
                    target_fmt = explicit_fmt
                else:
                    accept = self.headers.get("Accept", "")
                    ua = self.headers.get("User-Agent", "").lower()
                    client_tokens = (
                        "shadowrocket", "clash", "mihomo", "stash", "verge", "flclash",
                        "nyanpasu", "hiddify", "v2ray", "sing-box", "sfa", "sfi", "sfm",
                        "karing", "streisand", "v2box", "nekobox", "nekoray",
                    )
                    if "text/html" in accept and not any(k in ua for k in client_tokens):
                        return self.send(200, render_sub_portal(node, token), "text/html; charset=utf-8")
                    if any(k in ua for k in ("sing-box", "sfa", "sfi", "sfm", "karing")):
                        target_fmt = "singbox"
                    elif any(k in ua for k in ("clash", "mihomo", "stash", "verge", "flclash", "nyanpasu")):
                        target_fmt = "mihomo"
                    else:
                        target_fmt = "shadowrocket"
                body, ctype = _format_subscription(node, target_fmt, query.get("address", [None])[0])
                body = _maybe_gzip(body, self.headers.get("Accept-Encoding") or "", sub_headers)
                return self.send(200, body, ctype, extra_headers=sub_headers)
            except (ValueError, RuntimeError):
                return self.send(404, {"error": "订阅不存在或已停用"})
        if not path.startswith("/panel/"):
            return self.send(404, {"error": "页面不存在"})
        if not self.session():
            return self.redirect("/panel/login")
        if path == "/panel/":
            return self.send(200, render_panel_html().encode("utf-8"), "text/html; charset=utf-8")
        sub_path = path.removeprefix("/panel")
        static_item = app.local_static_paths(app.BASE / "web").get(sub_path)
        if static_item and sub_path != "/":
            return self.send_static(
                (app.BASE / "web" / static_item[0]).read_bytes(),
                static_item[1],
                key=static_item[0],
                cache_control=PRIVATE_STATIC_CACHE_CONTROL,
            )
        self.path = self.path.removeprefix("/panel")
        return super().do_GET()

    def _drain_oversized_body(self, size: int) -> None:
        conn = getattr(self, "connection", None)
        prev_timeout = conn.gettimeout() if conn is not None else None
        try:
            if conn is not None:
                conn.settimeout(DRAIN_OVERSIZED_TIMEOUT_SEC)
            remaining = size
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 8192))
                if not chunk:
                    break
                remaining -= len(chunk)
        except (OSError, TimeoutError):
            pass
        finally:
            if conn is not None:
                try:
                    conn.settimeout(prev_timeout)
                except OSError:
                    pass

    def read_body(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 16384:
            # Drain modest oversized payloads under a short timeout so TCP closes cleanly with FIN instead of RST.
            if 16384 < size <= 65536:
                self._drain_oversized_body(size)
            raise ValueError("请求大小不合法")
        body = json.loads(self.rfile.read(size))
        if not isinstance(body, dict):
            raise ValueError("请求格式错误")
        return body

    def _passkey_rp_origin(self) -> tuple[str, str]:
        return webauthn_auth.derive_rp_and_origin(
            self.headers.get("Host", ""),
            self.headers.get("X-Forwarded-Proto", ""),
        )

    def _issue_session_and_cookie(self, *, remember: bool, ip: str, ua_summary: str, now: float) -> dict:
        ttl = REMEMBER_SESSION_SECONDS if remember else SESSION_SECONDS
        value = secrets.token_urlsafe(32)
        now_int = int(now)
        session = {
            "id": secrets.token_hex(8),
            "csrf": secrets.token_urlsafe(32),
            "remembered": remember,
            "created_at": now_int,
            "last_seen": now_int,
            "last_persisted_seen": now_int if remember else 0,
            "expires": now + ttl,
            "ip": ip,
            "ua_summary": ua_summary,
        }
        with AUTH_LOCK:
            ATTEMPTS.pop(ip, None)
            TOTP_ATTEMPTS.pop(ip, None)
            TOTP_PROMPT_ATTEMPTS.pop(ip, None)
            PASSKEY_LOGIN_ATTEMPTS.pop(ip, None)
            _hydrate_sessions_locked(now)
            evicted_remembered = _evict_sessions_if_needed_locked(now)
            SESSIONS[hashlib.sha256(value.encode("utf-8")).hexdigest()] = session
            if remember or evicted_remembered:
                _persist_sessions_locked(now)
        self.set_cookie = COOKIE + "=" + value + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" + str(ttl)
        return session

    def passkey_login_options(self):
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        now = time.time()
        try:
            content_len = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return self.send(400, {"ok": False, "error": "通行密钥请求格式错误"})
        if content_len > 0:
            try:
                self.read_body()
            except (ValueError, OSError):
                return self.send(400, {"ok": False, "error": "通行密钥请求格式错误"})
        with AUTH_LOCK:
            _prune_rate_bucket_locked(PASSKEY_OPTIONS_ATTEMPTS, now)
            recent = sum(stamp > now - 60 for stamps in PASSKEY_OPTIONS_ATTEMPTS.values() for stamp in stamps)
            if len(PASSKEY_OPTIONS_ATTEMPTS.get(ip, [])) >= 20 or recent >= 60:
                rate_limited = True
            else:
                _append_rate_bucket_locked(PASSKEY_OPTIONS_ATTEMPTS, ip, now)
                rate_limited = False
        if rate_limited:
            audit_log.record_event(app.DATA, "passkey_login_failed", actor="admin", ip=ip, target="passkey", ok=False, detail="通行密钥挑战获取频率超限")
            return self.send(429, {"ok": False, "error": "通行密钥请求过于频繁，请 15 分钟后重试"})
        try:
            rp_id, origin = self._passkey_rp_origin()
        except ValueError as err:
            return self.send(400, {"ok": False, "error": str(err)})
        try:
            if not webauthn_auth.has_passkeys_for_rp(app.DATA, rp_id):
                return self.send(400, {"ok": False, "error": "当前域名尚未注册通行密钥，请使用管理员密码登录"})
        except webauthn_auth.PasskeyConfigError as err:
            return self.send(503, {"ok": False, "error": str(err)})
        with AUTH_LOCK:
            challenge_id, challenge = _issue_passkey_challenge_locked(
                purpose="login",
                rp_id=rp_id,
                origin=origin,
                now=now,
            )
        return self.send(200, {
            "ok": True,
            "data": {
                "challenge_id": challenge_id,
                "publicKey": {
                    "challenge": challenge,
                    "rpId": rp_id,
                    "timeout": 60000,
                    "userVerification": "required",
                    "allowCredentials": [],
                },
            },
        })

    def passkey_login_verify(self):
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        ua_summary = summarize_user_agent(self.headers.get("User-Agent", ""))
        now = time.time()
        with AUTH_LOCK:
            _prune_rate_bucket_locked(PASSKEY_LOGIN_ATTEMPTS, now)
            recent = sum(stamp > now - 60 for stamps in PASSKEY_LOGIN_ATTEMPTS.values() for stamp in stamps)
            rate_limited = len(PASSKEY_LOGIN_ATTEMPTS.get(ip, [])) >= 5 or recent >= 30
        if rate_limited:
            audit_log.record_event(app.DATA, "passkey_login_failed", actor="admin", ip=ip, target="passkey", ok=False, detail="通行密钥登录尝试次数超限")
            return self.send(429, {"ok": False, "error": "通行密钥验证尝试过多，请 15 分钟后重试"})
        try:
            body = self.read_body()
        except (ValueError, OSError):
            return self.send(400, {"ok": False, "error": "通行密钥登录请求格式错误"})
        raw_remember = body.get("remember", False)
        if raw_remember is None:
            remember = False
        elif isinstance(raw_remember, bool):
            remember = raw_remember
        else:
            return self.send(400, {"ok": False, "error": "记住本机参数必须为布尔值"})
        try:
            rp_id, origin = self._passkey_rp_origin()
        except ValueError as err:
            return self.send(400, {"ok": False, "error": str(err)})
        challenge_id = body.get("challenge_id")
        credential = body.get("credential")
        with AUTH_LOCK:
            entry = _consume_passkey_challenge_locked(
                challenge_id,
                purpose="login",
                rp_id=rp_id,
                origin=origin,
                now=now,
            )
        if entry is None:
            with AUTH_LOCK:
                _prune_rate_bucket_locked(PASSKEY_LOGIN_ATTEMPTS, now)
                _append_rate_bucket_locked(PASSKEY_LOGIN_ATTEMPTS, ip, now)
            audit_log.record_event(app.DATA, "passkey_login_failed", actor="admin", ip=ip, target="passkey", ok=False, detail="通行密钥登录挑战无效或已过期")
            return self.send(401, {"ok": False, "error": "通行密钥验证挑战已失效，请重新发起登录"})
        try:
            used_cred = webauthn_auth.authenticate_passkey(
                app.DATA,
                credential=credential,
                expected_challenge=entry["challenge"],
                expected_rp_id=rp_id,
                expected_origin=origin,
                now=int(now),
            )
        except webauthn_auth.PasskeyConfigError as err:
            audit_log.record_event(app.DATA, "passkey_login_failed", actor="admin", ip=ip, target="passkey", ok=False, detail=str(err))
            return self.send(503, {"ok": False, "error": str(err)})
        except webauthn_auth.PasskeyVerificationError as err:
            with AUTH_LOCK:
                _prune_rate_bucket_locked(PASSKEY_LOGIN_ATTEMPTS, now)
                fail_count = _append_rate_bucket_locked(PASSKEY_LOGIN_ATTEMPTS, ip, now)
            audit_log.record_event(app.DATA, "passkey_login_failed", actor="admin", ip=ip, target="passkey", ok=False, detail=str(err))
            if err.sign_count_anomaly:
                _dispatch_security_alert(
                    "login_fail",
                    "通行密钥签名计数器异常告警",
                    f"来源 IP {ip} 使用通行密钥登录时触发签名计数器回退/异常检测，已拦截登录，请立即核查设备安全。",
                    severity="critical",
                    ip=ip,
                )
            elif fail_count >= 3:
                _dispatch_security_alert(
                    "login_fail",
                    "通行密钥连续登录失败告警",
                    f"来源 IP {ip} 连续通行密钥验证失败（15 分钟内已达 {fail_count} 次），请核查后台安全。",
                    severity="warning",
                    ip=ip,
                )
            return self.send(401, {"ok": False, "error": str(err)})
        session = self._issue_session_and_cookie(remember=remember, ip=ip, ua_summary=ua_summary, now=now)
        mode_label = "记住本机 30 天" if remember else "临时会话 12 小时"
        audit_log.record_event(
            app.DATA,
            "passkey_login_success",
            actor="admin",
            ip=ip,
            target=used_cred["name"],
            ok=True,
            detail=f"通行密钥登录成功（{used_cred['name']} / {used_cred['alg']}，{mode_label}，{ua_summary}）",
        )
        return self.send(200, {"ok": True, "data": {"csrf": session["csrf"], "remembered": remember}})

    def passkey_register_options(self, session):
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        now = time.time()
        if self._sensitive_rate_limited(ip, now):
            audit_log.record_event(app.DATA, "passkey_register", actor="admin", ip=ip, target="passkey", ok=False, detail="敏感操作校验尝试过多")
            return self.send(429, {"ok": False, "error": "安全验证尝试过多，请 15 分钟后重试"})
        try:
            body = self.read_body()
        except (ValueError, OSError):
            return self.send(400, {"ok": False, "error": "通行密钥注册请求格式不正确"})
        try:
            with AUTH_LOCK:
                auth_record = json.loads(AUTH.read_text())
        except (ValueError, OSError):
            return self.send(500, {"ok": False, "error": "暂时无法读取管理员凭据，请稍后重试"})
        if not verify_password(body.get("current_password"), auth_record):
            self._record_sensitive_failure(ip, now, label="添加通行密钥")
            audit_log.record_event(app.DATA, "passkey_register", actor="admin", ip=ip, target="passkey", ok=False, detail="当前密码校验失败")
            return self.send(400, {"ok": False, "error": "当前密码不正确"})
        try:
            clean_name = webauthn_auth.sanitize_passkey_name(body.get("name"), default="通行密钥")
            rp_id, origin = self._passkey_rp_origin()
        except ValueError as err:
            return self.send(400, {"ok": False, "error": str(err)})
        try:
            existing_all = webauthn_auth.list_passkeys(app.DATA)
            if len(existing_all) >= webauthn_auth.MAX_PASSKEYS:
                return self.send(400, {"ok": False, "error": f"最多仅可注册 {webauthn_auth.MAX_PASSKEYS} 个通行密钥，请先删除旧凭据"})
            exclude_ids = webauthn_auth.list_credential_ids_for_rp(app.DATA, rp_id)
        except webauthn_auth.PasskeyConfigError as err:
            return self.send(503, {"ok": False, "error": str(err)})
        with AUTH_LOCK:
            now_post = time.time()
            still_alive = any(v is session and v["expires"] > now_post for v in SESSIONS.values())
            if not still_alive:
                return self.send(401, {"ok": False, "error": "登录已过期，请重新登录"})
            challenge_id, challenge = _issue_passkey_challenge_locked(
                purpose="register",
                rp_id=rp_id,
                origin=origin,
                now=now_post,
                session_id=session.get("id"),
                name=clean_name,
            )
        user_id = webauthn_auth.b64url_encode(hashlib.sha256(f"veilport-admin:{rp_id}".encode("utf-8")).digest()[:16])
        self._clear_sensitive_failures(ip)
        return self.send(200, {
            "ok": True,
            "data": {
                "challenge_id": challenge_id,
                "publicKey": {
                    "challenge": challenge,
                    "rp": {"name": "Veilport", "id": rp_id},
                    "user": {"id": user_id, "name": "admin", "displayName": "管理员"},
                    "pubKeyCredParams": [
                        {"type": "public-key", "alg": webauthn_auth.COSE_ALG_ES256},
                        {"type": "public-key", "alg": webauthn_auth.COSE_ALG_RS256},
                    ],
                    "timeout": 60000,
                    "attestation": "none",
                    "authenticatorSelection": {
                        "residentKey": "required",
                        "requireResidentKey": True,
                        "userVerification": "required",
                    },
                    "excludeCredentials": [{"type": "public-key", "id": cid} for cid in exclude_ids],
                },
            },
        })

    def passkey_register_verify(self, session):
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        now = time.time()
        if self._sensitive_rate_limited(ip, now):
            audit_log.record_event(app.DATA, "passkey_register", actor="admin", ip=ip, target="passkey", ok=False, detail="敏感操作校验尝试过多")
            return self.send(429, {"ok": False, "error": "安全验证尝试过多，请 15 分钟后重试"})
        try:
            body = self.read_body()
        except (ValueError, OSError):
            return self.send(400, {"ok": False, "error": "通行密钥注册确认请求格式不正确"})
        try:
            rp_id, origin = self._passkey_rp_origin()
        except ValueError as err:
            return self.send(400, {"ok": False, "error": str(err)})
        challenge_id = body.get("challenge_id")
        credential = body.get("credential")
        with AUTH_LOCK:
            entry = _consume_passkey_challenge_locked(
                challenge_id,
                purpose="register",
                rp_id=rp_id,
                origin=origin,
                now=now,
                session_id=session.get("id"),
            )
        if entry is None:
            self._record_sensitive_failure(ip, now, label="注册通行密钥")
            audit_log.record_event(app.DATA, "passkey_register", actor="admin", ip=ip, target="passkey", ok=False, detail="注册挑战无效、已过期或与当前会话不匹配")
            return self.send(400, {"ok": False, "error": "通行密钥注册挑战已失效或与当前会话不匹配，请重新添加"})
        name_val = entry.get("name") or body.get("name")
        try:
            created = webauthn_auth.add_passkey(
                app.DATA,
                credential=credential,
                expected_challenge=entry["challenge"],
                expected_rp_id=rp_id,
                expected_origin=origin,
                name=name_val,
                now=int(now),
            )
            all_rows = webauthn_auth.list_passkeys(app.DATA)
        except webauthn_auth.PasskeyConfigError as err:
            audit_log.record_event(app.DATA, "passkey_register", actor="admin", ip=ip, target="passkey", ok=False, detail=str(err))
            return self.send(503, {"ok": False, "error": str(err)})
        except (webauthn_auth.PasskeyVerificationError, ValueError) as err:
            self._record_sensitive_failure(ip, now, label="注册通行密钥")
            audit_log.record_event(app.DATA, "passkey_register", actor="admin", ip=ip, target="passkey", ok=False, detail=str(err))
            return self.send(400, {"ok": False, "error": str(err)})
        self._clear_sensitive_failures(ip)
        audit_log.record_event(
            app.DATA,
            "passkey_register",
            actor="admin",
            ip=ip,
            target=created["name"],
            ok=True,
            detail=f"已注册通行密钥（{created['name']} / {created['alg']} / {created['rp_id']}）",
        )
        return self.send(200, {"ok": True, "data": {"passkey": created, "passkeys": all_rows}})

    def passkey_rename(self, session):
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        try:
            body = self.read_body()
        except (ValueError, OSError):
            return self.send(400, {"ok": False, "error": "重命名通行密钥请求格式不正确"})
        if not isinstance(body, dict):
            return self.send(400, {"ok": False, "error": "重命名通行密钥请求格式不正确"})
        cred_id = body.get("id")
        if not isinstance(cred_id, str) or not cred_id.strip():
            return self.send(400, {"ok": False, "error": "请指定要重命名的通行密钥"})
        with AUTH_LOCK:
            now_post = time.time()
            still_alive = any(v is session and v["expires"] > now_post for v in SESSIONS.values())
        if not still_alive:
            return self.send(401, {"ok": False, "error": "登录已过期，请重新登录"})
        try:
            res = webauthn_auth.rename_passkey(app.DATA, cred_id, body.get("name"))
        except webauthn_auth.PasskeyConfigError as err:
            audit_log.record_event(app.DATA, "passkey_rename", actor="admin", ip=ip, target="passkey", ok=False, detail=str(err))
            return self.send(503, {"ok": False, "error": str(err)})
        except KeyError:
            return self.send(404, {"ok": False, "error": "指定的通行密钥不存在或已被删除"})
        except ValueError as err:
            return self.send(400, {"ok": False, "error": str(err)})
        updated = res["passkey"]
        if res["changed"]:
            audit_log.record_event(
                app.DATA,
                "passkey_rename",
                actor="admin",
                ip=ip,
                target=updated["name"],
                ok=True,
                detail=f"已重命名通行密钥（「{res['previous_name']}」→「{updated['name']}」 / {updated['alg']} / {updated['rp_id']}）",
            )
        return self.send(200, {"ok": True, "data": {"passkey": updated, "passkeys": res["passkeys"]}})

    def passkey_delete(self, session):
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        now = time.time()
        if self._sensitive_rate_limited(ip, now):
            audit_log.record_event(app.DATA, "passkey_delete", actor="admin", ip=ip, target="passkey", ok=False, detail="敏感操作校验尝试过多")
            return self.send(429, {"ok": False, "error": "安全验证尝试过多，请 15 分钟后重试"})
        try:
            body = self.read_body()
        except (ValueError, OSError):
            return self.send(400, {"ok": False, "error": "删除通行密钥请求格式不正确"})
        try:
            with AUTH_LOCK:
                auth_record = json.loads(AUTH.read_text())
        except (ValueError, OSError):
            return self.send(500, {"ok": False, "error": "暂时无法读取管理员凭据，请稍后重试"})
        if not verify_password(body.get("current_password"), auth_record):
            self._record_sensitive_failure(ip, now, label="删除通行密钥")
            audit_log.record_event(app.DATA, "passkey_delete", actor="admin", ip=ip, target="passkey", ok=False, detail="当前密码校验失败")
            return self.send(400, {"ok": False, "error": "当前密码不正确"})
        cred_id = body.get("id")
        if not isinstance(cred_id, str) or not cred_id.strip():
            return self.send(400, {"ok": False, "error": "请指定要删除的通行密钥"})
        with AUTH_LOCK:
            now_post = time.time()
            still_alive = any(v is session and v["expires"] > now_post for v in SESSIONS.values())
        if not still_alive:
            return self.send(401, {"ok": False, "error": "登录已过期，请重新登录"})
        try:
            removed = webauthn_auth.delete_passkey(app.DATA, cred_id)
            all_rows = webauthn_auth.list_passkeys(app.DATA)
        except webauthn_auth.PasskeyConfigError as err:
            audit_log.record_event(app.DATA, "passkey_delete", actor="admin", ip=ip, target="passkey", ok=False, detail=str(err))
            return self.send(503, {"ok": False, "error": str(err)})
        except KeyError:
            return self.send(404, {"ok": False, "error": "指定的通行密钥不存在或已被删除"})
        self._clear_sensitive_failures(ip)
        audit_log.record_event(
            app.DATA,
            "passkey_delete",
            actor="admin",
            ip=ip,
            target=removed["name"],
            ok=True,
            detail=f"已删除通行密钥（{removed['name']} / {removed['alg']} / {removed['rp_id']}）",
        )
        return self.send(200, {"ok": True, "data": {"deleted_id": removed["id"], "passkeys": all_rows}})

    def login(self):
        body = self.read_body()
        raw_remember = body.get("remember", False)
        if raw_remember is None:
            remember = False
        elif isinstance(raw_remember, bool):
            remember = raw_remember
        else:
            return self.send(400, {"ok": False, "error": "记住本机参数必须为布尔值"})
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        ua_summary = summarize_user_agent(self.headers.get("User-Agent", ""))
        now = time.time()
        alert_trigger = None
        audit_payload = None

        # Step 1: short lock to prune rate buckets, check password rate limit, and read auth record.
        with AUTH_LOCK:
            for bucket in (ATTEMPTS, TOTP_ATTEMPTS, TOTP_PROMPT_ATTEMPTS):
                _prune_rate_bucket_locked(bucket, now)
            recent = sum(stamp > now - 60 for stamps in ATTEMPTS.values() for stamp in stamps)
            if len(ATTEMPTS.get(ip, [])) >= 5 or recent >= 30:
                audit_payload = ("login.fail", False, "登录频率超限")
                rate_limited = True
                auth_record = None
            else:
                rate_limited = False
                auth_record = json.loads(AUTH.read_text())
        if rate_limited:
            audit_log.record_event(app.DATA, audit_payload[0], actor="admin", ip=ip, target="admin", ok=False, detail=audit_payload[2])
            return self.send(429, {"error": "登录尝试过多，请 15 分钟后重试"})

        # Step 2: perform CPU-intensive scrypt password verification OUTSIDE AUTH_LOCK.
        valid = (body.get("username") == "admin") and verify_password(body.get("password"), auth_record)
        if not valid:
            with AUTH_LOCK:
                _prune_rate_bucket_locked(ATTEMPTS, now)
                fail_count = _append_rate_bucket_locked(ATTEMPTS, ip, now)
            audit_log.record_event(app.DATA, "login.fail", actor="admin", ip=ip, target="admin", ok=False, detail="用户名或密码错误")
            if fail_count >= 3:
                _dispatch_security_alert(
                    "login_fail",
                    "管理员登录连续失败告警",
                    f"来源 IP {ip} 连续密码认证失败（15 分钟内已达 {fail_count} 次），请核查后台安全。",
                    severity="warning",
                    ip=ip,
                )
            return self.send(401, {"error": "用户名或密码错误"})

        # Step 3: fail-closed 2FA status check (corrupt/unreadable totp.json raises TotpConfigError -> HTTP 503).
        try:
            totp_enabled = totp_auth.is_enabled(app.DATA)
        except totp_auth.TotpConfigError as err:
            audit_log.record_event(app.DATA, "login.fail", actor="admin", ip=ip, target="admin", ok=False, detail=str(err))
            return self.send(503, {"ok": False, "error": "双重验证配置异常，已拒绝登录"})

        totp_code = str(body.get("totp_code") or "").strip() if body.get("totp_code") is not None else ""
        method = None
        if totp_enabled:
            with AUTH_LOCK:
                for bucket in (TOTP_ATTEMPTS, TOTP_PROMPT_ATTEMPTS):
                    _prune_rate_bucket_locked(bucket, now)
                totp_recent = sum(stamp > now - 60 for stamps in TOTP_ATTEMPTS.values() for stamp in stamps)
                prompt_recent = sum(stamp > now - 60 for stamps in TOTP_PROMPT_ATTEMPTS.values() for stamp in stamps)
                if len(TOTP_ATTEMPTS.get(ip, [])) >= 5 or totp_recent >= 30:
                    totp_state = "totp_rate_limited"
                elif not totp_code:
                    if len(TOTP_PROMPT_ATTEMPTS.get(ip, [])) >= 10 or prompt_recent >= 60:
                        totp_state = "prompt_rate_limited"
                    else:
                        _append_rate_bucket_locked(TOTP_PROMPT_ATTEMPTS, ip, now)
                        last_audit = TOTP_PROMPT_AUDIT_LAST.get(ip, 0.0)
                        should_audit_prompt = (now - last_audit) >= 60.0
                        if should_audit_prompt:
                            if len(TOTP_PROMPT_AUDIT_LAST) >= 512 and ip not in TOTP_PROMPT_AUDIT_LAST:
                                oldest_k = min(TOTP_PROMPT_AUDIT_LAST, key=TOTP_PROMPT_AUDIT_LAST.get)
                                del TOTP_PROMPT_AUDIT_LAST[oldest_k]
                            TOTP_PROMPT_AUDIT_LAST[ip] = now
                        totp_state = "prompt_audit" if should_audit_prompt else "prompt_silent"
                else:
                    totp_state = "verify_code"
            if totp_state in ("totp_rate_limited", "prompt_rate_limited"):
                audit_log.record_event(app.DATA, "login.fail", actor="admin", ip=ip, target="admin", ok=False, detail="双重验证尝试次数超限")
                return self.send(429, {"ok": False, "totp_required": True, "error": "双重验证尝试过多，请 15 分钟后重试"})
            if totp_state in ("prompt_audit", "prompt_silent"):
                if totp_state == "prompt_audit":
                    audit_log.record_event(app.DATA, "login.totp_required", actor="admin", ip=ip, target="admin", ok=True, detail="密码校验通过，等待双重验证")
                return self.send(401, {"ok": False, "totp_required": True, "error": "请输入双重验证动态码或一次性恢复码"})

            # Verify TOTP or recovery code OUTSIDE AUTH_LOCK (scrypt recovery check also runs outside _TOTP_LOCK).
            try:
                ok_2fa, method = totp_auth.verify_login_code(app.DATA, totp_code)
            except totp_auth.TotpConfigError as err:
                audit_log.record_event(app.DATA, "login.fail", actor="admin", ip=ip, target="admin", ok=False, detail=str(err))
                return self.send(503, {"ok": False, "error": "双重验证配置异常，已拒绝登录"})
            if not ok_2fa:
                with AUTH_LOCK:
                    _prune_rate_bucket_locked(TOTP_ATTEMPTS, now)
                    t_fails = _append_rate_bucket_locked(TOTP_ATTEMPTS, ip, now)
                audit_log.record_event(app.DATA, "login.fail", actor="admin", ip=ip, target="admin", ok=False, detail="双重验证码或一次性恢复码错误")
                if t_fails >= 3:
                    _dispatch_security_alert(
                        "login_fail",
                        "管理员双重验证连续失败告警",
                        f"来源 IP {ip} 连续双重验证失败（15 分钟内已达 {t_fails} 次），请核查账号安全。",
                        severity="warning",
                        ip=ip,
                    )
                return self.send(401, {"ok": False, "totp_required": True, "error": "双重验证码或一次性恢复码不正确"})

        # Step 4: issue session under short AUTH_LOCK, evicting LRU by last_seen if at cap.
        session = self._issue_session_and_cookie(remember=remember, ip=ip, ua_summary=ua_summary, now=now)
        mode_label = "记住本机 30 天" if remember else "临时会话 12 小时"
        if totp_enabled:
            label = "一次性恢复码" if method == "recovery" else "TOTP 动态码"
            detail = f"管理员登录成功（{mode_label}，双重验证：{label}，{ua_summary}）"
        else:
            detail = f"管理员登录成功（{mode_label}，{ua_summary}）"
        audit_log.record_event(app.DATA, "login.ok", actor="admin", ip=ip, target="admin", ok=True, detail=detail)
        return self.send(200, {"ok": True, "data": {"csrf": session["csrf"], "remembered": remember}})

    def _drain_small_disaster_body(self) -> None:
        if self.headers.get("Transfer-Encoding"):
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return
        if 0 < size <= DISASTER_EARLY_DRAIN_LIMIT:
            self._drain_oversized_body(size)

    def _disaster_reject(self, status: int, message: str, *, ip: str | None = None, csrf: str | None = None, record: bool = False):
        self._drain_small_disaster_body()
        if record and ip is not None and csrf is not None:
            _record_disaster_attempt(ip, csrf)
        return self.send(status, {"error": message})

    def _disaster_parse_request(self, ip: str, csrf: str, *, require_body: bool, require_target: bool = False):
        if _disaster_rate_limited(ip, csrf):
            self._disaster_reject(429, "验证尝试过多，请稍后重试")
            return None
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._disaster_reject(400, "请求格式或凭据无效", ip=ip, csrf=csrf, record=True)
            return None
        if require_body:
            if not 0 < size <= DISASTER_LIMIT or self.headers.get("Transfer-Encoding"):
                self._disaster_reject(413, "文件大小不合法")
                return None
            if self.headers.get("Content-Type", "").lower() != "application/octet-stream":
                self._disaster_reject(415, "文件格式不受支持")
                return None
        else:
            if self.headers.get("Transfer-Encoding") or size != 0:
                self._disaster_reject(400, "请求格式或凭据无效", ip=ip, csrf=csrf, record=True)
                return None
        try:
            admin = base64.b64decode(self.headers.get("X-Admin-Password", ""), validate=True).decode("utf-8")
            password = base64.b64decode(self.headers.get("X-Archive-Password", ""), validate=True)
            target = (
                base64.b64decode(self.headers.get("X-Restore-Target", ""), validate=True).decode("utf-8")
                if require_target else None
            )
            if not password or len(password) > 256 or any(c in password for c in (b"\n", b"\r", b"\x00")):
                raise ValueError("invalid credentials")
            record = json.loads(AUTH.read_text())
        except (ValueError, TypeError, UnicodeError, OSError, KeyError):
            msg = "凭据、目标或确认无效，请重新验真" if require_target else "请求格式或凭据无效"
            self._disaster_reject(400, msg, ip=ip, csrf=csrf, record=True)
            return None
        if not verify_password(admin, record):
            if require_target:
                self._disaster_reject(400, "凭据、目标或确认无效，请重新验真", ip=ip, csrf=csrf, record=True)
            else:
                self._disaster_reject(401, "当前密码不正确", ip=ip, csrf=csrf, record=True)
            return None
        return size, password, target

    def _disaster_read_upload(self, size: int, cipher) -> None:
        deadline = time.monotonic() + DISASTER_UPLOAD_DEADLINE_SEC
        remaining = size
        while remaining:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("upload deadline exceeded")
            self.connection.settimeout(min(DISASTER_CHUNK_TIMEOUT_SEC, left))
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                raise ValueError("upload interrupted")
            cipher.write(chunk)
            remaining -= len(chunk)

    def disaster_verify(self, session=None):
        # Credentials are base64 UTF-8 headers, never URL parameters or log fields.
        self.close_connection = True
        if session is None:
            session = self.session()
        if not session:
            return self.send(401, {"error": "登录已过期，请重新登录"})
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        csrf = session["csrf"]
        parsed = self._disaster_parse_request(ip, csrf, require_body=True)
        if parsed is None:
            return
        size, password, _ = parsed
        if not DISASTER_LOCK.acquire(blocking=False):
            return self._disaster_reject(429, "已有验真任务进行中")
        try:
            with AUTH_LOCK:
                DISASTER_RESTORE_TICKETS.pop(csrf, None)
            with tempfile.TemporaryFile(mode="w+b") as cipher:
                self._disaster_read_upload(size, cipher)
                cipher.seek(0)
                report = disaster_archive.verify_authenticated_archive(cipher, password, _disaster_node_domains())
                preview = disaster_archive.sanitized_preview(report)
                provider = _disaster_restore_provider()
                if provider:
                    members = tuple(item["name"] for item in report["members"] if restore_transaction._allowed(item["name"]))
                    if members:
                        ticket = secrets.token_urlsafe(32)
                        binding = {"ticket": ticket, "target": provider[0], "members": members,
                                   "digest": restore_transaction._digest(cipher), "expires": time.time() + 300}
                        with AUTH_LOCK:
                            for old in list(DISASTER_RESTORE_TICKETS):
                                if DISASTER_RESTORE_TICKETS[old]["expires"] <= time.time():
                                    del DISASTER_RESTORE_TICKETS[old]
                            if len(DISASTER_RESTORE_TICKETS) >= 128 and csrf not in DISASTER_RESTORE_TICKETS:
                                oldest = min(DISASTER_RESTORE_TICKETS, key=lambda k: DISASTER_RESTORE_TICKETS[k]["expires"])
                                del DISASTER_RESTORE_TICKETS[oldest]
                            DISASTER_RESTORE_TICKETS[csrf] = binding
                        preview["restore"] = {"ticket": ticket, "target": provider[0], "members": members}
            audit_log.record_event(app.DATA, "disaster.verify", actor="admin", ip=ip, target="archive", ok=True, detail="灾备包离线验真通过")
            return self.send(200, {"ok": True, "data": preview})
        except Exception:
            _record_disaster_attempt(ip, csrf)
            audit_log.record_event(app.DATA, "disaster.verify", actor="admin", ip=ip, target="archive", ok=False, detail="灾备包验真失败")
            _dispatch_security_alert("backup_fail", "灾备包验真失败告警", f"来源 IP {ip} 提交的灾备包验真未通过，请核查备份完整性。", severity="warning", ip=ip)
            return self.send(400, {"error": "灾备包验证失败"})
        finally:
            DISASTER_LOCK.release()

    def disaster_restore(self, session=None):
        self.close_connection = True
        provider = _disaster_restore_provider()
        if provider is None:
            return self._disaster_reject(503, "恢复功能尚不可用")
        if session is None:
            session = self.session()
        if not session:
            return self.send(401, {"error": "登录已过期，请重新登录"})
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        csrf = session["csrf"]
        parsed = self._disaster_parse_request(ip, csrf, require_body=True, require_target=True)
        if parsed is None:
            return
        size, password, target = parsed
        with AUTH_LOCK:
            binding = DISASTER_RESTORE_TICKETS.get(csrf)
        if (not binding or binding["expires"] < time.time() or
                not hmac.compare_digest(binding["ticket"], self.headers.get("X-Restore-Ticket", "")) or
                not hmac.compare_digest(binding["target"].encode(), target.encode()) or provider[0] != target):
            return self._disaster_reject(400, "凭据、目标或确认无效，请重新验真", ip=ip, csrf=csrf, record=True)
        if not DISASTER_LOCK.acquire(blocking=False):
            return self._disaster_reject(429, "已有灾备任务进行中")
        try:
            with AUTH_LOCK:
                if DISASTER_RESTORE_TICKETS.get(csrf) is not binding:
                    return self._disaster_reject(400, "确认已失效，请重新验真")
                del DISASTER_RESTORE_TICKETS[csrf]
            with tempfile.TemporaryFile(mode="w+b") as cipher:
                self._disaster_read_upload(size, cipher)
                cipher.seek(0)
                result = restore_transaction.execute_authenticated_restore(
                    cipher, password, _disaster_node_domains(),
                    binding["digest"], binding["target"], target, binding["members"], provider[1]
                )
            app.invalidate_host_caches()
            audit_log.record_event(app.DATA, "disaster.restore", actor="admin", ip=ip, target=str(target or ""), ok=True, detail="灾备恢复执行成功")
            return self.send(200, {"ok": True, "data": result})
        except Exception:
            app.invalidate_host_caches()
            _record_disaster_attempt(ip, csrf)
            audit_log.record_event(app.DATA, "disaster.restore", actor="admin", ip=ip, target=str(target or ""), ok=False, detail="灾备恢复执行失败")
            _dispatch_security_alert("backup_fail", "灾备恢复失败告警", f"来源 IP {ip} 执行灾备恢复未完成，请核查目标环境与备份包。", severity="critical", ip=ip)
            return self.send(400, {"error": "恢复未完成，请重新验真"})
        finally:
            DISASTER_LOCK.release()

    def disaster_export(self, session=None):
        self.close_connection = True
        provider = _disaster_export_provider()
        if provider is None:
            return self.send(503, {"error": "安全采集尚不可用，暂不能导出"})
        if session is None:
            session = self.session()
        if not session:
            return self.send(401, {"error": "登录已过期，请重新登录"})
        ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
        csrf = session["csrf"]
        parsed = self._disaster_parse_request(ip, csrf, require_body=False)
        if parsed is None:
            return
        _, password, _ = parsed
        if not DISASTER_LOCK.acquire(blocking=False):
            return self.send(429, {"error": "已有灾备任务进行中"})
        try:
            node_domain = _disaster_primary_node_domain()
            accepted_domains = _disaster_node_domains()
            try:
                with provider(password, node_domain) as cipher:
                    cipher.seek(0, os.SEEK_END)
                    size = cipher.tell()
                    if not 0 < size <= DISASTER_LIMIT:
                        raise ValueError("invalid archive size")
                    cipher.seek(0)
                    if not disaster_archive.is_verified_export_stream(
                        cipher, password=password, node_domain=accepted_domains, size=size
                    ):
                        report = disaster_archive.verify_authenticated_archive(cipher, password, accepted_domains)
                        disaster_archive.sanitized_preview(report)
                    cipher.seek(0)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(size))
                    self.send_header("Content-Disposition", 'attachment; filename="vps-disaster.tar.gz.enc"')
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
                    self._export_headers_sent = True
                    self.end_headers()
                    remaining = size
                    while remaining:
                        chunk = cipher.read(min(65536, remaining))
                        if not chunk or len(chunk) > remaining:
                            raise OSError("灾备包传输中断")
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                audit_log.record_event(app.DATA, "disaster.export", actor="admin", ip=ip, target=node_domain, ok=True, detail=f"加密灾备包导出成功（{size} B）")
            except OSError:
                audit_log.record_event(app.DATA, "disaster.export", actor="admin", ip=ip, target=node_domain, ok=False, detail="灾备包导出中断或读写失败")
                if not getattr(self, "_export_headers_sent", False):
                    return self.send(500, {"error": "灾备包生成失败"})
                return
            except Exception:
                audit_log.record_event(app.DATA, "disaster.export", actor="admin", ip=ip, target=node_domain, ok=False, detail="灾备包生成或验真失败")
                if not getattr(self, "_export_headers_sent", False):
                    return self.send(500, {"error": "灾备包生成失败"})
                raise
        finally:
            DISASTER_LOCK.release()

    def _sensitive_rate_limited(self, ip: str, now: float) -> bool:
        with AUTH_LOCK:
            _prune_rate_bucket_locked(SENSITIVE_OP_ATTEMPTS, now)
            recent = sum(stamp > now - 60 for stamps in SENSITIVE_OP_ATTEMPTS.values() for stamp in stamps)
            return len(SENSITIVE_OP_ATTEMPTS.get(ip, [])) >= 5 or recent >= 30

    def _record_sensitive_failure(self, ip: str, now: float, *, label: str) -> int:
        with AUTH_LOCK:
            _prune_rate_bucket_locked(SENSITIVE_OP_ATTEMPTS, now)
            fails = _append_rate_bucket_locked(SENSITIVE_OP_ATTEMPTS, ip, now)
        if fails >= 3:
            _dispatch_security_alert(
                "login_fail",
                f"敏感安全操作连续校验失败告警（{label}）",
                f"来源 IP {ip} 在已登录会话中连续 {fails} 次验证失败（{label}），请核查管理员账号与活跃会话安全。",
                severity="warning",
                ip=ip,
            )
        return fails

    def _clear_sensitive_failures(self, ip: str) -> None:
        with AUTH_LOCK:
            SENSITIVE_OP_ATTEMPTS.pop(ip, None)

    def do_POST(self):
        if not self.trusted() or not self.valid_origin(self.headers.get("Origin")):
            return self.send(403, {"error": "来源不受支持"})
        if self.path == "/panel/api/login":
            try:
                return self.login()
            except (ValueError, KeyError, OSError):
                return self.send(400, {"error": "登录请求格式错误"})
        if self.path == "/panel/api/passkeys/login/options":
            return self.passkey_login_options()
        if self.path == "/panel/api/passkeys/login/verify":
            return self.passkey_login_verify()
        session = self.authorized()
        if not session:
            return self.send(401, {"error": "登录已过期，请重新登录"})
        if self.path == "/panel/api/passkeys/register/options":
            return self.passkey_register_options(session)
        if self.path == "/panel/api/passkeys/register/verify":
            return self.passkey_register_verify(session)
        if self.path == "/panel/api/passkeys/rename":
            return self.passkey_rename(session)
        if self.path == "/panel/api/passkeys/delete":
            return self.passkey_delete(session)
        if self.path == "/panel/api/disaster/verify":
            return self.disaster_verify(session)
        if self.path == "/panel/api/disaster/restore":
            return self.disaster_restore(session)
        if self.path == "/panel/api/disaster/restore-cancel":
            with AUTH_LOCK:
                binding = DISASTER_RESTORE_TICKETS.get(session["csrf"])
                if binding and hmac.compare_digest(binding["ticket"], self.headers.get("X-Restore-Ticket", "")):
                    DISASTER_RESTORE_TICKETS.pop(session["csrf"], None)
            return self.send(200, {"ok": True})
        if self.path == "/panel/api/disaster/export":
            return self.disaster_export(session)
        if self.path in (
            "/panel/api/totp/setup",
            "/panel/api/totp/enable",
            "/panel/api/totp/disable",
            "/panel/api/totp/regenerate-codes",
        ):
            ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
            now = time.time()
            ev_map = {
                "/panel/api/totp/setup": ("totp.setup", "初始化双重验证"),
                "/panel/api/totp/enable": ("totp.enable", "启用双重验证"),
                "/panel/api/totp/disable": ("totp.disable", "停用双重验证"),
                "/panel/api/totp/regenerate-codes": ("totp.regen", "轮换恢复码"),
            }
            ev_name, ev_label = ev_map[self.path]
            if self._sensitive_rate_limited(ip, now):
                audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=False, detail="敏感操作校验尝试过多")
                return self.send(429, {"ok": False, "error": "安全验证尝试过多，请 15 分钟后重试"})
            try:
                body = self.read_body()
            except (ValueError, OSError):
                return self.send(400, {"ok": False, "error": "双重验证请求格式不正确"})
            try:
                with AUTH_LOCK:
                    auth_record = json.loads(AUTH.read_text())
            except (ValueError, OSError):
                return self.send(500, {"ok": False, "error": "暂时无法读取管理员凭据，请稍后重试"})
            if not verify_password(body.get("password"), auth_record):
                self._record_sensitive_failure(ip, now, label=ev_label)
                audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=False, detail="当前密码校验失败")
                return self.send(400, {"ok": False, "error": "当前密码不正确"})
            try:
                if self.path == "/panel/api/totp/setup":
                    issuer = urllib.parse.urlsplit(ORIGIN).hostname or "Veilport"
                    data = totp_auth.begin_setup(app.DATA, account="admin", issuer=issuer)
                    self._clear_sensitive_failures(ip)
                    audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=True, detail="已生成待确认双重验证绑定二维码")
                    return self.send(200, {"ok": True, "data": data})
                code_str = str(body.get("code") or "")
                if self.path == "/panel/api/totp/enable":
                    data = totp_auth.confirm_enable(app.DATA, code_str)
                    with AUTH_LOCK:
                        revoked, disk_ok, unlinked = _revoke_other_sessions_with_sync_locked(session, now=now)
                    self._clear_sensitive_failures(ip)
                    data = dict(data, revoked_other_sessions=revoked)
                    if not disk_ok:
                        audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=False, detail="已启用双重验证，但持久化会话文件清理失败")
                        return self.send(500, {"ok": False, "error": "双重验证已启用，但持久化会话文件清理失败，请检查数据目录权限"})
                    note_tail = "，写盘失败已安全删除旧会话文件" if unlinked else ""
                    audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=True, detail=f"已启用 TOTP 双重验证并签发 8 组恢复码（强制下线 {revoked} 个其他会话{note_tail}）")
                    return self.send(200, {"ok": True, "data": data})
                if self.path == "/panel/api/totp/disable":
                    data = totp_auth.disable(app.DATA, code_str)
                    with AUTH_LOCK:
                        revoked, disk_ok, unlinked = _revoke_other_sessions_with_sync_locked(session, now=now)
                    self._clear_sensitive_failures(ip)
                    data = dict(data, revoked_other_sessions=revoked)
                    if not disk_ok:
                        audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=False, detail="已停用双重验证，但持久化会话文件清理失败")
                        return self.send(500, {"ok": False, "error": "双重验证已停用，但持久化会话文件清理失败，请检查数据目录权限"})
                    note_tail = "，写盘失败已安全删除旧会话文件" if unlinked else ""
                    audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=True, detail=f"已停用 TOTP 双重验证（强制下线 {revoked} 个其他会话{note_tail}）")
                    return self.send(200, {"ok": True, "data": data})
                data = totp_auth.regenerate_recovery_codes(app.DATA, code_str)
                self._clear_sensitive_failures(ip)
                audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=True, detail="已轮换 8 组一次性恢复码")
                return self.send(200, {"ok": True, "data": data})
            except totp_auth.TotpConfigError as err:
                audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=False, detail=str(err))
                return self.send(503, {"ok": False, "error": str(err)})
            except ValueError as err:
                self._record_sensitive_failure(ip, now, label=ev_label)
                audit_log.record_event(app.DATA, ev_name, actor="admin", ip=ip, target="totp", ok=False, detail=str(err))
                return self.send(400, {"ok": False, "error": str(err)})
            except OSError:
                return self.send(500, {"ok": False, "error": "暂时无法更新双重验证配置，请稍后重试"})
        if self.path == "/panel/api/sessions/revoke":
            ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
            try:
                body = self.read_body()
            except (ValueError, OSError):
                return self.send(400, {"ok": False, "error": "会话撤销请求格式不正确"})
            others_only = body.get("others_only") is True or body.get("scope") == "others"
            target_sid = str(body.get("session_id") or "").strip()
            if not others_only and not target_sid:
                return self.send(400, {"ok": False, "error": "请指定要强制下线的会话"})
            revoked_count = 0
            disk_ok = True
            unlinked = False
            now = time.time()
            with AUTH_LOCK:
                # Re-verify caller's session is still alive in SESSIONS under AUTH_LOCK (eliminates TOCTOU).
                still_alive = any(v is session and v["expires"] > now for v in SESSIONS.values())
                if not still_alive:
                    return self.send(401, {"ok": False, "error": "登录已过期，请重新登录"})
                if others_only:
                    revoked_count, disk_ok, unlinked = _revoke_other_sessions_with_sync_locked(session, now=now)
                else:
                    if target_sid == session.get("id"):
                        return self.send(400, {"ok": False, "error": "不能强制下线当前会话，如需退出请点击退出登录"})
                    found_key = next((k for k, v in SESSIONS.items() if v.get("id") == target_sid), None)
                    if found_key is None:
                        return self.send(404, {"ok": False, "error": "目标会话不存在或已过期"})
                    DISASTER_RESTORE_TICKETS.pop(SESSIONS[found_key].get("csrf"), None)
                    _purge_session_passkey_challenges_locked(SESSIONS[found_key].get("id"))
                    del SESSIONS[found_key]
                    revoked_count = 1
                    disk_ok, unlinked = _sync_revocation_to_disk_locked(now)
                rows = self._public_sessions_locked(session)
            if not disk_ok:
                audit_log.record_event(
                    app.DATA,
                    "session.revoke",
                    actor="admin",
                    ip=ip,
                    target="others" if others_only else target_sid,
                    ok=False,
                    detail="内存会话已移除，但持久化会话文件更新与清理均失败",
                )
                return self.send(500, {"ok": False, "error": "内存会话已移除，但持久化会话文件更新失败，请检查数据目录权限"})
            note_tail = "（写盘失败，已安全删除旧会话文件）" if unlinked else ""
            audit_log.record_event(
                app.DATA,
                "session.revoke",
                actor="admin",
                ip=ip,
                target="others" if others_only else target_sid,
                ok=True,
                detail=f"已强制下线 {revoked_count} 个活跃会话{note_tail}",
            )
            return self.send(200, {"ok": True, "data": {"revoked_count": revoked_count, "sessions": rows}})
        if self.path == "/panel/api/logout":
            ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
            now = time.time()
            with AUTH_LOCK:
                DISASTER_RESTORE_TICKETS.pop(session["csrf"], None)
                _purge_session_passkey_challenges_locked(session.get("id"))
                for key in list(SESSIONS):
                    if SESSIONS[key] is session:
                        del SESSIONS[key]
                disk_ok, unlinked = _sync_revocation_to_disk_locked(now)
            self.set_cookie = COOKIE + "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            if not disk_ok:
                audit_log.record_event(app.DATA, "login.logout", actor="admin", ip=ip, target="admin", ok=False, detail="内存会话已清除，但持久化会话文件更新与清理均失败")
                return self.send(500, {"ok": False, "error": "当前会话已退出，但持久化会话文件清理失败，请检查数据目录权限"})
            detail = "管理员主动退出登录（写盘失败，已安全删除旧会话文件）" if unlinked else "管理员主动退出登录"
            audit_log.record_event(app.DATA, "login.logout", actor="admin", ip=ip, target="admin", ok=True, detail=detail)
            return self.send(200, {"ok": True, "data": {}})
        if self.path == "/panel/api/password":
            ip = _sanitize_ip(self.headers.get("X-Real-IP", "unknown"))
            now = time.time()
            if self._sensitive_rate_limited(ip, now):
                audit_log.record_event(app.DATA, "password.change", actor="admin", ip=ip, target="admin", ok=False, detail="改密校验尝试过多")
                return self.send(429, {"ok": False, "error": "安全验证尝试过多，请 15 分钟后重试"})
            try:
                body = self.read_body()
            except (ValueError, OSError):
                return self.send(400, {"ok": False, "error": "改密请求格式不正确"})
            new = body.get("new_password")
            if not isinstance(new, str) or len(new) < 8:
                return self.send(400, {"ok": False, "error": "新密码至少需要 8 个字符"})
            if len(new) > 256:
                return self.send(400, {"ok": False, "error": "新密码不能超过 256 个字符"})
            try:
                with AUTH_LOCK:
                    auth_record = json.loads(AUTH.read_text())
                if not verify_password(body.get("old_password"), auth_record):
                    self._record_sensitive_failure(ip, now, label="修改管理员密码")
                    audit_log.record_event(app.DATA, "password.change", actor="admin", ip=ip, target="admin", ok=False, detail="当前密码不正确")
                    return self.send(400, {"ok": False, "error": "当前密码不正确"})
                new_record = password_record(new)
                with AUTH_LOCK:
                    app.remote.atomic(AUTH, new_record)
                    SESSIONS.clear()
                    DISASTER_RESTORE_TICKETS.clear()
                    _purge_session_passkey_challenges_locked(None)
                    SENSITIVE_OP_ATTEMPTS.pop(ip, None)
                    disk_ok, unlinked = _sync_revocation_to_disk_locked(now)
            except (ValueError, KeyError, TypeError, OSError):
                return self.send(500, {"ok": False, "error": "暂时无法保存新密码，请稍后重试"})
            self.set_cookie = COOKIE + "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            if not disk_ok:
                audit_log.record_event(app.DATA, "password.change", actor="admin", ip=ip, target="admin", ok=False, detail="管理员密码已更新，但持久化会话文件清理失败")
                return self.send(500, {"ok": False, "error": "管理员密码已更新，但持久化会话文件清理失败，请检查数据目录权限"})
            detail = "管理员密码已更新并清空全部活跃会话（写盘失败，已安全删除旧会话文件）" if unlinked else "管理员密码已更新并清空全部活跃会话"
            audit_log.record_event(app.DATA, "password.change", actor="admin", ip=ip, target="admin", ok=True, detail=detail)
            return self.send(200, {"ok": True, "data": {}})
        self.path = self.path.removeprefix("/panel")
        return super().do_POST()


def sample_all_usage():
    """Collect Xray usage counters on all available managed VPS hosts concurrently."""
    from concurrent.futures import ThreadPoolExecutor
    import subscription_routes
    hosts = app.load_hosts().get("hosts", [])
    results = {}
    targets = []
    for host in hosts:
        hid = host.get("id")
        if not subscription_routes.available(host):
            results[hid] = False
            continue
        targets.append(host)
    if not targets:
        return results

    def _collect(host):
        try:
            app.ssh_run(host, {"action": "collect_usage"})
            app.invalidate_host_caches(host.get("id"))
            return host.get("id"), True
        except Exception:
            return host.get("id"), False

    with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
        for hid, ok in pool.map(_collect, targets):
            results[hid] = ok
    return results


def start_usage_sampler(interval_sec=600):
    """Periodically sample Xray stats into hourly/daily buckets in the background."""
    def _loop():
        time.sleep(30)
        while True:
            try:
                sample_all_usage()
            except Exception:
                pass
            time.sleep(interval_sec)

    thread = threading.Thread(target=_loop, name="usage-sampler", daemon=True)
    thread.start()
    return thread


def start_rules_syncer(interval_sec=app.client_export.SR_RULES_SYNC_INTERVAL):
    """Periodically sync upstream Johnshall Shadowrocket routing rules into app.DATA."""
    def _loop():
        time.sleep(10)
        while True:
            try:
                app.client_export.sync_shadowrocket_rules(app.DATA)
            except Exception:
                # Non-fatal background sync: cached rules or builtin minimal fallback stays active.
                pass
            time.sleep(interval_sec)

    thread = threading.Thread(target=_loop, name="sr-rules-syncer", daemon=True)
    thread.start()
    return thread


def main():
    with AUTH_LOCK:
        _hydrate_sessions_locked(time.time())
    start_usage_sampler()
    start_rules_syncer()
    server = app.ThreadingHTTPServer(("127.0.0.1", 8080), HostedHandler)
    server.daemon_threads = True
    print("远程控制台后台正在本机 8080 监听", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
