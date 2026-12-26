#!/usr/bin/env python3
"""Tencent Cloud DNSPod API 3.0 client and local credential store (stdlib only)."""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import tempfile
import time
from pathlib import Path

DEFAULT_ENDPOINT = "dnspod.tencentcloudapi.com"
ALLOWED_ENDPOINTS = frozenset({
    "dnspod.tencentcloudapi.com",
    "dnspod.intl.tencentcloudapi.com",
})
API_VERSION = "2021-03-23"
SERVICE = "dnspod"
DEFAULT_DOMAIN = ""
DEFAULT_SUBDOMAINS = ("@", "node")
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class DnspodError(RuntimeError):
    """Structured error returned by Tencent Cloud DNSPod API or validation."""

    def __init__(self, code, message):
        self.code = code or "DnspodError"
        super().__init__(friendly_error(self.code, message))


def friendly_error(code, message):
    """Translate common Tencent Cloud / DNSPod error codes to clear Chinese hints."""
    if code.startswith("AuthFailure."):
        return f"腾讯云 API 密钥鉴权失败（{code}）：{message}，请核对 SecretId 与 SecretKey 是否正确"
    if code == "UnauthorizedOperation" or code.startswith("UnauthorizedOperation."):
        return f"该 API 密钥缺少 DNSPod 解析权限（{code}）：请在腾讯云 CAM 授予 QcloudDNSPodFullAccess 或仅限目标域名的记录读写权限"
    if code == "InvalidParameter.DomainNotExists" or "Domain" in code and "NotFound" in code:
        return f"在当前腾讯云账号下未找到该域名（{code}）：{message}"
    if code.startswith("InvalidParameter."):
        return f"DNSPod 参数或记录状态异常（{code}）：{message}"
    return f"DNSPod 接口错误（{code}）：{message}"


def config_path(data_dir):
    return Path(data_dir) / "dnspod.json"


def mask_secret_id(secret_id):
    text = (secret_id or "").strip()
    if not text:
        return ""
    if len(text) <= 8:
        return "****"
    return text[:4] + "****" + text[-4:]


def normalize_domain(domain):
    text = (domain or DEFAULT_DOMAIN).strip().lower().rstrip(".")
    if not text or not DOMAIN_RE.fullmatch(text):
        raise ValueError("主域名格式不合法，例如 example.com")
    return text


def normalize_endpoint(endpoint):
    text = (endpoint or DEFAULT_ENDPOINT).strip().lower()
    if text not in ALLOWED_ENDPOINTS:
        raise ValueError("不受支持的腾讯云 DNSPod 接口域名")
    return text


def load_config(data_dir):
    path = config_path(data_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    sid = (data.get("secret_id") or "").strip()
    skey = (data.get("secret_key") or "").strip()
    if not sid or not skey:
        return None
    domain = data.get("domain") or DEFAULT_DOMAIN
    endpoint = data.get("endpoint") or DEFAULT_ENDPOINT
    if endpoint not in ALLOWED_ENDPOINTS:
        endpoint = DEFAULT_ENDPOINT
    return {
        "secret_id": sid,
        "secret_key": skey,
        "domain": domain,
        "endpoint": endpoint,
        "updated_at": data.get("updated_at"),
    }


def save_config(data_dir, secret_id, secret_key, domain=DEFAULT_DOMAIN, endpoint=DEFAULT_ENDPOINT):
    sid = (secret_id or "").strip()
    skey = (secret_key or "").strip()
    if not sid or not skey:
        raise ValueError("请填写完整的腾讯云 SecretId 和 SecretKey")
    norm_domain = normalize_domain(domain)
    norm_endpoint = normalize_endpoint(endpoint)
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = {
        "secret_id": sid,
        "secret_key": skey,
        "domain": norm_domain,
        "endpoint": norm_endpoint,
        "updated_at": int(time.time()),
    }
    target = config_path(root)
    fd, tmp_name = tempfile.mkstemp(prefix=".dnspod-", suffix=".json", dir=str(root))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
        os.chmod(target, 0o600)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return status(root)


def clear_config(data_dir):
    config_path(data_dir).unlink(missing_ok=True)
    return status(data_dir)


def status(data_dir):
    cfg = load_config(data_dir)
    if not cfg:
        return {
            "configured": False,
            "secret_id_masked": "",
            "domain": DEFAULT_DOMAIN,
            "endpoint": DEFAULT_ENDPOINT,
            "updated_at": None,
        }
    return {
        "configured": True,
        "secret_id_masked": mask_secret_id(cfg["secret_id"]),
        "domain": cfg["domain"],
        "endpoint": cfg["endpoint"],
        "updated_at": cfg.get("updated_at"),
    }


def _hmac_sha256(key_bytes, msg):
    return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).digest()


def build_tc3_headers(secret_id, secret_key, action, params, endpoint=DEFAULT_ENDPOINT, timestamp=None):
    """Build signed TC3-HMAC-SHA256 HTTP headers and compact JSON payload."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    date = time.strftime("%Y-%m-%d", time.gmtime(ts))
    payload_bytes = json.dumps(params, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    content_type = "application/json; charset=utf-8"
    canonical_headers = f"content-type:{content_type}\nhost:{endpoint}\nx-tc-action:{action.lower()}\n"
    signed_headers = "content-type;host;x-tc-action"
    hashed_payload = hashlib.sha256(payload_bytes).hexdigest()
    canonical_request = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"
    credential_scope = f"{date}/{SERVICE}/tc3_request"
    hashed_request = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"TC3-HMAC-SHA256\n{ts}\n{credential_scope}\n{hashed_request}"

    secret_date = _hmac_sha256(f"TC3{secret_key}".encode("utf-8"), date)
    secret_service = _hmac_sha256(secret_date, SERVICE)
    secret_signing = _hmac_sha256(secret_service, "tc3_request")
    signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Authorization": authorization,
        "Content-Type": content_type,
        "Host": endpoint,
        "X-TC-Action": action,
        "X-TC-Timestamp": str(ts),
        "X-TC-Version": API_VERSION,
    }
    return headers, payload_bytes


def tc3_request(secret_id, secret_key, action, params, endpoint=DEFAULT_ENDPOINT, timeout=15, timestamp=None):
    norm_endpoint = normalize_endpoint(endpoint)
    headers, payload_bytes = build_tc3_headers(
        secret_id, secret_key, action, params, endpoint=norm_endpoint, timestamp=timestamp
    )
    conn = http.client.HTTPSConnection(norm_endpoint, timeout=timeout)
    try:
        conn.request("POST", "/", body=payload_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(2 * 1024 * 1024)
    except OSError as exc:
        raise RuntimeError(f"连接腾讯云 DNSPod API 失败：{exc}") from exc
    finally:
        conn.close()
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"腾讯云 DNSPod 返回异常响应（HTTP {resp.status}）") from exc
    response = body.get("Response") if isinstance(body, dict) else None
    if not isinstance(response, dict):
        raise RuntimeError(f"腾讯云 DNSPod 返回结构异常（HTTP {resp.status}）")
    err = response.get("Error")
    if isinstance(err, dict):
        raise DnspodError(err.get("Code", "Unknown"), err.get("Message", "未知错误"))
    return response


def _sub_fqdn(sub, domain):
    return domain if sub == "@" else f"{sub}.{domain}"


def _is_enabled(record):
    return (record.get("Status") or "ENABLE").upper() == "ENABLE"


def list_records(secret_id, secret_key, domain=DEFAULT_DOMAIN, subdomains=DEFAULT_SUBDOMAINS,
                 endpoint=DEFAULT_ENDPOINT):
    """Fetch authoritative A and AAAA records for the configured subdomains."""
    norm_domain = normalize_domain(domain)
    try:
        resp = tc3_request(
            secret_id, secret_key, "DescribeRecordList",
            {"Domain": norm_domain, "Limit": 3000},
            endpoint=endpoint,
        )
        raw_list = resp.get("RecordList") or []
    except DnspodError as exc:
        if exc.code == "ResourceNotFound.NoDataOfRecord":
            raw_list = []
        else:
            raise

    by_sub = {sub: {"a": [], "aaaa": []} for sub in subdomains}
    for rec in raw_list:
        sub = (rec.get("Name") or "@").strip() or "@"
        if sub not in by_sub:
            continue
        rtype = (rec.get("Type") or "").upper()
        if rtype not in ("A", "AAAA"):
            continue
        entry = {
            "RecordId": rec.get("RecordId"),
            "Name": sub,
            "Type": rtype,
            "Value": (rec.get("Value") or "").strip(),
            "Line": rec.get("Line") or "默认",
            "LineId": str(rec.get("LineId") or "0"),
            "TTL": int(rec.get("TTL") or 600),
            "Status": (rec.get("Status") or "ENABLE").upper(),
        }
        by_sub[sub][rtype.lower()].append(entry)

    result = []
    for sub in subdomains:
        active_a = [r for r in by_sub[sub]["a"] if _is_enabled(r)]
        active_aaaa = [r for r in by_sub[sub]["aaaa"] if _is_enabled(r)]
        result.append({
            "subdomain": sub,
            "fqdn": _sub_fqdn(sub, norm_domain),
            "addresses": [r["Value"] for r in active_a],
            "aaaa_addresses": [r["Value"] for r in active_aaaa],
            "a": active_a,
            "aaaa": active_aaaa,
        })
    return {"domain": norm_domain, "records": result}


def _validate_target_ipv4(target_ip):
    try:
        addr = ipaddress.IPv4Address((target_ip or "").strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"目标 IP 不是合法 IPv4 地址：{target_ip}") from exc
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        raise ValueError(f"目标 IP 不能用于公网 DNS A 记录：{target_ip}")
    return str(addr)


def _validate_target_ipv6(target_ipv6):
    try:
        addr = ipaddress.IPv6Address((target_ipv6 or "").strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"目标 IP 不是合法 IPv6 地址：{target_ipv6}") from exc
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_private:
        raise ValueError(f"目标 IP 不能用于公网 DNS AAAA 记录：{target_ipv6}")
    return str(addr)


def _rollback_ops(secret_id, secret_key, domain, endpoint, ops):
    failed = []
    for kind, sub, rec in reversed(ops):
        try:
            rtype = rec.get("Type") or "A"
            if kind == "modify":
                params = {
                    "Domain": domain,
                    "SubDomain": sub,
                    "RecordType": rtype,
                    "RecordLine": rec.get("Line") or "默认",
                    "Value": rec["Value"],
                    "RecordId": int(rec["RecordId"]),
                    "TTL": int(rec.get("TTL") or 600),
                    "Status": "ENABLE",
                }
                if rec.get("LineId"):
                    params["RecordLineId"] = str(rec["LineId"])
                tc3_request(secret_id, secret_key, "ModifyRecord", params, endpoint=endpoint)
            elif kind == "create" and rec.get("RecordId"):
                tc3_request(
                    secret_id, secret_key, "DeleteRecord",
                    {"Domain": domain, "RecordId": int(rec["RecordId"])},
                    endpoint=endpoint,
                )
            elif kind == "delete":
                tc3_request(
                    secret_id, secret_key, "CreateRecord",
                    {
                        "Domain": domain,
                        "SubDomain": sub,
                        "RecordType": rtype,
                        "RecordLine": rec.get("Line") or "默认",
                        "Value": rec["Value"],
                        "TTL": int(rec.get("TTL") or 600),
                        "Status": "ENABLE",
                    },
                    endpoint=endpoint,
                )
            else:
                failed.append(sub)
        except Exception:
            failed.append(sub)
    if failed:
        raise RuntimeError("DNSPod 回退未完成，请立即核对记录：" + "、".join(failed))


def switch_a_records(secret_id, secret_key, target_ip, domain=DEFAULT_DOMAIN,
                     subdomains=DEFAULT_SUBDOMAINS, ttl=600, endpoint=DEFAULT_ENDPOINT):
    """Safely update target A records to target_ip, verify authoritatively, and rollback on partial failure."""
    norm_domain = normalize_domain(domain)
    ip = _validate_target_ipv4(target_ip)
    current = list_records(secret_id, secret_key, domain=norm_domain, subdomains=subdomains, endpoint=endpoint)

    for item in current["records"]:
        if item["aaaa"]:
            raise DnspodError(
                "InvalidParameter.AAAAExists",
                f"{item['fqdn']} 存在启用的 AAAA（IPv6）记录，请先核查后再切换，避免仅修改 A 记录造成解析不一致",
            )
        if len(item["a"]) > 1:
            raise DnspodError(
                "InvalidParameter.MultipleARecords",
                f"{item['fqdn']} 存在 {len(item['a'])} 条启用的 A 记录，为避免误覆盖负载均衡配置已中止自动修改",
            )

    applied_ops = []
    previous = {}
    changed = []
    try:
        for item in current["records"]:
            sub = item["subdomain"]
            fqdn = item["fqdn"]
            if len(item["a"]) == 1:
                rec = item["a"][0]
                previous[fqdn] = rec["Value"]
                if rec["Value"] == ip:
                    continue
                params = {
                    "Domain": norm_domain,
                    "SubDomain": sub,
                    "RecordType": "A",
                    "RecordLine": rec.get("Line") or "默认",
                    "Value": ip,
                    "RecordId": int(rec["RecordId"]),
                    "TTL": int(rec.get("TTL") or ttl),
                    "Status": "ENABLE",
                }
                if rec.get("LineId"):
                    params["RecordLineId"] = str(rec["LineId"])
                tc3_request(secret_id, secret_key, "ModifyRecord", params, endpoint=endpoint)
                applied_ops.append(("modify", sub, rec))
                changed.append({"fqdn": fqdn, "from": rec["Value"], "to": ip, "action": "modified"})
            else:
                previous[fqdn] = None
                resp = tc3_request(
                    secret_id, secret_key, "CreateRecord",
                    {
                        "Domain": norm_domain,
                        "SubDomain": sub,
                        "RecordType": "A",
                        "RecordLine": "默认",
                        "Value": ip,
                        "TTL": int(ttl),
                        "Status": "ENABLE",
                    },
                    endpoint=endpoint,
                )
                applied_ops.append(("create", sub, {"RecordId": resp.get("RecordId")}))
                changed.append({"fqdn": fqdn, "from": None, "to": ip, "action": "created"})

        verified = list_records(
            secret_id, secret_key, domain=norm_domain, subdomains=subdomains, endpoint=endpoint
        )
        for item in verified["records"]:
            if item["addresses"] != [ip] or item["aaaa"]:
                raise RuntimeError(f"DNSPod 权威回读校验未通过：{item['fqdn']} -> {item['addresses']}")
    except Exception:
        if applied_ops:
            _rollback_ops(secret_id, secret_key, norm_domain, endpoint, applied_ops)
        raise

    return {
        "domain": norm_domain,
        "target_ip": ip,
        "changed": changed,
        "previous": previous,
        "records": verified["records"],
    }


def switch_aaaa_record(secret_id, secret_key, target_ipv6, domain=DEFAULT_DOMAIN,
                       subdomain="v6", ttl=600, endpoint=DEFAULT_ENDPOINT, *, expected_current=None):
    """Safely create/update/remove a dedicated IPv6 AAAA subdomain record (Route B dual-stack)."""
    norm_domain = normalize_domain(domain)
    sub = (subdomain or "v6").strip().lower()
    if not sub or sub in ("@", "node") or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", sub):
        raise ValueError("独立 IPv6 子域名不合法，请使用如 v6 的专用子域，避免影响主域名纯 IPv4 切流")
    ip6 = _validate_target_ipv6(target_ipv6) if (target_ipv6 or "").strip() else None
    current = list_records(secret_id, secret_key, domain=norm_domain, subdomains=(sub,), endpoint=endpoint)
    item = current["records"][0]
    fqdn = item["fqdn"]
    if expected_current is not None and item["aaaa_addresses"] != [expected_current]:
        raise RuntimeError(f"{fqdn} AAAA 记录已被其他操作修改，拒绝覆盖")
    if ip6 is not None and item["a"]:
        raise DnspodError(
            "InvalidParameter.AExistsOnV6Subdomain",
            f"{fqdn} 存在启用的 A（IPv4）记录，独立 IPv6 入口应仅保留 AAAA 记录",
        )
    if ip6 is not None and len(item["aaaa"]) > 1:
        raise DnspodError(
            "InvalidParameter.MultipleAAAARecords",
            f"{fqdn} 存在 {len(item['aaaa'])} 条启用的 AAAA 记录，已中止自动修改",
        )

    applied_ops = []
    previous = [r["Value"] for r in item["aaaa"]]
    changed = []
    try:
        if ip6 is None:
            for rec in item["aaaa"]:
                tc3_request(
                    secret_id, secret_key, "DeleteRecord",
                    {"Domain": norm_domain, "RecordId": int(rec["RecordId"])},
                    endpoint=endpoint,
                )
                applied_ops.append(("delete", sub, rec))
                changed.append({"fqdn": fqdn, "from": rec["Value"], "to": None, "action": "deleted"})
        elif len(item["aaaa"]) == 1:
            rec = item["aaaa"][0]
            if rec["Value"] != ip6:
                params = {
                    "Domain": norm_domain,
                    "SubDomain": sub,
                    "RecordType": "AAAA",
                    "RecordLine": rec.get("Line") or "默认",
                    "Value": ip6,
                    "RecordId": int(rec["RecordId"]),
                    "TTL": int(rec.get("TTL") or ttl),
                    "Status": "ENABLE",
                }
                if rec.get("LineId"):
                    params["RecordLineId"] = str(rec["LineId"])
                tc3_request(secret_id, secret_key, "ModifyRecord", params, endpoint=endpoint)
                applied_ops.append(("modify", sub, rec))
                changed.append({"fqdn": fqdn, "from": rec["Value"], "to": ip6, "action": "modified"})
        else:
            resp = tc3_request(
                secret_id, secret_key, "CreateRecord",
                {
                    "Domain": norm_domain,
                    "SubDomain": sub,
                    "RecordType": "AAAA",
                    "RecordLine": "默认",
                    "Value": ip6,
                    "TTL": int(ttl),
                    "Status": "ENABLE",
                },
                endpoint=endpoint,
            )
            applied_ops.append(("create", sub, {"RecordId": resp.get("RecordId"), "Type": "AAAA"}))
            changed.append({"fqdn": fqdn, "from": None, "to": ip6, "action": "created"})

        verified = list_records(secret_id, secret_key, domain=norm_domain, subdomains=(sub,), endpoint=endpoint)
        expected = [ip6] if ip6 is not None else []
        if verified["records"][0]["aaaa_addresses"] != expected or (ip6 and verified["records"][0]["a"]):
            raise RuntimeError(f"DNSPod AAAA 权威回读校验未通过：{fqdn} -> {verified['records'][0]['aaaa_addresses']}")
    except Exception:
        if applied_ops:
            _rollback_ops(secret_id, secret_key, norm_domain, endpoint, applied_ops)
        raise

    return {
        "domain": norm_domain,
        "fqdn": fqdn,
        "target_ipv6": ip6,
        "changed": changed,
        "previous": previous,
        "records": verified["records"],
    }
