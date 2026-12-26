"""Client profile exporters (VLESS, Shadowrocket, Mihomo, Sing-box) and proxy probe/speed tools.

Layer 1 module: depends only on Python standard library, remote, and runtime_env.
"""
import gzip
import hashlib
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from statistics import median

import measurements_store
import panel_prefs
import remote
import runtime_env

DOMESTIC = [
    "cn", "baidu.com", "qq.com", "weixin.com", "weixin.qq.com", "taobao.com",
    "tmall.com", "alipay.com", "jd.com", "bilibili.com", "163.com", "126.com",
    "douyin.com", "douyincdn.com", "xiaohongshu.com", "meituan.com",
    "amap.com", "aliyun.com", "alicdn.com", "qpic.cn", "qlogo.cn",
    "bdstatic.com", "bdimg.com", "bcebos.com", "baidubce.com",
    "tenpay.com", "gtimg.com", "myqcloud.com", "tencent.com", "tencent-cloud.net",
    "weiyun.com", "wechat.com", "wegame.com", "sogou.com", "soso.com",
    "bilivideo.com", "biliapi.net", "biliapi.com", "hdslb.com", "acgvideo.com",
    "aliapp.org", "alibaba.com", "alibabacloud.com", "alipayobjects.com",
    "mmstat.com", "tbcdn.cn", "tanx.com", "ele.me", "youku.com", "ykimg.com",
    "jdcloud.com", "360buyimg.com", "jdpay.com", "pinduoduo.com", "yangkeduo.com",
    "byteimg.com", "bytedance.com", "bytecdn.cn", "douyinpic.com",
    "douyinvod.com", "snssdk.com", "toutiao.com", "toutiaoimg.com",
    "xhscdn.com", "xiaohongshu.net", "sankuai.com", "dianping.com",
    "netease.com", "127.net", "126.net", "163yun.com", "music.126.net",
    "zhihu.com", "zhimg.com", "weibo.com", "weibocdn.com", "sina.com",
    "sinaimg.cn", "iqiyi.com", "qiyi.com", "qy.net", "mgtv.com",
    "boc.cn", "icbc.com.cn", "ccb.com", "cmbchina.com", "bankcomm.com",
    "mi.com", "xiaomi.com", "miui.com", "huawei.com", "cloud.huawei.com",
]

PRIVATE_IP_CIDRS = [
    "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
]

JOHNSHALL_SR_RULES_URL = (
    "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_top500_whitelist_ad.conf"
)
SR_RULES_CACHE_NAME = "shadowrocket-upstream.conf"
SR_RULES_META_NAME = "shadowrocket-upstream-meta.json"
SR_RULES_MAX_BYTES = 6 * 1024 * 1024


def _ipv4_literal(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ""
    return str(addr) if addr.version == 4 else ""


def client_name(node, user):
    return node.get("subscription_name") or node["name"] + " · " + user["name"]


def ipv6_endpoint_of(node):
    val = str(node.get("ipv6_endpoint") or "").strip()
    return val or None


def numeric_node(node, *, data_dir: Path | None = None):
    """Only replace this site's managed names with addresses observed on the serving VPS."""
    domain = runtime_env.site_domain(data_dir=data_dir)
    result = dict(node)
    for field, prefix, version in (("endpoint", "node", 4), ("ipv6_endpoint", "v6", 6)):
        if not domain or (node.get(field) or "").lower() != f"{prefix}.{domain}":
            continue
        addr = remote.public_address(node.get(f"public_ipv{version}"))
        if addr and addr.version == version:
            result[field] = str(addr)
    return result


def _build_vless_uri(address, port, user_id, sni, public_key, short_id, label):
    host = "[" + address + "]" if ":" in address and not address.startswith("[") else address
    query = urllib.parse.urlencode({
        "encryption": "none", "security": "reality", "sni": sni,
        "fp": "chrome", "pbk": public_key, "sid": short_id,
        "type": "tcp", "flow": "xtls-rprx-vision",
    })
    return "vless://" + user_id + "@" + host + ":" + str(port) + "?" + query + "#" + urllib.parse.quote(label)


def share_uri(node, user):
    return _build_vless_uri(
        node["endpoint"], node["port"], user["id"],
        node["sni"], node["public_key"], node["short_id"],
        client_name(node, user),
    )


def share_uri_ipv6(node, user):
    v6 = ipv6_endpoint_of(node)
    if not v6:
        return None
    return _build_vless_uri(
        v6, node["port"], user["id"],
        node["sni"], node["public_key"], node["short_id"],
        client_name(node, user) + " · IPv6",
    )


def share_uris(node, user):
    uris = [share_uri(node, user)]
    v6_uri = share_uri_ipv6(node, user)
    if v6_uri:
        uris.append(v6_uri)
    return uris


def client_config(node, user, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"address": node["endpoint"], "port": node["port"],
                         "id": user["id"], "encryption": "none",
                         "flow": "xtls-rprx-vision"},
            "streamSettings": {
                "method": "raw", "security": "reality",
                "realitySettings": {"serverName": node["sni"], "fingerprint": "chrome",
                                    "password": node["public_key"], "shortId": node["short_id"]},
            },
        }],
    }


def client_binary(version, *, data_dir: Path | None = None):
    data = data_dir if data_dir is not None else (runtime_env.BASE / ".local")
    path = data / "bin" / version / ("xray.exe" if os.name == "nt" else "xray")
    if path.exists():
        return path
    arch = platform.machine().lower()
    suffix = "arm64-v8a" if arch in ("arm64", "aarch64") else "64"
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    if not system or arch not in ("arm64", "aarch64", "x86_64", "amd64"):
        raise ValueError("自动链路测试仅支持 Mac、Windows、Linux 的 x64/ARM64")
    name = "Xray-" + system + "-" + suffix + ".zip"
    url = "https://github.com/XTLS/Xray-core/releases/download/" + version + "/" + name
    archive = remote.fetch(url)
    digest = remote.fetch(url + ".dgst").decode()
    if hashlib.sha256(archive).hexdigest() not in re.findall(r"(?i)\b[a-f0-9]{64}\b", digest):
        raise RuntimeError("本地测试核心下载校验失败")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        path.write_bytes(z.read(path.name))
    path.chmod(0o700)
    return path


@contextmanager
def proxy_client(node, *, client_binary_fn=None):
    user = next((u for u in node["users"] if u["enabled"]), None)
    if user is None:
        raise ValueError("请先启用一个用户")
    bin_fn = client_binary_fn or client_binary
    binary = bin_fn(node["version"])
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="vps-probe-") as folder:
        path = Path(folder) / "client.json"
        path.write_text(json.dumps(client_config(node, user, port)))
        path.chmod(0o600)
        with (Path(folder) / "core.log").open("w+") as log:
            process = subprocess.Popen([str(binary), "run", "-config", str(path)],
                                       stdout=log, stderr=log)
            try:
                for _ in range(40):
                    if process.poll() is not None:
                        log.seek(0)
                        raise RuntimeError("本地测试核心启动失败：" + log.read()[-1000:])
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.1)
                yield port
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def proxy_trace(port):
    started = time.monotonic()
    p = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--max-time", "35",
         "--proxy", "socks5h://127.0.0.1:" + str(port), "--noproxy", "",
         "https://www.cloudflare.com/cdn-cgi/trace"],
        text=True, capture_output=True, timeout=40)
    if p.returncode:
        raise RuntimeError("本机到节点的代理请求失败：" + p.stderr[-800:])
    values = dict(x.split("=", 1) for x in p.stdout.splitlines() if "=" in x)
    ipaddress.ip_address(values["ip"])
    return {
        "exit_ip": values["ip"],
        "location": values.get("loc"),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "tested_at": int(time.time()),
        "scope": "VPS 网页后台的网络" if runtime_env.is_hosted_mode() else "当前这台电脑的网络",
    }


def expected_exit_ips(node, expected_exit=None) -> set[str]:
    """Unified dual-stack expected exit IP set shared by probe, speedtest, and external monitor."""
    exits = set()
    raw_items = ()
    if isinstance(expected_exit, str):
        raw_items = (expected_exit,)
    elif expected_exit is not None:
        raw_items = tuple(expected_exit)
    for item in raw_items:
        if not isinstance(item, str) or not item.strip():
            continue
        try:
            addr = ipaddress.ip_address(item.strip())
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        exits.add(addr)

    node_dict = node if isinstance(node, dict) else {}
    for version in (4, 6):
        addr = remote.public_address(node_dict.get(f"public_ipv{version}"))
        if addr and addr.version == version and not any(ip.version == version for ip in exits):
            exits.add(addr)
    for candidate in (node_dict.get("endpoint"), ipv6_endpoint_of(node_dict)):
        addr = remote.public_address(candidate)
        if addr and not any(ip.version == addr.version for ip in exits):
            exits.add(addr)
    return {str(ip) for ip in exits}


def exit_ip_matches(exit_ip: str, expected_exits) -> bool:
    try:
        actual = ipaddress.ip_address(str(exit_ip).strip())
    except ValueError:
        return False
    if isinstance(actual, ipaddress.IPv6Address) and actual.ipv4_mapped:
        actual = actual.ipv4_mapped
    normalized = set()
    for item in expected_exits or ():
        try:
            ip = ipaddress.ip_address(str(item).strip())
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        normalized.add(str(ip))
    return str(actual) in normalized


def probe(node, expected_exit=None, *, proxy_client_fn=None, proxy_trace_fn=None):
    client_fn = proxy_client_fn or proxy_client
    trace_fn = proxy_trace_fn or proxy_trace
    with client_fn(node) as port:
        trace = trace_fn(port)
    if expected_exit is not None:
        trace["expected_exit"] = expected_exit
        exits = expected_exit_ips(node, expected_exit)
        trace["exit_matches"] = exit_ip_matches(trace["exit_ip"], exits)
    return trace


def transfer(port, upload=False):
    size = 2 * 1024 ** 2 if upload else 4 * 1024 ** 2
    target = ("https://speed.cloudflare.com/__up" if upload else
              "https://speed.cloudflare.com/__down?bytes=" + str(size))
    metric = "size_upload" if upload else "size_download"
    cmd = ["curl", "--silent", "--show-error", "--max-time", "20",
           "--proxy", "socks5h://127.0.0.1:" + str(port), "--noproxy", "",
           "--output", os.devnull, "--write-out",
           "%{http_code}\t%{" + metric + "}\t%{time_total}\t%{time_starttransfer}"]
    if upload:
        cmd += ["--data-binary", "@-", "-H", "Content-Type: application/octet-stream"]
    cmd.append(target)
    p = subprocess.run(cmd, input=b"0" * size if upload else None,
                       capture_output=True, timeout=25)
    fields = p.stdout.decode().strip().split("\t")
    if len(fields) != 4 or fields[0] != "200" or p.returncode not in (0, 28):
        raise RuntimeError("测速端点请求失败：" + p.stderr.decode()[-400:])
    count, duration, ttfb = map(float, fields[1:])
    if count < 4096 or duration <= 0:
        raise RuntimeError("测速传输的数据不足，无法计算吞吐")
    count_int = int(count)
    return {
        "bytes": count_int,
        "target_bytes": size,
        "seconds": duration,
        "ttfb_ms": round(ttfb * 1000),
        "complete": p.returncode == 0 and count_int >= size,
    }


def rate_mbps(count, seconds):
    return round(count * 8 / seconds / 1_000_000, 2)


def _is_transfer_complete(item: dict) -> bool:
    if not item.get("complete"):
        return False
    target = item.get("target_bytes")
    if target is not None and int(item.get("bytes", 0)) < int(target):
        return False
    return True


def speed_measurement(
    host, *, ssh_run_fn, data_dir: Path,
    proxy_client_fn=None, proxy_trace_fn=None, transfer_fn=None,
    stack: str = "auto",
):
    if stack not in ("auto", "ipv4", "ipv6", "dual"):
        raise ValueError("不支持的测速地址族参数")
    client_fn = proxy_client_fn or proxy_client
    trace_fn = proxy_trace_fn or proxy_trace
    xfer_fn = transfer_fn or transfer
    status = ssh_run_fn(host, {"action": "status"})
    node = status["node"]
    authoritative_exits = expected_exit_ips(node, host.get("host"))
    hosted_mode = runtime_env.is_hosted_mode()
    source = "server" if hosted_mode else "desktop"
    source_label = "服务器后台" if hosted_mode else "管理电脑"

    def append_history(record: dict) -> None:
        measurements_store.append_measurement(data_dir, host["id"], record)

    def run_stack(target_endpoint: str, entry_label: str, fallback_family: str) -> dict:
        connects = []
        peer_ips = set()
        peer_family = fallback_family
        for _ in range(3):
            started = time.monotonic()
            with socket.create_connection((target_endpoint, node["port"]), timeout=8) as conn:
                connects.append((time.monotonic() - started) * 1000)
                raw_peer = conn.getpeername()[0]
                peer = ipaddress.ip_address(raw_peer)
                if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped:
                    peer = peer.ipv4_mapped
                if not hosted_mode and peer in ipaddress.ip_network("198.18.0.0/15"):
                    raise ValueError(
                        f"节点连接命中疑似 TUN Fake-IP（{peer}），测速可能经过双重代理。"
                        "本次已中止，请关闭本机 TUN 或为节点设置直连并清除 DNS 缓存后重试。"
                    )
                peer_ips.add(str(peer))
                peer_family = "ipv6" if peer.version == 6 else "ipv4"

        exits = authoritative_exits or peer_ips
        probe_node = dict(node, endpoint=target_endpoint)
        with client_fn(probe_node) as port:
            trace = trace_fn(port)
            actual_exit = str(ipaddress.ip_address(trace["exit_ip"]))
            if exits and not exit_ip_matches(actual_exit, exits):
                raise ValueError(
                    f"代理出口与目标 VPS 不符（实测出口 {actual_exit}，预期 {', '.join(sorted(exits))}），"
                    "已中止测速且未写入历史。"
                )
            single = xfer_fn(port)
            started = time.monotonic()
            with ThreadPoolExecutor(max_workers=4) as pool:
                parallel = list(pool.map(lambda _: xfer_fn(port), range(4)))
            multi_seconds = time.monotonic() - started
            upload = xfer_fn(port, upload=True)

        incomplete_parts = []
        if not _is_transfer_complete(single):
            incomplete_parts.append("单连接下载")
        if not all(_is_transfer_complete(x) for x in parallel):
            incomplete_parts.append("并行下载")
        if not _is_transfer_complete(upload):
            incomplete_parts.append("上传")
        exit_family = "ipv6" if ipaddress.ip_address(actual_exit).version == 6 else "ipv4"
        target_bytes_total = sum(
            int(x.get("target_bytes") or x.get("bytes") or 0) for x in [single, *parallel, upload]
        )
        bytes_used = single["bytes"] + sum(x["bytes"] for x in parallel) + upload["bytes"]
        record = {
            "id": secrets.token_hex(8),
            "tested_at": int(time.time()),
            "host_name": host.get("name") or host["id"],
            "sni": str(node.get("sni") or ""),
            "note": "",
            "source": source,
            "source_label": source_label,
            "entry_family": peer_family,
            "entry_address": target_endpoint,
            "entry_label": entry_label,
            "exit_ip": actual_exit,
            "exit_family": exit_family,
            "exit_matches": True,
            "scope": f"{source_label}经{entry_label}（{peer_family.upper()}）到 Cloudflare",
            "tcp_connect_ms": round(median(connects)),
            "download_single_mbps": rate_mbps(single["bytes"], single["seconds"]),
            "download_parallel_mbps": rate_mbps(sum(x["bytes"] for x in parallel), multi_seconds),
            "upload_mbps": rate_mbps(upload["bytes"], upload["seconds"]),
            "ttfb_ms": single["ttfb_ms"],
            "bytes_used": bytes_used,
            "target_bytes_total": target_bytes_total,
            "bytes_ratio": round(bytes_used / target_bytes_total, 3) if target_bytes_total > 0 else 1.0,
            "complete": len(incomplete_parts) == 0,
            "incomplete_parts": incomplete_parts,
            "congestion_control": status["network"]["congestion_control"],
            "sample": "4 MB 单连接、4 × 4 MB 并行下载、2 MB 上传，每项最多 20 秒",
        }
        append_history(record)
        return record

    v6_ep = numeric_node(node, data_dir=data_dir).get("ipv6_endpoint") or ipv6_endpoint_of(node)
    if stack == "ipv6":
        if not v6_ep:
            raise ValueError("当前节点未配置 IPv6 入口，无法执行 IPv6 测速")
        return run_stack(v6_ep, "IPv6 入口", "ipv6")
    if stack == "dual":
        primary = run_stack(node["endpoint"], "主入口", "ipv4")
        stacks = {"ipv4": primary}
        if v6_ep:
            try:
                stacks["ipv6"] = run_stack(v6_ep, "IPv6 入口", "ipv6")
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
                stacks["ipv6"] = {"ok": False, "entry_family": "ipv6", "entry_address": v6_ep, "error": str(exc)}
        else:
            stacks["ipv6"] = {"ok": False, "entry_family": "ipv6", "error": "当前节点未配置 IPv6 入口"}
        return dict(primary, dual_stack=True, stacks=stacks)
    return run_stack(node["endpoint"], "主入口", "ipv4")


def _sr_site_direct_rules(node=None):
    domains = _direct_domains_for_node(node or {})
    if not domains:
        return []
    host = domains[0]
    site_root = host.removeprefix("node.").removeprefix("v6.")
    v6_host = host if host.startswith("v6.") else "v6." + site_root
    return [
        *[f"DOMAIN,{d},DIRECT" for d in dict.fromkeys([*domains, v6_host])],
        f"DOMAIN-SUFFIX,{site_root},DIRECT",
    ]


def _sr_builtin_proxy_rules():
    return [
        "DOMAIN,challenges.cloudflare.com,PROXY",
        "DOMAIN-SUFFIX,cloudflare.com,PROXY",
        "DOMAIN-SUFFIX,claude.ai,PROXY",
        "DOMAIN-SUFFIX,anthropic.com,PROXY",
        "DOMAIN-SUFFIX,claude.com,PROXY",
        "DOMAIN-SUFFIX,claudeusercontent.com,PROXY",
        "IP-CIDR,1.1.1.1/32,PROXY,no-resolve",
    ]


def _sr_direct_rules(node=None):
    return [*_sr_site_direct_rules(node), *_sr_builtin_proxy_rules()]


def _split_custom_direct_domains(routing_prefs=None) -> tuple[list[str], list[str], bool]:
    rp = panel_prefs.validate_routing_prefs(routing_prefs)
    exact: list[str] = []
    suffix: list[str] = []
    for dom in rp["direct_domains"]:
        if dom.startswith("*."):
            suffix.append(dom[2:])
        else:
            exact.append(dom)
    return exact, suffix, bool(rp["block_ads"])


def _custom_sr_rules(routing_prefs=None) -> tuple[list[str], list[str]]:
    exact, suffix, block_ads = _split_custom_direct_domains(routing_prefs)
    direct_lines = [*(f"DOMAIN,{d},DIRECT" for d in exact), *(f"DOMAIN-SUFFIX,{s},DIRECT" for s in suffix)]
    ad_lines = [f"DOMAIN-SUFFIX,{d},REJECT" for d in panel_prefs.BUILTIN_AD_DOMAINS] if block_ads else []
    return direct_lines, ad_lines


def shadowrocket_rules(node=None, *, routing_prefs=None):
    custom_direct, custom_ads = _custom_sr_rules(routing_prefs)
    site_direct = _sr_site_direct_rules(node)
    seen_rules = {line.replace(" ", "").casefold() for line in site_direct}
    dedup_custom_direct = []
    for line in custom_direct:
        key = line.replace(" ", "").casefold()
        if key not in seen_rules:
            seen_rules.add(key)
            dedup_custom_direct.append(line)
    builtin_proxy = _sr_builtin_proxy_rules()
    seen_rules.update(line.replace(" ", "").casefold() for line in builtin_proxy)
    dedup_custom_ads = []
    ad_domains_lower = set()
    for line in custom_ads:
        key = line.replace(" ", "").casefold()
        if key not in seen_rules:
            seen_rules.add(key)
            dedup_custom_ads.append(line)
            parts = line.split(",")
            if len(parts) >= 2:
                ad_domains_lower.add(parts[1].strip().casefold())
    rows = ["# 精简域名分流：常用国内服务和局域网直连，其余代理。",
            "# 导入节点后，在 Shadowrocket 中启用此配置；全局路由选“配置”。",
            "# 无广告拦截、脚本、HTTPS 解密和外部规则下载。" if not dedup_custom_ads
            else "# 已启用内置离线广告拦截，自定义直连白名单优先放行。",
            "[General]", "ipv6 = true", "prefer-ipv6 = false",
            "dns-server = https://1.1.1.1/dns-query#proxy", "dns-direct-system = true",
            "dns-fallback-system = false", "dns-direct-fallback-proxy = false",
            "bypass-system = true",
            "skip-proxy = localhost, *.local, *.lan, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
            "", "[Rule]", *site_direct]
    if dedup_custom_direct:
        rows.append("# Managed custom direct whitelist")
        rows.extend(dedup_custom_direct)
    rows.extend(builtin_proxy)
    if dedup_custom_ads:
        rows.append("# Managed offline ad-block rules")
        rows.extend(dedup_custom_ads)
    for rule in ("DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT", "DOMAIN,localhost,DIRECT"):
        key = rule.replace(" ", "").casefold()
        if key not in seen_rules:
            seen_rules.add(key)
            rows.append(rule)
    for d in DOMESTIC:
        if d.casefold() in ad_domains_lower:
            continue
        rule = "DOMAIN-SUFFIX," + d + ",DIRECT"
        key = rule.replace(" ", "").casefold()
        if key not in seen_rules:
            seen_rules.add(key)
            rows.append(rule)
    rows += ["IP-CIDR," + r + ",DIRECT,no-resolve" for r in PRIVATE_IP_CIDRS]
    # Domain routing avoids resolving every foreign hostname just to classify its IP.
    rows += ["FINAL,PROXY", "", "[Host]", "localhost = 127.0.0.1", ""]
    return "\n".join(rows)


def _is_ip_literal(value) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _site_direct_domains():
    host = runtime_env.site_domain()
    if not host:
        return ()
    node_host = host if host.startswith("node.") else "node." + host
    return (host, node_host) if node_host != host else (host,)


def _validate_upstream_sr_rules(text: str) -> str:
    """Validate fetched Shadowrocket upstream rules and extract upstream build time."""
    if not isinstance(text, str) or len(text) < 200:
        raise ValueError("上游分流规则内容过短")
    head_lower = text[:2048].lower()
    if "<html" in head_lower or "<!doctype html" in head_lower:
        raise ValueError("上游返回了 HTML 错误页而非分流配置")
    lines = text.splitlines()
    if len(lines) < 50:
        raise ValueError("上游分流规则行数异常")
    has_general = any(line.strip() == "[General]" for line in lines[:200])
    has_rule = any(line.strip() == "[Rule]" for line in lines)
    has_final = any(line.strip().startswith("FINAL,") for line in lines[-200:])
    if not (has_general and has_rule and has_final):
        raise ValueError("上游分流规则缺少必需段落 ([General] / [Rule] / FINAL)")
    build_match = re.search(r"^#\s*build time:\s*(.+)$", text[:2048], flags=re.I | re.M)
    return build_match.group(1).strip() if build_match else ""


_SR_GENERAL_DEFAULTS = (
    "ipv6 = true",
    "prefer-ipv6 = false",
    "dns-server = https://1.1.1.1/dns-query#proxy",
    "dns-direct-system = true",
    "dns-fallback-system = false",
    "dns-direct-fallback-proxy = false",
)
_SR_GENERAL_OVERRIDE_RE = re.compile(
    r"^(?:(?:prefer-)?ipv6|dns-server|dns-direct-system|dns-fallback-system|dns-direct-fallback-proxy)\s*=",
    re.I,
)


def _enable_sr_general_ipv6(conf_text: str) -> str:
    """Normalize IPv6 and zero-leak DNS policy in [General] without duplicating options."""
    out = []
    in_general = inserted = False
    for line in conf_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_general = stripped.casefold() == "[general]"
            out.append(line)
            if in_general and not inserted:
                out.extend(_SR_GENERAL_DEFAULTS)
                inserted = True
        elif not in_general or not _SR_GENERAL_OVERRIDE_RE.match(stripped):
            out.append(line)
    if not inserted:
        return conf_text
    return "\n".join(out) + ("\n" if conf_text.endswith("\n") else "")


def _append_sr_no_resolve(raw: str) -> str:
    """Prevent Shadowrocket IP-CIDR/GEOIP rules from triggering local DNS leaks for domain traffic."""
    stripped = raw.strip()
    if not re.match(r"^(?:IP-CIDR6?|GEOIP)\s*,", stripped, re.I):
        return raw
    parts = [part.strip().casefold() for part in stripped.split(",")]
    if "no-resolve" in parts:
        return raw
    return raw.rstrip() + ",no-resolve"


def inject_site_direct_rules(conf_text: str, *, routing_prefs=None) -> str:
    """Normalize [General] IPv6/DNS policy, inject managed rules, and add no-resolve to IP/GEOIP rules."""
    conf_text = _enable_sr_general_ipv6(conf_text)
    rows = conf_text.splitlines()
    first = next((i + 1 for i, line in enumerate(rows) if line.strip().lower() == "[rule]"), None)
    if first is None:
        return conf_text
    marker = "# Managed site direct rules (keep panel & subscription updates independent of proxy)"
    custom_marker = "# Managed custom direct whitelist"
    ad_marker = "# Managed offline ad-block rules"
    site_direct = _sr_site_direct_rules()
    builtin_proxy = _sr_builtin_proxy_rules()
    raw_custom_direct, raw_custom_ads = _custom_sr_rules(routing_prefs)
    seen_top = {line.replace(" ", "").casefold() for line in site_direct}
    custom_direct = []
    for line in raw_custom_direct:
        key = line.replace(" ", "").casefold()
        if key not in seen_top:
            seen_top.add(key)
            custom_direct.append(line)
    seen_top.update(line.replace(" ", "").casefold() for line in builtin_proxy)
    custom_ads = []
    for line in raw_custom_ads:
        key = line.replace(" ", "").casefold()
        if key not in seen_top:
            seen_top.add(key)
            custom_ads.append(line)
    default_block = [*site_direct, *builtin_proxy]
    managed_lines = [*site_direct, *custom_direct, *builtin_proxy, *custom_ads]
    managed = {line.replace(" ", "").casefold() for line in managed_lines}
    markers = {marker, custom_marker, ad_marker}
    out = rows[:first]
    if custom_direct or custom_ads or rows[first:first + len(default_block)] != default_block or marker in rows:
        out.append(marker)
    out.extend(site_direct)
    if custom_direct:
        out.append(custom_marker)
        out.extend(custom_direct)
    out.extend(builtin_proxy)
    if custom_ads:
        out.append(ad_marker)
        out.extend(custom_ads)
    in_rule = True
    seen_body = set(managed)
    for raw in rows[first:]:
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            in_rule = line.lower() == "[rule]"
            out.append(raw)
            continue
        if in_rule:
            if line in markers:
                continue
            normalized = _append_sr_no_resolve(raw)
            norm_line = normalized.strip()
            if norm_line and not norm_line.startswith("#"):
                norm_key = norm_line.replace(" ", "").casefold()
                if norm_key in seen_body:
                    continue
                seen_body.add(norm_key)
            out.append(normalized)
        else:
            out.append(raw)
    return "\n".join(out) + ("\n" if conf_text.endswith("\n") else "")


def _read_sr_rules_meta(data_dir: Path) -> dict:
    meta_path = data_dir / SR_RULES_META_NAME
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


SR_RULES_SYNC_INTERVAL = 6 * 3600
_sr_rules_sync_lock = threading.Lock()
_china_cidrs_lock = threading.Lock()
_china_cidrs_cache: dict[Path, tuple[int, int, tuple[str, ...]]] = {}
_sr_payload_lock = threading.Lock()
_sr_payload_cache: dict[tuple[Path, str], tuple[int, int, str]] = {}


def sync_shadowrocket_rules(data_dir: Path, *, url: str | None = None, timeout: int = 25) -> dict:
    """Fetch and atomically cache upstream Johnshall sr_top500_whitelist_ad.conf with ETag support."""
    with _sr_rules_sync_lock:
        try:
            return _sync_shadowrocket_rules(data_dir, url=url, timeout=timeout)
        except Exception:
            try:
                meta = dict(_read_sr_rules_meta(data_dir), sync_failed=True)
                runtime_env.atomic_write_json(data_dir / SR_RULES_META_NAME, meta, mode=0o600, indent=2)
            except OSError:
                pass
            raise


def _sync_shadowrocket_rules(data_dir: Path, *, url: str | None, timeout: int) -> dict:
    target_url = (url or os.environ.get("VPS_CONTROL_SR_RULES_URL") or JOHNSHALL_SR_RULES_URL).strip()
    cache_path = data_dir / SR_RULES_CACHE_NAME
    meta_path = data_dir / SR_RULES_META_NAME
    prev_meta = _read_sr_rules_meta(data_dir)
    headers = {"User-Agent": "vps-control/1.0", "Accept-Encoding": "gzip"}
    if cache_path.is_file() and prev_meta.get("url") == target_url:
        try:
            valid_cache = hashlib.sha256(cache_path.read_bytes()).hexdigest() == prev_meta.get("sha256")
        except OSError:
            valid_cache = False
        if valid_cache:
            if prev_meta.get("etag"):
                headers["If-None-Match"] = prev_meta["etag"]
            if prev_meta.get("last_modified"):
                headers["If-Modified-Since"] = prev_meta["last_modified"]
    req = urllib.request.Request(target_url, headers=headers)
    now = int(time.time())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            chunks = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > SR_RULES_MAX_BYTES:
                    raise ValueError("上游分流规则体积超过安全上限")
                chunks.append(chunk)
            raw = b"".join(chunks)
            expected_len = resp.headers.get("Content-Length")
            if expected_len and expected_len.isdigit() and len(raw) != int(expected_len):
                raise ValueError("上游分流规则下载不完整")
            if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                raw = gzip.decompress(raw)
                if len(raw) > SR_RULES_MAX_BYTES:
                    raise ValueError("上游分流规则体积超过安全上限")
            text = raw.decode("utf-8")
            build_time = _validate_upstream_sr_rules(text)
            processed = inject_site_direct_rules(text)
            data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = cache_path.with_suffix(".conf.pending")
            tmp.write_text(processed, encoding="utf-8")
            tmp.chmod(0o644)
            tmp.replace(cache_path)
            meta = {
                "source": "johnshall-sr_top500_whitelist_ad",
                "url": target_url,
                "etag": resp.headers.get("ETag") or "",
                "last_modified": resp.headers.get("Last-Modified") or "",
                "build_time": build_time,
                "updated_at": now,
                "checked_at": now,
                "size": len(processed.encode("utf-8")),
                "sha256": hashlib.sha256(processed.encode("utf-8")).hexdigest(),
            }
            runtime_env.atomic_write_json(meta_path, meta, mode=0o600, indent=2)
            return dict(meta, changed=True)
    except urllib.error.HTTPError as err:
        err.close()
        if err.code == 304 and ("If-None-Match" in headers or "If-Modified-Since" in headers):
            meta = dict(prev_meta, checked_at=now, sync_failed=False)
            runtime_env.atomic_write_json(meta_path, meta, mode=0o600, indent=2)
            return dict(meta, changed=False)
        raise


def shadowrocket_rules_status(data_dir: Path, *, meta: dict | None = None) -> dict:
    if meta is None:
        meta = _read_sr_rules_meta(data_dir) if (data_dir / SR_RULES_CACHE_NAME).is_file() else {}
    source = meta.get("source", "builtin-minimal")
    checked_at = int(meta.get("checked_at") or meta.get("updated_at") or 0)
    if source == "builtin-minimal":
        status = "fallback"
    elif meta.get("sync_failed") or time.time() - checked_at > SR_RULES_SYNC_INTERVAL + 3600:
        status = "stale"
    else:
        status = "current"
    return dict(meta, source=source, checked_at=checked_at, status=status)


def get_shadowrocket_rules_payload(
    data_dir: Path, *, allow_fetch: bool = True, routing_prefs=None, include_custom_prefs: bool = False
) -> tuple[str, dict]:
    """Return (rules_text, metadata) preferring synced Johnshall rules with safe builtin fallback.

    By default (`include_custom_prefs=False`), admin-configured custom direct domains are NOT injected
    so anonymous public endpoints (`/sub-assets/shadowrocket.conf`) never leak private domain whitelists.
    Token-authenticated endpoints pass `include_custom_prefs=True` (or explicit `routing_prefs`).
    """
    if routing_prefs is not None:
        effective_prefs = panel_prefs.validate_routing_prefs(routing_prefs)
    elif include_custom_prefs:
        effective_prefs = panel_prefs.load_prefs(data_dir)["routing_prefs"]
    else:
        effective_prefs = panel_prefs.validate_routing_prefs(panel_prefs.DEFAULT_ROUTING_PREFS)
    prefs_sig = panel_prefs.routing_prefs_signature(effective_prefs)
    cache_path = data_dir / SR_RULES_CACHE_NAME
    origin = runtime_env.hosted_origin()
    cache_key = (cache_path.resolve(), origin, prefs_sig)
    if cache_path.is_file():
        try:
            st = cache_path.stat()
            sig = (st.st_mtime_ns, st.st_size)
            with _sr_payload_lock:
                hit = _sr_payload_cache.get(cache_key)
                if hit is not None and hit[:2] == sig:
                    meta = _read_sr_rules_meta(data_dir)
                    meta.setdefault("source", "johnshall-sr_top500_whitelist_ad")
                    return hit[2], shadowrocket_rules_status(data_dir, meta=meta)
            cached = cache_path.read_text(encoding="utf-8")
            _validate_upstream_sr_rules(cached)
            injected = inject_site_direct_rules(cached, routing_prefs=effective_prefs)
            with _sr_payload_lock:
                if len(_sr_payload_cache) >= 32:
                    _sr_payload_cache.clear()
                _sr_payload_cache[cache_key] = (*sig, injected)
            meta = _read_sr_rules_meta(data_dir)
            meta.setdefault("source", "johnshall-sr_top500_whitelist_ad")
            return injected, shadowrocket_rules_status(data_dir, meta=meta)
        except (OSError, ValueError):
            with _sr_payload_lock:
                _sr_payload_cache.pop(cache_key, None)
    if allow_fetch:
        try:
            meta = sync_shadowrocket_rules(data_dir, timeout=15)
            st = cache_path.stat()
            cached = cache_path.read_text(encoding="utf-8")
            _validate_upstream_sr_rules(cached)
            injected = inject_site_direct_rules(cached, routing_prefs=effective_prefs)
            with _sr_payload_lock:
                if len(_sr_payload_cache) >= 32:
                    _sr_payload_cache.clear()
                _sr_payload_cache[cache_key] = (st.st_mtime_ns, st.st_size, injected)
            return injected, shadowrocket_rules_status(data_dir, meta=meta)
        except Exception:
            with _sr_payload_lock:
                _sr_payload_cache.pop(cache_key, None)
    meta = {"source": "builtin-minimal", "build_time": "", "updated_at": 0}
    return shadowrocket_rules(routing_prefs=effective_prefs), shadowrocket_rules_status(data_dir, meta=meta)


def _china_ipv4_cidrs(base_dir: Path | None = None):
    root = base_dir if base_dir is not None else runtime_env.BASE
    path = (root / "china-ipv4.txt").resolve()
    st = path.stat()
    sig = (st.st_mtime_ns, st.st_size)
    with _china_cidrs_lock:
        hit = _china_cidrs_cache.get(path)
        if hit is not None and hit[:2] == sig:
            return list(hit[2])
    cidrs = tuple(line for line in path.read_text().splitlines()
                  if line and not line.startswith("#"))
    with _china_cidrs_lock:
        _china_cidrs_cache[path] = (*sig, cidrs)
    return list(cidrs)


def _direct_domains_for_node(node) -> list[str]:
    domains = list(_site_direct_domains())
    seen = {d.casefold() for d in domains}
    for raw in (node.get("endpoint"), node.get("ipv6_endpoint")):
        ep = str(raw or "").strip()
        if not ep:
            continue
        try:
            ipaddress.ip_address(ep)
        except ValueError:
            if ep.casefold() not in seen:
                domains.append(ep)
                seen.add(ep.casefold())
    return domains


METACUBEX_MRS_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
METACUBEX_SRS_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo"


def _mihomo_rule_providers(proxy_group: str) -> dict:
    specs = (
        ("ads", "domain", f"{METACUBEX_MRS_BASE}/geosite/category-ads-all.mrs"),
        ("openai", "domain", f"{METACUBEX_MRS_BASE}/geosite/openai.mrs"),
        ("anthropic", "domain", f"{METACUBEX_MRS_BASE}/geosite/anthropic.mrs"),
        ("google", "domain", f"{METACUBEX_MRS_BASE}/geosite/google.mrs"),
        ("youtube", "domain", f"{METACUBEX_MRS_BASE}/geosite/youtube.mrs"),
        ("telegram", "domain", f"{METACUBEX_MRS_BASE}/geosite/telegram.mrs"),
        ("telegram-ip", "ipcidr", f"{METACUBEX_MRS_BASE}/geoip/telegram.mrs"),
        ("github", "domain", f"{METACUBEX_MRS_BASE}/geosite/github.mrs"),
        ("geolocation-not-cn", "domain", f"{METACUBEX_MRS_BASE}/geosite/geolocation-!cn.mrs"),
        ("apple-cn", "domain", f"{METACUBEX_MRS_BASE}/geosite/apple-cn.mrs"),
        ("cn", "domain", f"{METACUBEX_MRS_BASE}/geosite/cn.mrs"),
        ("cn-ip", "ipcidr", f"{METACUBEX_MRS_BASE}/geoip/cn.mrs"),
    )
    return {
        tag: {
            "type": "http",
            "behavior": behavior,
            "format": "mrs",
            "url": url,
            "path": f"./ruleset/{tag}.mrs",
            "interval": 86400,
            "proxy": proxy_group,
        }
        for tag, behavior, url in specs
    }


def _safe_mihomo_proxy_name(candidate: str, forbidden: set[str]) -> str:
    """Avoid colliding with Mihomo built-in keywords, proxy group names, or existing proxy names."""
    forbidden_upper = {item.upper() for item in forbidden}
    name = candidate
    if name in forbidden or name.upper() in forbidden_upper:
        name = "节点 · " + name
    base = name
    idx = 2
    while name in forbidden or name.upper() in forbidden_upper:
        name = f"{base} ({idx})"
        idx += 1
    forbidden.add(name)
    return name


def mihomo_profile(node, user, *, base_dir: Path | None = None, routing_prefs=None):
    china = _china_ipv4_cidrs(base_dir)
    direct_domains = _direct_domains_for_node(node)
    custom_exact, custom_suffix, custom_block_ads = _split_custom_direct_domains(routing_prefs)
    auto_group = "⚡ 自动优选"
    ai_group = "🤖 AI 服务"
    raw_name = client_name(node, user)
    group = "节点" if raw_name == "代理" else "代理"
    forbidden = {
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL",
        group, auto_group, ai_group,
    }
    name = _safe_mihomo_proxy_name(raw_name, forbidden)
    proxies = [{"name": name, "type": "vless",
                "server": node["endpoint"], "port": node["port"], "uuid": user["id"],
                "network": "tcp", "udp": True, "tls": True, "tfo": True, "flow": "xtls-rprx-vision",
                "packet-encoding": "xudp",
                "servername": node["sni"], "client-fingerprint": "chrome",
                "reality-opts": {"public-key": node["public_key"],
                                 "short-id": node["short_id"],
                                 "support-x25519mlkem768": True}}]
    v6_ep = ipv6_endpoint_of(node)
    if v6_ep:
        v6_name = _safe_mihomo_proxy_name(name + " · IPv6", forbidden)
        proxies.append({"name": v6_name, "type": "vless",
                        "server": v6_ep, "port": node["port"], "uuid": user["id"],
                        "network": "tcp", "udp": True, "tls": True, "tfo": True, "flow": "xtls-rprx-vision",
                        "packet-encoding": "xudp", "ip-version": "ipv6",
                        "servername": node["sni"], "client-fingerprint": "chrome",
                        "reality-opts": {"public-key": node["public_key"],
                                         "short-id": node["short_id"],
                                         "support-x25519mlkem768": True}})
    raw_names = [p["name"] for p in proxies]
    proxy_groups = []
    if v6_ep:
        proxy_groups.append({"name": group, "type": "select", "proxies": [auto_group, *raw_names]})
        proxy_groups.append({
            "name": auto_group,
            "type": "url-test",
            "proxies": raw_names,
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 25,
            "lazy": True,
        })
        proxy_groups.append({"name": ai_group, "type": "select", "proxies": [*raw_names, group]})
    else:
        proxy_groups.append({"name": group, "type": "select", "proxies": raw_names})
        proxy_groups.append({"name": ai_group, "type": "select", "proxies": [*raw_names, group]})
    node_ep = str(node.get("endpoint") or "").strip()
    site_host = runtime_env.site_domain() or (node_ep if node_ep and not _is_ip_literal(node_ep) else "")
    site_root = site_host.removeprefix("node.").removeprefix("v6.") if site_host else ""
    site_wild = {site_root.casefold(), f"node.{site_root}".casefold(), f"v6.{site_root}".casefold()} if site_root else set()
    fake_ip_filter = list(dict.fromkeys([
        "*.lan", "*.local", "localhost",
        *([site_root, "*." + site_root] if site_root else []),
        *[d for d in direct_domains if d.casefold() not in site_wild],
        *custom_exact,
        *["+." + s for s in custom_suffix],
        "+.msftconnecttest.com", "+.msftncsi.com",
        "+.pool.ntp.org", "time.*.com", "ntp.*.com",
    ]))
    has_v6_node = bool(v6_ep)
    v6_suffix = "#disable-ipv6=true" if has_v6_node else ""
    overseas_doh = [
        "https://1.1.1.1/dns-query" + v6_suffix,
        "https://dns.google/dns-query" + v6_suffix,
    ]
    domestic_doh = [
        "https://doh.pub/dns-query" + v6_suffix,
        "https://dns.alidns.com/dns-query" + v6_suffix,
    ]
    ad_domains_lower = {ad.casefold() for ad in panel_prefs.BUILTIN_AD_DOMAINS} if custom_block_ads else set()
    effective_domestic = [d for d in DOMESTIC if d.casefold() not in ad_domains_lower]
    nameserver_policy = {
        "challenges.cloudflare.com": overseas_doh,
        "+.cloudflare.com": overseas_doh,
        "+.claude.ai": overseas_doh,
        "+.anthropic.com": overseas_doh,
        "+.claude.com": overseas_doh,
        "+.claudeusercontent.com": overseas_doh,
        **({site_root: domestic_doh, "+." + site_root: domestic_doh} if site_root else {}),
        **{"+." + d: domestic_doh for d in effective_domestic},
        "rule-set:cn,apple-cn": domestic_doh,
        **{d: domestic_doh for d in custom_exact},
        **{"+." + s: domestic_doh for s in custom_suffix},
    }
    config = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "ipv6": has_v6_node,
        "log-level": "warning",
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-idle": 600,
        "keep-alive-interval": 30,
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": ["Mijia Cloud", "+.oray.com"],
        },
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rule-providers": _mihomo_rule_providers(group),
        "dns": {"enable": True, "ipv6": has_v6_node, "enhanced-mode": "fake-ip",
                "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                "fake-ip-filter": fake_ip_filter,
                "nameserver": overseas_doh,
                "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
                "direct-nameserver": ["223.5.5.5" + v6_suffix, "119.29.29.29" + v6_suffix],
                "nameserver-policy": nameserver_policy,
                "respect-rules": True},
        "rules": list(dict.fromkeys(
            ["DOMAIN," + d + ",DIRECT" for d in direct_domains] +
            ([f"DOMAIN-SUFFIX,{site_root},DIRECT"] if site_root else []) +
            ([f"IP-CIDR,{_ipv4_literal(node.get('public_ipv4'))}/32,DIRECT,no-resolve"]
             if _ipv4_literal(node.get("public_ipv4")) else []) +
            ["DOMAIN," + d + ",DIRECT" for d in custom_exact] +
            ["DOMAIN-SUFFIX," + s + ",DIRECT" for s in custom_suffix] +
            ["DOMAIN,doh.pub,DIRECT",
             "DOMAIN,dns.alidns.com,DIRECT",
             f"DOMAIN,dns.google,{group}",
             f"IP-CIDR,1.1.1.1/32,{group},no-resolve",
             f"IP-CIDR,8.8.8.8/32,{group},no-resolve",
             "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"] +
            (["DOMAIN-SUFFIX," + ad + ",REJECT" for ad in panel_prefs.BUILTIN_AD_DOMAINS]
             if custom_block_ads else []) +
            ["RULE-SET,ads,REJECT",
             f"RULE-SET,openai,{ai_group}",
             f"RULE-SET,anthropic,{ai_group}",
             f"DOMAIN-SUFFIX,claude.com,{ai_group}",
             f"DOMAIN-SUFFIX,claudeusercontent.com,{ai_group}",
             f"DOMAIN,challenges.cloudflare.com,{ai_group}",
             f"DOMAIN-SUFFIX,cloudflare.com,{group}",
             "RULE-SET,apple-cn,DIRECT",
             "RULE-SET,cn,DIRECT",
             f"RULE-SET,google,{group}",
             f"RULE-SET,youtube,{group}",
             f"RULE-SET,telegram,{group}",
             f"RULE-SET,github,{group}",
             f"RULE-SET,geolocation-not-cn,{group}"] +
            ["DOMAIN-SUFFIX," + d + ",DIRECT" for d in effective_domestic] +
            ["IP-CIDR," + r + ",DIRECT,no-resolve" for r in PRIVATE_IP_CIDRS] +
            [f"RULE-SET,telegram-ip,{group},no-resolve",
             "RULE-SET,cn-ip,DIRECT,no-resolve"] +
            ["IP-CIDR," + r + ",DIRECT" for r in china] + [f"MATCH,{group}"]
        )),
    }
    # JSON is valid YAML; this avoids adding a YAML library for one export.
    return json.dumps(config, ensure_ascii=False, indent=2)


def _singbox_rule_sets(download_detour: str) -> list[dict]:
    specs = (
        ("geosite-ads", f"{METACUBEX_SRS_BASE}/geosite/category-ads-all.srs"),
        ("geosite-openai", f"{METACUBEX_SRS_BASE}/geosite/openai.srs"),
        ("geosite-anthropic", f"{METACUBEX_SRS_BASE}/geosite/anthropic.srs"),
        ("geosite-google", f"{METACUBEX_SRS_BASE}/geosite/google.srs"),
        ("geosite-youtube", f"{METACUBEX_SRS_BASE}/geosite/youtube.srs"),
        ("geosite-telegram", f"{METACUBEX_SRS_BASE}/geosite/telegram.srs"),
        ("geoip-telegram", f"{METACUBEX_SRS_BASE}/geoip/telegram.srs"),
        ("geosite-github", f"{METACUBEX_SRS_BASE}/geosite/github.srs"),
        ("geosite-geolocation-not-cn", f"{METACUBEX_SRS_BASE}/geosite/geolocation-!cn.srs"),
        ("geosite-apple-cn", f"{METACUBEX_SRS_BASE}/geosite/apple-cn.srs"),
        ("geosite-cn", f"{METACUBEX_SRS_BASE}/geosite/cn.srs"),
        ("geoip-cn", f"{METACUBEX_SRS_BASE}/geoip/cn.srs"),
    )
    return [
        {
            "tag": tag,
            "type": "remote",
            "format": "binary",
            "url": url,
            "download_detour": download_detour,
            "update_interval": "1d",
        }
        for tag, url in specs
    ]


def singbox_profile(node, user, *, base_dir: Path | None = None, routing_prefs=None):
    """Build a feature-complete Sing-box 1.12+/1.14+ JSON profile with auto-updating .srs rule_sets and built-in fallback."""
    china = _china_ipv4_cidrs(base_dir)
    direct_domains = _direct_domains_for_node(node)
    custom_exact, custom_suffix, custom_block_ads = _split_custom_direct_domains(routing_prefs)
    raw_name = node.get("subscription_name") or "proxy"
    forbidden = {"direct", "block", "dns-out", "select", "auto", "ai"}
    name = _safe_mihomo_proxy_name(raw_name, forbidden)
    v6_ep = ipv6_endpoint_of(node)
    primary_outbound = {
        "type": "vless",
        "tag": name,
        "server": node["endpoint"],
        "server_port": node["port"],
        "uuid": user["id"],
        "flow": "xtls-rprx-vision",
        "packet_encoding": "xudp",
        "tcp_fast_open": True,
        "domain_resolver": {"server": "local", "strategy": "ipv4_only"},
        "tls": {
            "enabled": True,
            "server_name": node["sni"],
            "utls": {"enabled": True, "fingerprint": "chrome"},
            "reality": {
                "enabled": True,
                "public_key": node["public_key"],
                "short_id": node["short_id"],
            },
        },
    }
    outbounds = [primary_outbound]
    final_tag = name
    if v6_ep:
        v6_tag = _safe_mihomo_proxy_name(name + " · IPv6", forbidden)
        outbounds.append({
            "type": "vless",
            "tag": v6_tag,
            "server": v6_ep,
            "server_port": node["port"],
            "uuid": user["id"],
            "flow": "xtls-rprx-vision",
            "packet_encoding": "xudp",
            "tcp_fast_open": True,
            "domain_resolver": {"server": "local", "strategy": "ipv6_only"},
            "tls": {
                "enabled": True,
                "server_name": node["sni"],
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": node["public_key"],
                    "short_id": node["short_id"],
                },
            },
        })
        outbounds.append({
            "type": "urltest",
            "tag": "auto",
            "outbounds": [name, v6_tag],
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 25,
        })
        outbounds.append({
            "type": "selector",
            "tag": "select",
            "outbounds": ["auto", name, v6_tag],
            "default": "auto",
        })
        outbounds.append({
            "type": "selector",
            "tag": "ai",
            "outbounds": [name, v6_tag, "select"],
            "default": name,
        })
        final_tag = "select"
    else:
        outbounds.append({
            "type": "selector",
            "tag": "ai",
            "outbounds": [name],
            "default": name,
        })
    node_ep = str(node.get("endpoint") or "").strip()
    site_host = runtime_env.site_domain() or (node_ep if node_ep and not _is_ip_literal(node_ep) else "")
    site_root = site_host.removeprefix("node.").removeprefix("v6.") if site_host else ""
    direct_seen = {d.casefold() for d in direct_domains}
    sb_custom_exact = [d for d in custom_exact if d.casefold() not in direct_seen]
    sb_custom_suffix = [s for s in custom_suffix if not site_root or s.casefold() != site_root.casefold()]
    ad_domains_lower = {ad.casefold() for ad in panel_prefs.BUILTIN_AD_DOMAINS} if custom_block_ads else set()
    effective_domestic = [d for d in DOMESTIC if d.casefold() not in ad_domains_lower]
    self_v4 = _ipv4_literal(node.get("public_ipv4"))
    self_v4_cidrs = [f"{self_v4}/32"] if self_v4 else []
    outbounds.append({"type": "direct", "tag": "direct", "domain_resolver": {"server": "local", "strategy": "ipv4_only"}})
    config = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "remote", "type": "https", "server": "1.1.1.1", "detour": final_tag},
                {"tag": "local", "type": "udp", "server": "223.5.5.5"},
            ],
            "rules": [
                *([{"domain": direct_domains, "server": "local"}] if direct_domains else []),
                *([{"domain_suffix": [site_root], "server": "local"}] if site_root else []),
                *([{"domain": sb_custom_exact, "server": "local"}] if sb_custom_exact else []),
                *([{"domain_suffix": sb_custom_suffix, "server": "local"}] if sb_custom_suffix else []),
                {"domain": ["challenges.cloudflare.com"], "server": "remote"},
                {"domain_suffix": ["cloudflare.com", "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com"], "server": "remote"},
                {"rule_set": ["geosite-apple-cn", "geosite-cn"], "server": "local"},
                {"domain_suffix": effective_domestic, "server": "local"},
            ],
            "final": "remote",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
        ],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": {"server": "local", "strategy": "ipv4_only"},
            "rule_set": _singbox_rule_sets(final_tag),
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                *([{"domain": direct_domains, "outbound": "direct"}] if direct_domains else []),
                *([{"domain_suffix": [site_root], "outbound": "direct"}] if site_root else []),
                *([{"ip_cidr": self_v4_cidrs, "outbound": "direct"}] if self_v4_cidrs else []),
                *([{"domain": sb_custom_exact, "outbound": "direct"}] if sb_custom_exact else []),
                *([{"domain_suffix": sb_custom_suffix, "outbound": "direct"}] if sb_custom_suffix else []),
                {"protocol": "quic", "action": "reject"},
                *([{"domain_suffix": list(panel_prefs.BUILTIN_AD_DOMAINS), "action": "reject"}] if custom_block_ads else []),
                {"rule_set": ["geosite-ads"], "action": "reject"},
                {"rule_set": ["geosite-openai", "geosite-anthropic"], "outbound": "ai"},
                {"domain_suffix": ["claude.com", "claudeusercontent.com"], "outbound": "ai"},
                {"domain": ["challenges.cloudflare.com"], "outbound": "ai"},
                {"domain_suffix": ["cloudflare.com"], "outbound": final_tag},
                {"rule_set": ["geosite-apple-cn", "geosite-cn", "geoip-cn"], "outbound": "direct"},
                {"rule_set": [
                    "geosite-google", "geosite-youtube", "geosite-telegram",
                    "geoip-telegram", "geosite-github", "geosite-geolocation-not-cn",
                ], "outbound": final_tag},
                {"domain_suffix": effective_domestic, "outbound": "direct"},
                {"ip_cidr": PRIVATE_IP_CIDRS + china, "outbound": "direct"},
            ],
            "final": final_tag,
        },
    }
    return json.dumps(config, ensure_ascii=False, indent=2)


def subscription_userinfo_header(user):
    """Build standard Subscription-Userinfo header used by Clash, Mihomo, Shadowrocket and Hiddify."""
    usage = user.get("usage") or {}
    upload = int(usage.get("uplink", 0) or 0)
    download = int(usage.get("downlink", 0) or 0)
    quota_gb = float(user.get("quota_gb", 0) or 0)
    total = int(quota_gb * (1024 ** 3)) if quota_gb > 0 else 0
    parts = [f"upload={upload}", f"download={download}", f"total={total}"]
    if user.get("expires_at") is not None:
        parts.append(f"expire={int(user['expires_at'])}")
    return "; ".join(parts)
