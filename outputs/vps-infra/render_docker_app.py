#!/usr/bin/env python3
"""Standard Docker micro-app onboarding template renderer (Nginx 8443 + Certbot + loopback Docker).

Pure Python 3.10+ standard library. Generates hardened, zero-Caddy configuration artifacts:
1. Host Nginx site config (port 80 ACME webroot + 301 HTTPS; 127.0.0.1:8443 ssl + http2 on
   + full security headers + WebSocket passthrough + hard 404 block paths).
2. Host Nginx 443 Stream SNI mapping snippet for /etc/nginx/streams-enabled/vps-stream.conf.
3. Hardened Docker Compose service snippet bound strictly to 127.0.0.1:<port>:<container_port>.
4. One-shot Certbot webroot certificate command and nftables zero-new-port checklist.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Sequence

DEFAULT_WEBROOT = "/var/www/vps-acme"
DEFAULT_MEM_LIMIT = "128m"
DEFAULT_CLIENT_MAX_BODY = "20m"
DEFAULT_CONTAINER_PORT = 80
SAFE_PORT_MIN = 18000
SAFE_PORT_MAX = 18999

RESERVED_PORTS = frozenset({22, 80, 443, 8080, 8443, 9443, 18080, 18443})
RESERVED_APP_NAMES = frozenset({
    "vps-site", "veilport", "default", "nginx", "vps-web", "vps-xray", "caddy",
    "infra-caddy", "certbot", "root", "admin",
})
RESERVED_DOMAINS = frozenset({"example.com", "node.example.com", "v6.example.com"})

APP_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{1,199}$")
SIZE_RE = re.compile(r"^[1-9][0-9]{0,4}[kKmMgG]$")
MEM_RE = re.compile(r"^[1-9][0-9]{0,4}[mMgG]$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,127}$")
WEBROOT_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,199}$")
NETWORK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

PRESETS: dict[str, dict[str, Any]] = {
    "vaultwarden": {
        "name": "vaultwarden",
        "domain": "vault.example.com",
        "port": 18000,
        "container_port": 80,
        "image": "vaultwarden/server:latest",
        "mem_limit": "256m",
        "client_max_body": "20m",
        "websocket_paths": (),
        "exact_proxy_paths": ("/notifications/hub/negotiate",),
        "exact_websocket_paths": ("/notifications/hub",),
        "block_paths": ("/admin",),
        "healthcheck_path": "/alive",
        "nginx_filename": "vault.conf",
        "volumes": ("/opt/infra/vaultwarden/data:/data",),
        "extra_env": {
            "DOMAIN": "https://{domain}",
            "SIGNUPS_ALLOWED": "${VW_SIGNUPS_ALLOWED:-false}",
            "INVITATIONS_ALLOWED": "false",
            "SHOW_PASSWORD_HINT": "false",
            "WEBSOCKET_ENABLED": "true",
            "EXTENDED_LOGGING": "true",
            "LOG_LEVEL": "warn",
            "ADMIN_TOKEN": "",
            "ROCKET_ADDRESS": "0.0.0.0",
            "ROCKET_PORT": "80",
            "TZ": "Asia/Shanghai",
        },
    },
    "ntfy": {
        "name": "ntfy",
        "domain": "notify.example.com",
        "port": 18081,
        "container_port": 80,
        "image": "binwiederhier/ntfy:latest",
        "command": ("serve",),
        "mem_limit": "64m",
        "client_max_body": "15m",
        "websocket_paths": (),
        "exact_proxy_paths": (),
        "exact_websocket_paths": (),
        "block_paths": (),
        "proxy_streaming": True,
        "conditional_websocket": True,
        "healthcheck_path": "/v1/health",
        "healthcheck_test": (
            "CMD-SHELL",
            'wget -q -T 3 --tries=1 http://127.0.0.1:80/v1/health -O - | grep -Eq \'"healthy"[[:space:]]*:[[:space:]]*true\' || exit 1',
        ),
        "init": True,
        "nginx_filename": "apps-notify.conf",
        "volumes": (
            "/opt/infra/ntfy/cache:/var/cache/ntfy",
            "/opt/infra/ntfy/lib:/var/lib/ntfy",
        ),
        "extra_env": {
            "NTFY_BASE_URL": "https://{domain}",
            "NTFY_BEHIND_PROXY": "true",
            "NTFY_AUTH_DEFAULT_ACCESS": "deny-all",
            "NTFY_AUTH_FILE": "/var/lib/ntfy/user.db",
            "NTFY_CACHE_FILE": "/var/cache/ntfy/cache.db",
            "NTFY_ENABLE_LOGIN": "true",
            "NTFY_ENABLE_SIGNUP": "false",
            "NTFY_UPSTREAM_BASE_URL": "https://ntfy.sh",
            "TZ": "Asia/Shanghai",
        },
    },
    "goatcounter": {
        "name": "goatcounter",
        "domain": "stats.example.com",
        "port": 18082,
        "container_port": 8080,
        "image": "arp242/goatcounter:latest",
        "command": (
            "serve",
            "-listen",
            ":8080",
            "-tls",
            "http",
            "-automigrate",
            "-db",
            "sqlite+/home/goatcounter/goatcounter-data/goatcounter.sqlite3",
        ),
        "mem_limit": "96m",
        "client_max_body": "2m",
        "websocket_paths": (),
        "exact_proxy_paths": (),
        "exact_websocket_paths": (),
        "cross_origin_paths": ("/count.js", "/count"),
        "block_paths": (),
        "healthcheck_path": "/status",
        "healthcheck_test": (
            "CMD-SHELL",
            "wget -q -T 3 --spider http://127.0.0.1:8080/status || exit 1",
        ),
        "nginx_filename": "apps-stats.conf",
        "volumes": (
            "/opt/infra/goatcounter/data:/home/goatcounter/goatcounter-data",
        ),
        "extra_env": {
            "TZ": "Asia/Shanghai",
        },
    },
}


def validate_app_name(name: str) -> str:
    if not isinstance(name, str) or not APP_NAME_RE.fullmatch(name):
        raise ValueError(f"非法应用名称（仅允许小写字母开头、a-z/0-9/-，1~32 字符）: {name!r}")
    if name in RESERVED_APP_NAMES:
        raise ValueError(f"应用名称与保留组件冲突: {name!r}")
    return name


def validate_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise ValueError(f"非法域名: {domain!r}")
    cleaned = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(cleaned):
        raise ValueError(f"非法 FQDN 域名: {domain!r}")
    if cleaned in RESERVED_DOMAINS:
        raise ValueError(f"域名与核心站点/节点域名冲突: {cleaned!r}")
    return cleaned


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"端口号必须为整数: {port!r}")
    if port in RESERVED_PORTS:
        raise ValueError(f"端口 {port} 与保留/既有服务端口冲突")
    if not (SAFE_PORT_MIN <= port <= SAFE_PORT_MAX):
        raise ValueError(
            f"端口 {port} 超出本机安全高位端口区间 ({SAFE_PORT_MIN}-{SAFE_PORT_MAX})"
        )
    return port


def validate_container_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"容器内端口非法（需 1-65535）: {port!r}")
    return port


def validate_image(image: str | None) -> str:
    if image is None or not str(image).strip():
        return "ghcr.io/example/app:latest"
    cleaned = str(image).strip()
    if ".." in cleaned or not IMAGE_RE.fullmatch(cleaned):
        raise ValueError(f"非法 Docker 镜像引用: {image!r}")
    return cleaned


def validate_mem_limit(mem_limit: str) -> str:
    if not isinstance(mem_limit, str) or not MEM_RE.fullmatch(mem_limit.strip()):
        raise ValueError(f"非法内存上限（示例 128m、256m、1g）: {mem_limit!r}")
    return mem_limit.strip().lower()


def validate_client_max_body(size: str) -> str:
    if not isinstance(size, str) or not SIZE_RE.fullmatch(size.strip()):
        raise ValueError(f"非法 client_max_body_size（示例 20m、512k）: {size!r}")
    return size.strip().lower()


def validate_webroot(webroot: str) -> str:
    if not isinstance(webroot, str):
        raise ValueError(f"非法 webroot 路径: {webroot!r}")
    cleaned = webroot.strip().rstrip("/") or "/"
    if cleaned == "/" or ".." in Path(cleaned).parts or not WEBROOT_RE.fullmatch(cleaned):
        raise ValueError(f"非法 ACME webroot 路径: {webroot!r}")
    return cleaned


def validate_paths(paths: Sequence[str] | None, *, label: str) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in paths or ():
        if not isinstance(raw, str):
            raise ValueError(f"非法 {label} 路径: {raw!r}")
        p = raw.strip()
        if not p or ".." in p or not PATH_RE.fullmatch(p):
            raise ValueError(f"非法 {label} 路径（必须以 / 开头且无特殊字符）: {raw!r}")
        if p == "/":
            raise ValueError(f"{label} 不允许为根路径 '/'")
        if p not in seen:
            seen.add(p)
            result.append(p)
    return result


def validate_healthcheck_path(path: str | None) -> str:
    if not path:
        return "/"
    cleaned = str(path).strip()
    if ".." in cleaned or not PATH_RE.fullmatch(cleaned):
        raise ValueError(f"非法健康检查路径: {path!r}")
    return cleaned


def validate_volume_entry(entry: str) -> str:
    if not isinstance(entry, str):
        raise ValueError(f"非法挂载卷配置: {entry!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in entry):
        raise ValueError(f"挂载卷配置禁止包含换行或控制字符: {entry!r}")
    cleaned = entry.strip()
    if not cleaned or ":" not in cleaned or ".." in cleaned:
        raise ValueError(f"非法挂载卷格式: {entry!r}")
    return cleaned


def validate_env_pair(key: str, value: str) -> tuple[str, str]:
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key):
        raise ValueError(f"非法环境变量名: {key!r}")
    if not isinstance(value, str):
        raise ValueError(f"环境变量值必须为字符串: {key!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"环境变量 {key!r} 的值禁止包含换行或控制字符")
    return key, value


def validate_network_name(network_name: str | None) -> str | None:
    if network_name is None:
        return None
    if not isinstance(network_name, str) or not NETWORK_NAME_RE.fullmatch(network_name.strip()):
        raise ValueError(f"非法 Docker 网络名称: {network_name!r}")
    return network_name.strip()


def validate_command_args(args: Sequence[str] | None, *, label: str = "command") -> list[str]:
    if not args:
        return []
    out: list[str] = []
    for item in args:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"非法 {label} 参数: {item!r}")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise ValueError(f"{label} 参数禁止包含换行或控制字符: {item!r}")
        out.append(item)
    return out


def render_nginx_site(
    *,
    name: str,
    domain: str,
    port: int,
    websocket_paths: Sequence[str] = (),
    exact_proxy_paths: Sequence[str] = (),
    exact_websocket_paths: Sequence[str] = (),
    cross_origin_paths: Sequence[str] = (),
    block_paths: Sequence[str] = (),
    proxy_streaming: bool = False,
    conditional_websocket: bool = False,
    client_max_body: str = DEFAULT_CLIENT_MAX_BODY,
    webroot: str = DEFAULT_WEBROOT,
    ipv6: bool = True,
    http2_directive: bool = True,
) -> str:
    """Render host Nginx site config (80 ACME+301, 127.0.0.1:8443 ssl + HTTP/2)."""
    name = validate_app_name(name)
    domain = validate_domain(domain)
    port = validate_port(port)
    ws_paths = validate_paths(websocket_paths, label="websocket_paths")
    ep_paths = validate_paths(exact_proxy_paths, label="exact_proxy_paths")
    ews_paths = validate_paths(exact_websocket_paths, label="exact_websocket_paths")
    co_paths = validate_paths(cross_origin_paths, label="cross_origin_paths")
    blk_paths = validate_paths(block_paths, label="block_paths")
    client_max_body = validate_client_max_body(client_max_body)
    webroot = validate_webroot(webroot)

    listen_v6_80 = "    listen [::]:80;\n" if ipv6 else ""
    cert_dir = f"/etc/letsencrypt/live/{domain}"
    err_log = f"/var/log/nginx/{name}-error.log"

    upgrade_map_var = f"${name.replace('-', '_')}_connection_upgrade"
    upgrade_map_block = (
        f"map $http_upgrade {upgrade_map_var} {{\n"
        f"    default upgrade;\n"
        f'    ""      "";\n'
        f"}}\n\n"
        if conditional_websocket
        else ""
    )

    blocks: list[str] = []
    for bp in blk_paths:
        blocks.append(
            f"    location ^~ {bp} {{\n"
            f"        return 404;\n"
            f"    }}"
        )
    for cop in co_paths:
        blocks.append(
            f"    location = {cop} {{\n"
            f'        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
            f'        add_header X-Content-Type-Options "nosniff" always;\n'
            f'        add_header Referrer-Policy "no-referrer" always;\n'
            f'        add_header X-Robots-Tag "noindex, nofollow" always;\n'
            f'        add_header Cross-Origin-Resource-Policy "cross-origin" always;\n'
            f"        proxy_http_version 1.1;\n"
            f"        proxy_pass http://127.0.0.1:{port};\n"
            f"        proxy_set_header Host $host;\n"
            f"        proxy_set_header X-Real-IP $remote_addr;\n"
            f"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            f"        proxy_set_header X-Forwarded-Proto https;\n"
            f"        proxy_read_timeout 30s;\n"
            f"    }}"
        )
    for ep in ep_paths:
        blocks.append(
            f"    location = {ep} {{\n"
            f"        proxy_http_version 1.1;\n"
            f"        proxy_pass http://127.0.0.1:{port};\n"
            f"        proxy_set_header Host $host;\n"
            f"        proxy_set_header X-Real-IP $remote_addr;\n"
            f"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            f"        proxy_set_header X-Forwarded-Proto https;\n"
            f"        proxy_read_timeout 120s;\n"
            f"    }}"
        )
    for ewp in ews_paths:
        blocks.append(
            f"    location = {ewp} {{\n"
            f"        proxy_http_version 1.1;\n"
            f"        proxy_pass http://127.0.0.1:{port};\n"
            f"        proxy_set_header Upgrade $http_upgrade;\n"
            f'        proxy_set_header Connection "upgrade";\n'
            f"        proxy_set_header Host $host;\n"
            f"        proxy_set_header X-Real-IP $remote_addr;\n"
            f"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            f"        proxy_set_header X-Forwarded-Proto https;\n"
            f"        proxy_read_timeout 3600s;\n"
            f"        proxy_send_timeout 3600s;\n"
            f"    }}"
        )
    for wp in ws_paths:
        blocks.append(
            f"    location {wp} {{\n"
            f"        proxy_http_version 1.1;\n"
            f"        proxy_pass http://127.0.0.1:{port};\n"
            f"        proxy_set_header Upgrade $http_upgrade;\n"
            f'        proxy_set_header Connection "upgrade";\n'
            f"        proxy_set_header Host $host;\n"
            f"        proxy_set_header X-Real-IP $remote_addr;\n"
            f"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            f"        proxy_set_header X-Forwarded-Proto https;\n"
            f"        proxy_read_timeout 3600s;\n"
            f"        proxy_send_timeout 3600s;\n"
            f"    }}"
        )
    extra_locations = ("\n" + "\n".join(blocks) + "\n") if blocks else "\n"

    root_ws_lines = (
        f"        proxy_set_header Upgrade $http_upgrade;\n"
        f"        proxy_set_header Connection {upgrade_map_var};\n"
        if conditional_websocket
        else ""
    )
    if proxy_streaming:
        root_stream_lines = (
            "        proxy_buffering off;\n"
            "        proxy_request_buffering off;\n"
            "        proxy_cache off;\n"
            "        proxy_read_timeout 3m;\n"
            "        proxy_send_timeout 3m;\n"
        )
    else:
        root_stream_lines = "        proxy_read_timeout 120s;\n"

    listen_https = (
        "    listen 127.0.0.1:8443 ssl;\n    http2 on;\n"
        if http2_directive
        else "    listen 127.0.0.1:8443 ssl http2;\n"
    )
    return (
        f"# Auto-generated by render_docker_app.py for {name} ({domain})\n"
        f"# Unified host Nginx + Certbot architecture (HTTP/2 over TCP 443)\n"
        f"{upgrade_map_block}"
        f"server {{\n"
        f"    listen 80;\n"
        f"{listen_v6_80}"
        f"    server_name {domain};\n"
        f"    access_log off;\n"
        f"    location /.well-known/acme-challenge/ {{\n"
        f"        root {webroot};\n"
        f"    }}\n"
        f"    location / {{\n"
        f"        return 301 https://{domain}$request_uri;\n"
        f"    }}\n"
        f"}}\n"
        f"\n"
        f"server {{\n"
        f"{listen_https}"
        f"    server_name {domain};\n"
        f"    ssl_certificate {cert_dir}/fullchain.pem;\n"
        f"    ssl_certificate_key {cert_dir}/privkey.pem;\n"
        f"    ssl_protocols TLSv1.2 TLSv1.3;\n"
        f"    ssl_session_cache shared:VeilportTLS:2m;\n"
        f"    access_log off;\n"
        f"    error_log {err_log} crit;\n"
        f"    client_max_body_size {client_max_body};\n"
        f"\n"
        f'    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
        f'    add_header X-Frame-Options "DENY" always;\n'
        f'    add_header X-Content-Type-Options "nosniff" always;\n'
        f'    add_header Referrer-Policy "no-referrer" always;\n'
        f'    add_header X-Robots-Tag "noindex, nofollow" always;\n'
        f'    add_header Cross-Origin-Resource-Policy "same-origin" always;\n'
        f'    add_header Permissions-Policy "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()" always;\n'
        f"{extra_locations}"
        f"    location / {{\n"
        f"        proxy_http_version 1.1;\n"
        f"        proxy_pass http://127.0.0.1:{port};\n"
        f"{root_ws_lines}"
        f"        proxy_set_header Host $host;\n"
        f"        proxy_set_header X-Real-IP $remote_addr;\n"
        f"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        f"        proxy_set_header X-Forwarded-Proto https;\n"
        f"{root_stream_lines}"
        f"    }}\n"
        f"}}\n"
    )


def render_stream_sni_snippet(domain: str) -> str:
    domain = validate_domain(domain)
    return (
        "# 在 /etc/nginx/streams-enabled/vps-stream.conf 的\n"
        "# `map $ssl_preread_server_name $veilport_sni_backend { ... }` 中添加（置于 default 之前）：\n"
        f"        {domain} 127.0.0.1:8443;\n"
    )


def _render_compose_service_lines(
    *,
    name: str,
    domain: str,
    port: int,
    container_port: int = DEFAULT_CONTAINER_PORT,
    image: str | None = None,
    command: Sequence[str] | None = None,
    mem_limit: str = DEFAULT_MEM_LIMIT,
    healthcheck_path: str = "/",
    healthcheck_test: Sequence[str] | None = None,
    volumes: Sequence[str] | None = None,
    extra_env: dict[str, str] | None = None,
    network_name: str | None = None,
    init: bool = False,
) -> list[str]:
    name = validate_app_name(name)
    domain = validate_domain(domain)
    port = validate_port(port)
    container_port = validate_container_port(container_port)
    image_ref = validate_image(image)
    cmd_args = validate_command_args(command, label="command")
    mem_limit = validate_mem_limit(mem_limit)
    hc_path = validate_healthcheck_path(healthcheck_path)
    hc_test = validate_command_args(healthcheck_test, label="healthcheck_test")
    clean_network = validate_network_name(network_name)

    vol_lines = [validate_volume_entry(v) for v in volumes] if volumes else [f"/opt/infra/{name}/data:/data"]
    env_map: dict[str, str] = {}
    if extra_env:
        for k, v in extra_env.items():
            clean_k, clean_v = validate_env_pair(k, v)
            env_map[clean_k] = clean_v.format(domain=domain) if "{domain}" in clean_v else clean_v
    else:
        env_map["TZ"] = "UTC"

    lines = [
        f"  {name}:",
        f"    image: {image_ref}",
        f"    container_name: infra-{name}",
        "    restart: unless-stopped",
    ]
    if init:
        lines.append("    init: true")
    if cmd_args:
        lines.append("    command:")
        for arg in cmd_args:
            escaped_arg = arg.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'      - "{escaped_arg}"')
    lines.extend([
        "    ports:",
        f'      - "127.0.0.1:{port}:{container_port}"',
        "    volumes:",
    ])
    for v in vol_lines:
        lines.append(f"      - {v}")
    lines.append("    environment:")
    for k, v in env_map.items():
        escaped = v.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'      {k}: "{escaped}"')

    if hc_test:
        hc_json = json.dumps(hc_test, ensure_ascii=False)
    else:
        hc_json = json.dumps(["CMD", "curl", "-fsS", f"http://127.0.0.1:{container_port}{hc_path}"], ensure_ascii=False)

    lines.extend([
        f"    mem_limit: {mem_limit}",
        "    security_opt:",
        "      - no-new-privileges:true",
        "    # read_only: true",
        '    # user: "1000:1000"',
        "    healthcheck:",
        f"      test: {hc_json}",
        "      interval: 30s",
        "      timeout: 5s",
        "      retries: 3",
        "      start_period: 15s",
        "    logging:",
        "      driver: json-file",
        "      options:",
        '        max-size: "10m"',
        '        max-file: "3"',
    ])
    if clean_network:
        lines.extend([
            "    networks:",
            f"      - {clean_network}",
        ])
    return lines


def render_compose_snippet(
    *,
    name: str,
    domain: str,
    port: int,
    container_port: int = DEFAULT_CONTAINER_PORT,
    image: str | None = None,
    command: Sequence[str] | None = None,
    mem_limit: str = DEFAULT_MEM_LIMIT,
    healthcheck_path: str = "/",
    healthcheck_test: Sequence[str] | None = None,
    volumes: Sequence[str] | None = None,
    extra_env: dict[str, str] | None = None,
    network_name: str | None = None,
    init: bool = False,
    read_only_hint: bool = True,
) -> str:
    clean_network = validate_network_name(network_name)
    service_lines = _render_compose_service_lines(
        name=name,
        domain=domain,
        port=port,
        container_port=container_port,
        image=image,
        command=command,
        mem_limit=mem_limit,
        healthcheck_path=healthcheck_path,
        healthcheck_test=healthcheck_test,
        volumes=volumes,
        extra_env=extra_env,
        network_name=clean_network,
        init=init,
    )
    lines = [
        "# 合并至 /opt/infra/docker-compose.yml 的 services: 下（宿主机 Nginx 统一代理，仅监听 127.0.0.1）",
        "# 建议：如业务镜像支持非 root 与只读根文件系统，可按需取消 user / read_only 注释。"
        if read_only_hint
        else "# 标准容器片段",
        "services:",
        *service_lines,
    ]
    if clean_network:
        lines.extend([
            "",
            "networks:",
            f"  {clean_network}:",
            "    driver: bridge",
        ])
    return "\n".join(lines) + "\n"


def render_compose_stack(
    preset_names: Sequence[str],
    *,
    overrides_by_app: dict[str, dict[str, Any]] | None = None,
    network_name: str | None = None,
) -> str:
    """Render a complete multi-service docker-compose.yml combining selected presets."""
    if not preset_names:
        raise ValueError("至少需要选择一个服务预置")
    clean_network = validate_network_name(network_name)
    lines = [
        "# Auto-generated multi-app Compose stack (unified host Nginx + Certbot, loopback only)",
        "services:",
    ]
    seen_names: set[str] = set()
    seen_ports: set[int] = set()
    for raw_name in preset_names:
        key = (raw_name or "").strip().lower()
        if key not in PRESETS:
            raise ValueError(f"未知预置模板: {raw_name!r}（支持: {', '.join(sorted(PRESETS))}）")
        spec = dict(PRESETS[key])
        for k, v in ((overrides_by_app or {}).get(key) or {}).items():
            if v is not None:
                spec[k] = v
        app_name = validate_app_name(spec["name"])
        app_port = validate_port(spec["port"])
        if app_name in seen_names:
            raise ValueError(f"重复的服务名称: {app_name}")
        if app_port in seen_ports:
            raise ValueError(f"重复的宿主机映射端口: {app_port}")
        seen_names.add(app_name)
        seen_ports.add(app_port)
        svc_lines = _render_compose_service_lines(
            name=app_name,
            domain=spec["domain"],
            port=app_port,
            container_port=spec.get("container_port", DEFAULT_CONTAINER_PORT),
            image=spec.get("image"),
            command=spec.get("command"),
            mem_limit=spec.get("mem_limit", DEFAULT_MEM_LIMIT),
            healthcheck_path=spec.get("healthcheck_path", "/"),
            healthcheck_test=spec.get("healthcheck_test"),
            volumes=spec.get("volumes"),
            extra_env=spec.get("extra_env"),
            network_name=clean_network,
            init=bool(spec.get("init", False)),
        )
        lines.extend(svc_lines)
        lines.append("")
    if clean_network:
        lines.extend([
            "networks:",
            f"  {clean_network}:",
            "    driver: bridge",
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"


def render_certbot_command(domain: str, webroot: str = DEFAULT_WEBROOT) -> str:
    domain = validate_domain(domain)
    webroot = validate_webroot(webroot)
    return (
        f"certbot certonly --webroot -w {webroot} -d {domain} "
        f"--non-interactive --agree-tos --register-unsafely-without-email --key-type ecdsa"
    )


def render_nftables_checklist(name: str, domain: str, port: int) -> list[str]:
    name = validate_app_name(name)
    domain = validate_domain(domain)
    port = validate_port(port)
    return [
        f"零新增公网端口：容器 infra-{name} 仅绑定 127.0.0.1:{port}，禁止绑定 0.0.0.0 或 [::]。",
        f"入站流量完全复用现有 TCP 80（Certbot ACME / 301）与 TCP 443（Nginx Stream SNI -> 127.0.0.1:8443）。",
        "无需修改 /etc/nftables.conf，不额外放开任何 TCP/UDP 端口（严禁开放 UDP 443）。",
        f"在你的 DNS 服务商控制台（如 Cloudflare、DNSPod、Route53 等）添加 {domain} 的 A 记录指向现役 VPS IPv4（如启用 IPv6 可按需配置），切流后宿主机 certbot.timer 自动覆盖续签。",
    ]


def render_docker_app(
    *,
    name: str,
    domain: str,
    port: int,
    container_port: int = DEFAULT_CONTAINER_PORT,
    image: str | None = None,
    command: Sequence[str] | None = None,
    mem_limit: str = DEFAULT_MEM_LIMIT,
    websocket_paths: Sequence[str] = (),
    exact_proxy_paths: Sequence[str] = (),
    exact_websocket_paths: Sequence[str] = (),
    cross_origin_paths: Sequence[str] = (),
    block_paths: Sequence[str] = (),
    proxy_streaming: bool = False,
    conditional_websocket: bool = False,
    client_max_body: str = DEFAULT_CLIENT_MAX_BODY,
    webroot: str = DEFAULT_WEBROOT,
    healthcheck_path: str = "/",
    healthcheck_test: Sequence[str] | None = None,
    ipv6: bool = True,
    http2_directive: bool = True,
    nginx_filename: str | None = None,
    volumes: Sequence[str] | None = None,
    extra_env: dict[str, str] | None = None,
    network_name: str | None = None,
    init: bool = False,
) -> dict[str, Any]:
    name = validate_app_name(name)
    domain = validate_domain(domain)
    port = validate_port(port)
    container_port = validate_container_port(container_port)
    image_ref = validate_image(image)
    cmd_args = validate_command_args(command, label="command")
    mem_limit = validate_mem_limit(mem_limit)
    client_max_body = validate_client_max_body(client_max_body)
    webroot = validate_webroot(webroot)
    ws_paths = validate_paths(websocket_paths, label="websocket_paths")
    ep_paths = validate_paths(exact_proxy_paths, label="exact_proxy_paths")
    ews_paths = validate_paths(exact_websocket_paths, label="exact_websocket_paths")
    co_paths = validate_paths(cross_origin_paths, label="cross_origin_paths")
    blk_paths = validate_paths(block_paths, label="block_paths")
    hc_path = validate_healthcheck_path(healthcheck_path)
    hc_test = validate_command_args(healthcheck_test, label="healthcheck_test")
    vol_list = [validate_volume_entry(v) for v in volumes] if volumes else [f"/opt/infra/{name}/data:/data"]

    conf_name = nginx_filename or f"apps-{name}.conf"
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.conf", conf_name):
        raise ValueError(f"非法 Nginx 配置文件名: {conf_name!r}")

    nginx_conf = render_nginx_site(
        name=name,
        domain=domain,
        port=port,
        websocket_paths=ws_paths,
        exact_proxy_paths=ep_paths,
        exact_websocket_paths=ews_paths,
        cross_origin_paths=co_paths,
        block_paths=blk_paths,
        proxy_streaming=proxy_streaming,
        conditional_websocket=conditional_websocket,
        client_max_body=client_max_body,
        webroot=webroot,
        ipv6=ipv6,
        http2_directive=http2_directive,
    )
    stream_sni = render_stream_sni_snippet(domain)
    compose_service_block = "\n".join(
        _render_compose_service_lines(
            name=name,
            domain=domain,
            port=port,
            container_port=container_port,
            image=image_ref,
            command=cmd_args or None,
            mem_limit=mem_limit,
            healthcheck_path=hc_path,
            healthcheck_test=hc_test or None,
            volumes=vol_list,
            extra_env=extra_env,
            network_name=network_name,
            init=init,
        )
    ) + "\n"
    compose_snippet = render_compose_snippet(
        name=name,
        domain=domain,
        port=port,
        container_port=container_port,
        image=image_ref,
        command=cmd_args or None,
        mem_limit=mem_limit,
        healthcheck_path=hc_path,
        healthcheck_test=hc_test or None,
        volumes=vol_list,
        extra_env=extra_env,
        network_name=network_name,
        init=init,
    )
    certbot_cmd = render_certbot_command(domain, webroot=webroot)
    nft_checklist = render_nftables_checklist(name, domain, port)

    return {
        "name": name,
        "container_name": f"infra-{name}",
        "domain": domain,
        "port": port,
        "container_port": container_port,
        "image": image_ref,
        "command": cmd_args,
        "mem_limit": mem_limit,
        "client_max_body": client_max_body,
        "webroot": webroot,
        "websocket_paths": ws_paths,
        "exact_proxy_paths": ep_paths,
        "exact_websocket_paths": ews_paths,
        "cross_origin_paths": co_paths,
        "block_paths": blk_paths,
        "proxy_streaming": bool(proxy_streaming),
        "conditional_websocket": bool(conditional_websocket),
        "healthcheck_path": hc_path,
        "healthcheck_test": hc_test,
        "init": bool(init),
        "volumes": vol_list,
        "nginx_filename": conf_name,
        "nginx_target_path": f"/etc/nginx/conf.d/{conf_name}",
        "nginx_conf": nginx_conf,
        "stream_sni_snippet": stream_sni,
        "compose_service_block": compose_service_block,
        "compose_snippet": compose_snippet,
        "certbot_command": certbot_cmd,
        "nftables_checklist": nft_checklist,
    }


def render_preset(preset_name: str, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    key = (preset_name or "").strip().lower()
    if key not in PRESETS:
        raise ValueError(f"未知预置模板: {preset_name!r}（支持: {', '.join(sorted(PRESETS))}）")
    spec = dict(PRESETS[key])
    for k, v in (overrides or {}).items():
        if v is not None:
            spec[k] = v
    return render_docker_app(**spec)


def write_bundle(bundle: dict[str, Any], out_dir: Path) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    files = {
        bundle["nginx_filename"]: bundle["nginx_conf"],
        f"stream-sni-{bundle['name']}.snippet.conf": bundle["stream_sni_snippet"],
        f"docker-compose.{bundle['name']}.snippet.yml": bundle["compose_snippet"],
        f"README-{bundle['name']}.txt": (
            f"# {bundle['name']} ({bundle['domain']}) 接入清单\n\n"
            f"## 1. 首次申请 HTTPS 证书（需先完成 DNS A 记录解析与 80 端口配置）\n"
            f"{bundle['certbot_command']}\n\n"
            f"## 2. 放置 Nginx 站点配置\n"
            f"目标路径：{bundle['nginx_target_path']}\n\n"
            f"## 3. 追加 443 Stream SNI 映射\n"
            f"{bundle['stream_sni_snippet']}\n"
            f"## 4. 防火墙（nftables）零新增公网端口核对\n"
            + "\n".join(f"- {item}" for item in bundle["nftables_checklist"])
            + "\n"
        ),
    }
    for fname, content in files.items():
        target = out_dir / fname
        target.write_text(content, encoding="utf-8")
        os.chmod(target, 0o644)
        written.append(str(target))
    return written


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="生成标准宿主机 Nginx(8443) + Certbot + 本机回环 Docker 小工具配置模板"
    )
    p.add_argument("--preset", choices=sorted(PRESETS), help="使用内置预置模板（如 vaultwarden）")
    p.add_argument("--name", help="应用名称（小写字母/数字/连字符，如 memos）")
    p.add_argument("--domain", help="应用子域名（如 memos.example.com）")
    p.add_argument("--port", type=int, help=f"宿主机回环映射端口（{SAFE_PORT_MIN}-{SAFE_PORT_MAX}）")
    p.add_argument("--container-port", type=int, default=None, help="容器内部监听端口（默认 80）")
    p.add_argument("--image", default=None, help="Docker 镜像名与标签（可选）")
    p.add_argument("--mem-limit", default=None, help=f"容器内存上限（默认 {DEFAULT_MEM_LIMIT}）")
    p.add_argument(
        "--websocket-paths",
        action="append",
        default=None,
        help="需透传 WebSocket 的路径（可重复指定或逗号分隔，如 /notifications/hub）",
    )
    p.add_argument(
        "--block-paths",
        action="append",
        default=None,
        help="需硬返回 404 的路径（可重复指定或逗号分隔，如 /admin）",
    )
    p.add_argument("--client-max-body", default=None, help=f"Nginx client_max_body_size（默认 {DEFAULT_CLIENT_MAX_BODY}）")
    p.add_argument("--webroot", default=None, help=f"Certbot ACME webroot（默认 {DEFAULT_WEBROOT}）")
    p.add_argument("--healthcheck-path", default=None, help="容器健康检查 HTTP 路径（默认 /）")
    p.add_argument("--no-ipv6", action="store_true", help="不在 80 端口输出 listen [::]:80")
    p.add_argument("--out-dir", help="将生成的 4 份产物写入指定目录")
    p.add_argument("--json", action="store_true", help="以 JSON 格式输出全部渲染产物")
    return p


def _flatten_csv(values: Sequence[str] | None) -> list[str] | None:
    if values is None:
        return None
    out: list[str] = []
    for item in values:
        for part in item.split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ws_paths = _flatten_csv(args.websocket_paths)
    blk_paths = _flatten_csv(args.block_paths)
    ipv6 = not args.no_ipv6

    if args.preset:
        overrides = {
            "name": args.name,
            "domain": args.domain,
            "port": args.port,
            "container_port": args.container_port,
            "image": args.image,
            "mem_limit": args.mem_limit,
            "websocket_paths": ws_paths,
            "block_paths": blk_paths,
            "client_max_body": args.client_max_body,
            "webroot": args.webroot,
            "healthcheck_path": args.healthcheck_path,
            "ipv6": ipv6,
        }
        bundle = render_preset(args.preset, overrides)
    else:
        if not (args.name and args.domain and args.port is not None):
            parser.error("未使用 --preset 时必须提供 --name、--domain 和 --port")
        bundle = render_docker_app(
            name=args.name,
            domain=args.domain,
            port=args.port,
            container_port=DEFAULT_CONTAINER_PORT if args.container_port is None else args.container_port,
            image=args.image,
            mem_limit=args.mem_limit or DEFAULT_MEM_LIMIT,
            websocket_paths=ws_paths or (),
            block_paths=blk_paths or (),
            client_max_body=args.client_max_body or DEFAULT_CLIENT_MAX_BODY,
            webroot=args.webroot or DEFAULT_WEBROOT,
            healthcheck_path=args.healthcheck_path or "/",
            ipv6=ipv6,
        )

    if args.out_dir:
        written = write_bundle(bundle, Path(args.out_dir))
        bundle["written_files"] = written

    if args.json:
        print(json.dumps(bundle, ensure_ascii=False, indent=2))
    else:
        print(f"=== 1) Nginx 站点配置 ({bundle['nginx_target_path']}) ===")
        print(bundle["nginx_conf"])
        print("=== 2) Nginx 443 Stream SNI 映射 ===")
        print(bundle["stream_sni_snippet"])
        print("=== 3) Docker Compose 服务片段 ===")
        print(bundle["compose_snippet"])
        print("=== 4) Certbot 首次申证命令 ===")
        print(bundle["certbot_command"])
        print("\n=== 5) nftables 零新增公网端口核对清单 ===")
        for item in bundle["nftables_checklist"]:
            print(f"- {item}")
        if bundle.get("written_files"):
            print("\n=== 已写入文件 ===")
            for f in bundle["written_files"]:
                print(f"- {f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
