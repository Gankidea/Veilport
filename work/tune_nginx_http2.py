#!/usr/bin/env python3
"""Idempotent Nginx HTTP/2 tuning tool for the loopback HTTPS server (127.0.0.1:8443).

Strictly targets only the 127.0.0.1:8443 HTTPS server block in the detected site Nginx config (default /etc/nginx/conf.d/vps-site.conf):
- NEVER touches /etc/nginx/streams-enabled/*.conf (443 SNI passthrough).
- NEVER modifies /panel/api/* Cache-Control: no-store behavior.
- Supports --dry-run (read-only diff + version check), --apply (backup -> write -> nginx -t
  -> reload -> local ALPN h2 verification, with automatic rollback on failure), and --rollback.
"""
from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
LOCAL_DIR = CONTROL_DIR / ".local"
DEFAULT_HOSTS = LOCAL_DIR / "hosts.json"
DEFAULT_KNOWN_HOSTS = LOCAL_DIR / "known_hosts"
DEFAULT_CONF_PATH = "/etc/nginx/conf.d/vps-site.conf"
DEFAULT_LISTEN_ADDR = "127.0.0.1:8443"
DEFAULT_DOMAIN = "example.com"
BACKUP_ROOT = Path("/root")
BACKUP_NAME_RE = re.compile(r"^[a-z0-9-]+-nginx-http2-\d{8}-\d{6}\.conf$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")
SAFE_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+$")

REMOTE_INSPECT_SCRIPT = r"""
import json, pathlib, subprocess, sys

raw_conf = sys.argv[1]
def _resolve_conf(raw):
    p = pathlib.Path(raw)
    if p.is_file() and not p.is_symlink():
        return p
    if raw == "/etc/nginx/conf.d/vps-site.conf":
        conf_d = pathlib.Path("/etc/nginx/conf.d")
        if conf_d.is_dir():
            for cand in sorted(conf_d.glob("*.conf")):
                if cand.is_symlink() or not cand.is_file():
                    continue
                if cand.name in ("vault.conf", "vault-acme.conf") or cand.name.startswith("apps-"):
                    continue
                if "127.0.0.1:8080" in cand.read_text(encoding="utf-8", errors="replace"):
                    return cand
    return p
conf_path = _resolve_conf(raw_conf)
if not str(conf_path).startswith("/") or any(part == ".." for part in conf_path.parts):
    raise ValueError("非法的 Nginx 配置路径: " + raw_conf)
if conf_path.is_symlink() or not conf_path.is_file():
    raise ValueError("目标 Nginx 配置文件不存在或为符号链接: " + str(conf_path))
ver = subprocess.run(["nginx", "-v"], text=True, capture_output=True, timeout=10)
version_line = (ver.stderr or ver.stdout or "").strip()
print(json.dumps({
    "nginx_version_raw": version_line,
    "config_path": str(conf_path),
    "config_text": conf_path.read_text(encoding="utf-8"),
}, ensure_ascii=False))
"""

REMOTE_APPLY_SCRIPT = r"""
import base64, hashlib, http.client, json, os, pathlib, shutil, socket, ssl, subprocess, sys, tempfile, time

raw_conf = sys.argv[1]
conf_path = pathlib.Path(raw_conf)
domain = sys.argv[2]
expected_old_sha = sys.argv[3]
vault_domain = sys.argv[4].strip().lower() if len(sys.argv) > 4 else ""
new_bytes = base64.b64decode(sys.stdin.read().strip())

if not raw_conf.startswith("/") or any(part == ".." for part in conf_path.parts):
    raise ValueError("非法的 Nginx 配置路径")
if conf_path.is_symlink() or not conf_path.is_file():
    raise ValueError("目标 Nginx 配置文件不存在或为符号链接")

old_bytes = conf_path.read_bytes()
if hashlib.sha256(old_bytes).hexdigest() != expected_old_sha:
    raise ValueError("远端 Nginx 配置在变更前已发生变化，已中止写入")

ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
backup_path = pathlib.Path("/root") / f"vps-nginx-http2-{ts}.conf"
if backup_path.exists():
    time.sleep(1.05)
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    backup_path = pathlib.Path("/root") / f"vps-nginx-http2-{ts}.conf"
if backup_path.exists() or backup_path.is_symlink():
    raise ValueError("目标备份路径已存在，拒绝覆盖: " + str(backup_path))

shutil.copy2(conf_path, backup_path)
backup_path.chmod(0o600)

def restore_backup():
    shutil.copy2(backup_path, conf_path)
    conf_path.chmod(0o644)

try:
    fd, tmp_name = tempfile.mkstemp(prefix=".vps-site.conf.", suffix=".tmp", dir=str(conf_path.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(new_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, conf_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    test_res = subprocess.run(["nginx", "-t"], text=True, capture_output=True, timeout=15)
    if test_res.returncode != 0:
        restore_backup()
        raise RuntimeError("nginx -t 校验失败，已自动回滚原配置: " + (test_res.stderr or test_res.stdout)[-300:])

    reload_res = subprocess.run(["systemctl", "reload", "nginx"], text=True, capture_output=True, timeout=20)
    if reload_res.returncode != 0:
        restore_backup()
        subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, check=False, timeout=20)
        raise RuntimeError("nginx reload 失败，已自动回滚原配置: " + (reload_res.stderr or reload_res.stdout)[-300:])

    # Verify local ALPN h2 via 127.0.0.1:443 (through unchanged stream SNI router).
    # `systemctl reload nginx` signals SIGHUP asynchronously, so retry briefly until new workers serve h2.
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    alpn = None
    tls_ver = None
    consecutive_h2 = 0
    last_probe_err = None
    time.sleep(0.25)
    for attempt in range(12):
        try:
            with socket.create_connection(("127.0.0.1", 443), timeout=8) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=domain) as ssock:
                    alpn = ssock.selected_alpn_protocol()
                    tls_ver = ssock.version()
            last_probe_err = None
            if alpn == "h2":
                consecutive_h2 += 1
                if consecutive_h2 >= 2:
                    break
            else:
                consecutive_h2 = 0
        except OSError as probe_exc:
            last_probe_err = str(probe_exc)
            consecutive_h2 = 0
        if attempt < 11:
            time.sleep(0.25)

    if consecutive_h2 < 2:
        restore_backup()
        subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, check=False, timeout=20)
        detail = f"last_err={last_probe_err!r}" if last_probe_err else f"actual={alpn!r}"
        raise RuntimeError(f"本地 ALPN 重试后仍未稳定协商 h2 ({detail})，已自动回滚原配置")

    vault_verified = False
    if vault_domain:
        v_err = None
        for v_try in range(4):
            vconn = http.client.HTTPSConnection(vault_domain, timeout=6)
            vconn._create_connection = lambda _addr, *a: socket.create_connection(("127.0.0.1", 443), *a)
            try:
                vconn.request("GET", "/alive", headers={"Host": vault_domain, "Accept": "application/json"})
                vresp = vconn.getresponse()
                vbody = vresp.read(4096)
                if vresp.status == 200:
                    json.loads(vbody.decode("utf-8"))
                    vault_verified = True
                    break
                v_err = f"http_{vresp.status}"
            except Exception as exc:
                v_err = f"{type(exc).__name__}: {exc}"
            finally:
                vconn.close()
            if v_try < 3:
                time.sleep(0.25)
        if not vault_verified:
            restore_backup()
            subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, check=False, timeout=20)
            raise RuntimeError(f"密码库 {vault_domain}/alive 回归验证失败 ({v_err})，已自动回滚原配置")

    out_payload = {
        "ok": True,
        "applied": True,
        "backup_path": str(backup_path),
        "alpn": alpn,
        "tls_version": tls_ver,
        "alpn_confirmations": consecutive_h2,
    }
    if vault_domain:
        out_payload["vault_verified"] = vault_verified
        out_payload["vault_domain"] = vault_domain
    print(json.dumps(out_payload, ensure_ascii=False))
except Exception as exc:
    print(json.dumps({
        "ok": False,
        "applied": False,
        "rolled_back": True,
        "backup_path": str(backup_path),
        "error": str(exc),
    }, ensure_ascii=False))
    sys.exit(2)
"""

REMOTE_ROLLBACK_SCRIPT = r"""
import json, pathlib, re, shutil, subprocess, sys

raw_conf = sys.argv[1]
raw_backup = sys.argv[2]
def _resolve_conf(raw):
    p = pathlib.Path(raw)
    if p.is_file() and not p.is_symlink():
        return p
    if raw == "/etc/nginx/conf.d/vps-site.conf":
        conf_d = pathlib.Path("/etc/nginx/conf.d")
        if conf_d.is_dir():
            for cand in sorted(conf_d.glob("*.conf")):
                if cand.is_symlink() or not cand.is_file():
                    continue
                if cand.name in ("vault.conf", "vault-acme.conf") or cand.name.startswith("apps-"):
                    continue
                if "127.0.0.1:8080" in cand.read_text(encoding="utf-8", errors="replace"):
                    return cand
    return p
conf_path = _resolve_conf(raw_conf)
backup_path = pathlib.Path(raw_backup)
backup_root = pathlib.Path("/root")

if not raw_backup.startswith("/") or any(part == ".." for part in backup_path.parts):
    raise ValueError("回滚备份路径包含非法遍历段: " + raw_backup)
if backup_path.parent != backup_root or not re.fullmatch(r"[a-z0-9-]+-nginx-http2-\d{8}-\d{6}\.conf", backup_path.name):
    raise ValueError("回滚备份路径必须为 /root/vps-nginx-http2-YYYYMMDD-HHMMSS.conf: " + raw_backup)
if backup_path.is_symlink() or not backup_path.is_file():
    raise ValueError("回滚备份文件不存在或为符号链接: " + raw_backup)
if backup_path.resolve(strict=True).parent != backup_root.resolve(strict=True):
    raise ValueError("回滚备份真实路径越界，已拒绝: " + raw_backup)

if not raw_conf.startswith("/") or any(part == ".." for part in conf_path.parts):
    raise ValueError("目标 Nginx 配置路径包含非法遍历段: " + raw_conf)
if conf_path.is_symlink() or conf_path.parent.is_symlink() or not conf_path.parent.is_dir():
    raise ValueError("目标 Nginx 配置路径或其父目录为符号链接或不存在: " + raw_conf)
if conf_path.exists() and conf_path.resolve(strict=True).parent != conf_path.parent.resolve(strict=True):
    raise ValueError("目标 Nginx 配置真实路径越界，已拒绝: " + raw_conf)

shutil.copy2(backup_path, conf_path)
conf_path.chmod(0o644)
test_res = subprocess.run(["nginx", "-t"], text=True, capture_output=True, timeout=15)
if test_res.returncode != 0:
    raise RuntimeError("回滚后 nginx -t 失败: " + (test_res.stderr or test_res.stdout)[-300:])
reload_res = subprocess.run(["systemctl", "reload", "nginx"], text=True, capture_output=True, timeout=20)
if reload_res.returncode != 0:
    raise RuntimeError("回滚后 nginx reload 失败: " + (reload_res.stderr or reload_res.stdout)[-300:])

print(json.dumps({
    "ok": True,
    "rolled_back": True,
    "restored_from": str(backup_path),
    "config_path": str(conf_path),
}, ensure_ascii=False))
"""


def validate_conf_path(conf_path: str) -> str:
    if not isinstance(conf_path, str) or not SAFE_ABS_PATH_RE.fullmatch(conf_path):
        raise ValueError(f"非法的 Nginx 配置路径: {conf_path!r}")
    p = Path(conf_path)
    if any(part == ".." for part in p.parts):
        raise ValueError(f"Nginx 配置路径不允许包含 ..: {conf_path!r}")
    return conf_path


def validate_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise ValueError("域名必须为字符串")
    clean = domain.strip().lower().rstrip(".")
    if not clean or len(clean) > 253 or not DOMAIN_RE.fullmatch(clean):
        raise ValueError(f"非法域名格式: {domain!r}")
    return clean


def validate_backup_path(backup_path: str) -> str:
    if not isinstance(backup_path, str) or not SAFE_ABS_PATH_RE.fullmatch(backup_path):
        raise ValueError(f"非法的回滚备份路径: {backup_path!r}")
    p = Path(backup_path)
    if any(part == ".." for part in p.parts) or p.parent != BACKUP_ROOT or not BACKUP_NAME_RE.fullmatch(p.name):
        raise ValueError(f"回滚备份路径必须严格匹配 /root/vps-nginx-http2-YYYYMMDD-HHMMSS.conf: {backup_path!r}")
    return backup_path


def parse_nginx_version(raw: str) -> tuple[int, int, int]:
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", raw or "")
    if not match:
        raise ValueError(f"无法解析 Nginx 版本号: {raw!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _find_top_level_blocks(text: str) -> list[tuple[str, int, int, int]]:
    """Return list of (directive_name, header_start, open_brace_idx, close_brace_idx) for top-level blocks."""
    blocks: list[tuple[str, int, int, int]] = []
    n = len(text)
    i = 0
    depth = 0
    in_comment = False
    in_quote: str | None = None
    stmt_start = 0

    while i < n:
        ch = text[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
            i += 1
            continue
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "#":
            in_comment = True
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
            continue
        if ch == "{":
            if depth == 0:
                raw_header = text[stmt_start:i]
                clean_header = re.sub(r"#[^\n]*", "", raw_header).strip()
                header_tokens = clean_header.split()
                name = header_tokens[0] if header_tokens else ""
                blocks.append((name, stmt_start, i, -1))
            depth += 1
            i += 1
            continue
        if ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and blocks and blocks[-1][3] == -1:
                    name, hs, ob, _ = blocks[-1]
                    blocks[-1] = (name, hs, ob, i)
                    stmt_start = i + 1
            i += 1
            continue
        if ch == ";" and depth == 0:
            stmt_start = i + 1
        i += 1
    return blocks


def transform_nginx_http2_config(
    text: str,
    *,
    nginx_version: tuple[int, int, int] = (1, 26, 0),
    listen_addr: str = DEFAULT_LISTEN_ADDR,
) -> dict:
    """Idempotently enable HTTP/2 on the loopback HTTPS server block without touching stream blocks."""
    use_modern_directive = nginx_version >= (1, 25, 1)
    blocks = _find_top_level_blocks(text)
    escaped_addr = re.escape(listen_addr)
    listen_re = re.compile(
        rf"^([ \t]*)listen[ \t]+{escaped_addr}[ \t]+ssl(?:[ \t]+http2)?[ \t]*;([ \t]*(?:#.*)?)$",
        re.M,
    )
    http2_line_re = re.compile(r"^[ \t]*http2[ \t]+(on|off)[ \t]*;[ \t]*(?:#.*)?\r?\n?", re.M)

    matched_blocks = []
    for name, hs, ob, cb in blocks:
        if name != "server" or cb == -1:
            continue
        body = text[ob + 1 : cb]
        if listen_re.search(body):
            matched_blocks.append((hs, ob, cb))

    if len(matched_blocks) != 1:
        raise ValueError(f"预期找到唯一监听 {listen_addr} ssl 的 server 块，实际找到 {len(matched_blocks)} 个")

    _, ob, cb = matched_blocks[0]
    body = text[ob + 1 : cb]

    if use_modern_directive:
        def _norm_listen(m: re.Match) -> str:
            return f"{m.group(1)}listen {listen_addr} ssl;{m.group(2)}"

        new_body = listen_re.sub(_norm_listen, body, count=1)

        existing_http2 = list(http2_line_re.finditer(new_body))
        if len(existing_http2) == 1 and existing_http2[0].group(1) == "on":
            pass
        else:
            new_body = http2_line_re.sub("", new_body)
            listen_match = listen_re.search(new_body)
            assert listen_match is not None
            indent = listen_match.group(1)
            insert_pos = listen_match.end()
            if insert_pos < len(new_body) and new_body[insert_pos : insert_pos + 1] == "\n":
                insert_pos += 1
                insertion = f"{indent}http2 on;\n"
            else:
                insertion = f"\n{indent}http2 on;"
            new_body = new_body[:insert_pos] + insertion + new_body[insert_pos:]
    else:
        new_body = http2_line_re.sub("", body)

        def _legacy_listen(m: re.Match) -> str:
            return f"{m.group(1)}listen {listen_addr} ssl http2;{m.group(2)}"

        new_body = listen_re.sub(_legacy_listen, new_body, count=1)

    updated_text = text[: ob + 1] + new_body + text[cb:]
    changed = updated_text != text
    diff_lines = list(
        difflib.unified_diff(
            text.splitlines(keepends=True),
            updated_text.splitlines(keepends=True),
            fromfile="before",
            tofile="after",
        )
    )
    return {
        "changed": changed,
        "syntax": "http2_directive" if use_modern_directive else "listen_http2_param",
        "nginx_version": ".".join(map(str, nginx_version)),
        "updated_text": updated_text,
        "diff": "".join(diff_lines),
    }


def load_host(hosts_file: Path, host_id: str) -> dict:
    data = json.loads(Path(hosts_file).read_text(encoding="utf-8"))
    matches = [h for h in data.get("hosts", []) if isinstance(h, dict) and h.get("id") == host_id]
    if not host_id or len(matches) != 1:
        raise ValueError(f"在清单中未找到唯一主机记录: {host_id}")
    host = matches[0]
    if not host.get("host") or host.get("revocation") or host.get("retirement"):
        raise ValueError(f"主机缺少地址或处于退役状态: {host_id}")
    if not host.get("host_key_alias"):
        raise ValueError(f"主机 {host_id} 缺少固定 SSH 指纹 (host_key_alias)，拒绝执行")
    return host


def build_ssh_command(host: dict, known_hosts: Path) -> list[str]:
    if not host.get("host_key_alias"):
        raise ValueError("主机缺少固定 SSH 指纹 (host_key_alias)")
    if not host.get("identity"):
        raise ValueError("主机缺少私钥路径 (identity)")
    return [
        "ssh", "-T",
        "-F", "/dev/null",
        "-i", str(host["identity"]),
        "-p", str(host.get("port", 22)),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "ClearAllForwardings=yes",
        "-o", "ConnectTimeout=15",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none",
        "-o", "UpdateHostKeys=no",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "HostKeyAlias=" + str(host["host_key_alias"]),
        "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "CheckHostIP=no",
        f"{host.get('user', 'root')}@{host['host']}",
    ]


def _default_ssh_run(
    host: dict,
    known_hosts: Path,
    remote_cmd: str,
    *,
    stdin_text: str | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    cmd = build_ssh_command(host, known_hosts) + [remote_cmd]
    return subprocess.run(cmd, input=stdin_text, text=True, capture_output=True, timeout=timeout)


def resolve_vault_domain(domain: str, vault_domain: str | None = None, *, skip_vault_check: bool = False) -> str | None:
    validate_domain(domain)
    if skip_vault_check:
        return None
    if vault_domain:
        return validate_domain(vault_domain)
    return None


def run_tune_http2(
    host: dict,
    *,
    mode: str = "dry-run",
    conf_path: str = DEFAULT_CONF_PATH,
    domain: str = DEFAULT_DOMAIN,
    vault_domain: str | None = None,
    skip_vault_check: bool = False,
    listen_addr: str = DEFAULT_LISTEN_ADDR,
    known_hosts: Path = DEFAULT_KNOWN_HOSTS,
    backup_path: str | None = None,
    ssh_runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict:
    if mode not in ("dry-run", "apply", "rollback"):
        raise ValueError(f"不支持的模式: {mode}")
    clean_conf = validate_conf_path(conf_path)
    clean_domain = validate_domain(domain)
    clean_vault = resolve_vault_domain(clean_domain, vault_domain, skip_vault_check=skip_vault_check)
    runner = ssh_runner or _default_ssh_run

    if mode == "rollback":
        if not backup_path:
            raise ValueError("--rollback 模式必须提供 --backup-path")
        clean_backup = validate_backup_path(backup_path)
        remote_cmd = shlex.join(["python3", "-B", "-", clean_conf, clean_backup])
        proc = runner(
            host,
            known_hosts,
            remote_cmd,
            stdin_text=REMOTE_ROLLBACK_SCRIPT,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"远端回滚失败 (rc={proc.returncode}): {(proc.stderr or proc.stdout)[-300:]}")
        return json.loads(proc.stdout)

    inspect_cmd = shlex.join(["python3", "-B", "-", clean_conf])
    inspect_proc = runner(
        host,
        known_hosts,
        inspect_cmd,
        stdin_text=REMOTE_INSPECT_SCRIPT,
        timeout=25,
    )
    if inspect_proc.returncode != 0:
        raise RuntimeError(f"远端配置读取失败 (rc={inspect_proc.returncode}): {(inspect_proc.stderr or inspect_proc.stdout)[-300:]}")
    inspected = json.loads(inspect_proc.stdout)
    clean_conf = validate_conf_path(inspected.get("config_path") or clean_conf)
    ver_tuple = parse_nginx_version(inspected["nginx_version_raw"])
    old_text = inspected["config_text"]
    plan = transform_nginx_http2_config(old_text, nginx_version=ver_tuple, listen_addr=listen_addr)

    if mode == "dry-run":
        return {
            "ok": True,
            "mode": "dry-run",
            "host": {"id": host.get("id"), "host": host.get("host")},
            "config_path": clean_conf,
            "nginx_version": plan["nginx_version"],
            "syntax": plan["syntax"],
            "changed": plan["changed"],
            "diff": plan["diff"],
        }

    if not plan["changed"]:
        return {
            "ok": True,
            "mode": "apply",
            "changed": False,
            "applied": False,
            "nginx_version": plan["nginx_version"],
            "syntax": plan["syntax"],
            "message": "配置已启用目标 HTTP/2 语法，无需修改",
        }

    old_sha = hashlib.sha256(old_text.encode("utf-8")).hexdigest()
    b64_payload = base64.b64encode(plan["updated_text"].encode("utf-8")).decode("ascii")
    combined_script = f"NEW_B64 = {b64_payload!r}\n" + REMOTE_APPLY_SCRIPT.replace(
        "new_bytes = base64.b64decode(sys.stdin.read().strip())",
        "new_bytes = base64.b64decode(NEW_B64)",
    )
    apply_argv = ["python3", "-B", "-", clean_conf, clean_domain, old_sha]
    if clean_vault:
        apply_argv.append(clean_vault)
    apply_cmd = shlex.join(apply_argv)
    apply_proc = runner(
        host,
        known_hosts,
        apply_cmd,
        stdin_text=combined_script,
        timeout=40,
    )
    try:
        parsed = json.loads(apply_proc.stdout)
    except json.JSONDecodeError:
        parsed = {
            "ok": False,
            "applied": False,
            "error": (apply_proc.stderr or apply_proc.stdout or f"rc={apply_proc.returncode}")[-300:],
        }
    parsed.update({
        "mode": "apply",
        "nginx_version": plan["nginx_version"],
        "syntax": plan["syntax"],
        "diff": plan["diff"],
    })
    return parsed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="幂等启用 Nginx 127.0.0.1:8443 HTTP/2（不动 443 stream）")
    parser.add_argument("--target", required=True, help="目标主机 ID（强制固定指纹）")
    parser.add_argument("--domain", default=None, help="验证 ALPN h2 的 SNI 域名（留空优先读取 site.json / 环境变量，默认 example.com）")
    parser.add_argument("--vault-domain", default=None, help="可选：联动复验的密码库域名（例如 vault.example.com）")
    parser.add_argument("--skip-vault-check", action="store_true", help="跳过密码库 /alive 回归检查")
    parser.add_argument("--conf-path", default=DEFAULT_CONF_PATH, help="Nginx 站点配置路径")
    parser.add_argument("--listen-addr", default=DEFAULT_LISTEN_ADDR, help="目标 HTTPS 回环监听地址")
    parser.add_argument("--hosts-file", type=Path, default=DEFAULT_HOSTS)
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true", help="只读预检并输出 diff（默认）")
    group.add_argument("--apply", action="store_true", help="备份并应用 HTTP/2，失败自动回滚")
    group.add_argument("--rollback", action="store_true", help="从指定备份恢复原 Nginx 配置")
    parser.add_argument("--backup-path", default=None, help="配合 --rollback 指定的远端备份路径")
    args = parser.parse_args(argv)

    mode = "apply" if args.apply else ("rollback" if args.rollback else "dry-run")
    try:
        host = load_host(args.hosts_file, args.target)
        resolved_domain = args.domain
        if not resolved_domain:
            if str(CONTROL_DIR) not in sys.path:
                sys.path.insert(0, str(CONTROL_DIR))
            import runtime_env as _renv
            resolved_domain = _renv.site_domain(data_dir=args.hosts_file.parent) or DEFAULT_DOMAIN
        res = run_tune_http2(
            host,
            mode=mode,
            conf_path=args.conf_path,
            domain=resolved_domain,
            vault_domain=args.vault_domain,
            skip_vault_check=args.skip_vault_check,
            listen_addr=args.listen_addr,
            known_hosts=args.known_hosts,
            backup_path=args.backup_path,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
