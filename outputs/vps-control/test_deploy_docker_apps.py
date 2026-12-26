"""Offline unit tests for work/deploy_docker_apps.py (zero production SSH)."""
from __future__ import annotations

import ast
import base64
import contextlib
import hashlib
import http.server
import io
import json
import os
import shlex
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
WORK_DIR = PROJECT_ROOT / "work"
if str(WORK_DIR) not in sys.path:
    sys.path.insert(0, str(WORK_DIR))

import deploy_docker_apps as dda

UNIFIED_STREAM = """stream {
    map $ssl_preread_server_name $veilport_sni_backend {
        example.com 127.0.0.1:8443;
        vault.example.com 127.0.0.1:8443;
        default 127.0.0.1:9443;
    }
    server {
        listen 443 fastopen=256 so_keepalive=30s:15s:4;
        ssl_preread on;
        proxy_pass $veilport_sni_backend;
    }
}
"""

UNIFIED_COMPOSE = """services:
  vaultwarden:
    image: vaultwarden/server:latest
    container_name: infra-vaultwarden
    restart: unless-stopped
    ports:
      - "127.0.0.1:18000:80"
    volumes:
      - /opt/infra/vaultwarden/data:/data
    networks:
      - infra_net

networks:
  infra_net:
    driver: bridge
"""

LEGACY_CADDY_COMPOSE = """services:
  caddy:
    image: caddy:2-alpine
    container_name: infra-caddy
  vaultwarden:
    image: vaultwarden/server:latest
    container_name: infra-vaultwarden
"""

FAKE_HOST = {
    "id": "primary-vps",
    "host": "198.51.100.10",
    "port": 22,
    "user": "root",
    "identity": "/tmp/fake-key",
    "host_key_alias": "primary-vps",
}


def _make_self_signed_cert(cert_path: Path, key_path: Path, cn: str = "notify.example.com") -> None:
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "7", "-nodes", "-subj", f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )


def _start_local_http_app(path_map: dict[str, tuple[int, bytes]]) -> tuple[http.server.ThreadingHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code, body = path_map.get(self.path, (404, b"not found"))
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    class QuietServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            return

    srv = QuietServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _start_local_https_mock(
    cert_path: Path,
    key_path: Path,
    *,
    ntfy_healthy: bool = True,
    stats_status: int = 200,
    include_alt_svc: bool = False,
) -> tuple[http.server.ThreadingHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            if host == "vault.example.com" and self.path == "/admin":
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"not found")
                return
            if host == "vault.example.com" and self.path == "/alive":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'"2026-12-21T00:00:00Z"')
                return
            if host == "notify.example.com" and self.path == "/v1/health":
                self.send_response(200)
                if include_alt_svc:
                    self.send_header("Alt-Svc", 'h3=":443"; ma=2592000')
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"healthy": ntfy_healthy}).encode())
                return
            if host == "stats.example.com" and self.path == "/status":
                self.send_response(stats_status)
                if include_alt_svc:
                    self.send_header("Alt-Svc", 'h3=":443"; ma=2592000')
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"home")

        def log_message(self, *args):
            return

    class QuietTLSServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            return

    srv = QuietTLSServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _write_executable(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)
    return path


def _dns_exact(ipv4: str):
    def _query(resolver: str, domain: str, qtype: str):
        if qtype == "A":
            return {"ok": True, "ips": [ipv4], "error": None}
        return {"ok": True, "ips": [], "error": None}
    return _query


class DeployDockerAppsTest(unittest.TestCase):
    def test_embedded_remote_scripts_parse_with_ast(self):
        for name, src in (
            ("REMOTE_INSPECT_SCRIPT", dda.REMOTE_INSPECT_SCRIPT),
            ("REMOTE_APPLY_SCRIPT", dda.REMOTE_APPLY_SCRIPT),
            ("REMOTE_ROLLBACK_SCRIPT", dda.REMOTE_ROLLBACK_SCRIPT),
        ):
            with self.subTest(script=name):
                ast.parse(src, filename=name)

    def test_parse_apps_arg_and_host_loading_guards(self):
        self.assertEqual(dda.parse_apps_arg("ntfy,goatcounter,ntfy"), ["ntfy", "goatcounter"])
        with self.assertRaises(ValueError):
            dda.parse_apps_arg("")
        with self.assertRaises(ValueError):
            dda.parse_apps_arg("ntfy,unknown")

        parser = dda.build_parser()
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["--dry-run"])
        self.assertNotEqual(cm.exception.code, 0)

        with tempfile.TemporaryDirectory() as tmp:
            hosts_file = Path(tmp) / "hosts.json"
            hosts_file.write_text(
                json.dumps({
                    "hosts": [
                        {
                            "id": "active-primaryvps",
                            "host": "198.51.100.10",
                            "port": 22,
                            "user": "root",
                            "identity": "/tmp/id_ed25519",
                            "host_key_alias": "primaryvps-ed25519",
                            "local": True,
                        },
                        {
                            "id": "retired-h",
                            "host": "198.51.100.11",
                            "identity": "/tmp/id_ed25519",
                            "host_key_alias": "r1",
                            "retirement": {"state": "revoked"},
                        },
                        {
                            "id": "revoked-h",
                            "host": "198.51.100.12",
                            "identity": "/tmp/id_ed25519",
                            "host_key_alias": "r2",
                            "revocation": {"state": "revoked"},
                        },
                        {
                            "id": "no-alias",
                            "host": "198.51.100.13",
                            "identity": "/tmp/id_ed25519",
                        },
                        {
                            "id": "no-id",
                            "host": "198.51.100.14",
                            "host_key_alias": "r3",
                        },
                    ]
                }),
                encoding="utf-8",
            )
            h = dda.load_host("active-primaryvps", hosts_file)
            ssh_cmd = dda.build_ssh_command(h, Path(tmp) / "known_hosts")
            self.assertIn("-T", ssh_cmd)
            self.assertIn("HostKeyAlias=primaryvps-ed25519", ssh_cmd)
            for bad in ("", "missing", "retired-h", "revoked-h", "no-alias", "no-id"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    dda.load_host(bad, hosts_file)

    def test_stream_and_compose_incremental_merge_preserves_vaultwarden_and_is_idempotent(self):
        s1 = dda.transform_stream_sni_multi(UNIFIED_STREAM, ["notify.example.com", "stats.example.com"])
        self.assertTrue(s1["changed"])
        self.assertIn("notify.example.com 127.0.0.1:8443;", s1["new_text"])
        self.assertIn("stats.example.com 127.0.0.1:8443;", s1["new_text"])
        self.assertIn("vault.example.com 127.0.0.1:8443;", s1["new_text"])
        self.assertLess(s1["new_text"].index("notify.example.com"), s1["new_text"].index("default 127.0.0.1:9443;"))
        self.assertLess(s1["new_text"].index("stats.example.com"), s1["new_text"].index("default 127.0.0.1:9443;"))
        s2 = dda.transform_stream_sni_multi(s1["new_text"], ["notify.example.com", "stats.example.com"])
        self.assertFalse(s2["changed"])

        bundles = [dda.rda.render_preset("ntfy"), dda.rda.render_preset("goatcounter")]
        with self.assertRaisesRegex(ValueError, "旧 Caddy"):
            dda.merge_compose_add_services(LEGACY_CADDY_COMPOSE, bundles)

        m1 = dda.merge_compose_add_services(UNIFIED_COMPOSE, bundles)
        self.assertTrue(m1["changed"])
        self.assertEqual(m1["added_services"], ["ntfy", "goatcounter"])
        self.assertIn("container_name: infra-vaultwarden", m1["new_text"])
        self.assertIn("container_name: infra-ntfy", m1["new_text"])
        self.assertIn("container_name: infra-goatcounter", m1["new_text"])
        # Existing networks: block preserved at bottom after inserted services
        self.assertLess(m1["new_text"].index("goatcounter:"), m1["new_text"].index("\nnetworks:"))

        # Re-merging is idempotent
        m2 = dda.merge_compose_add_services(m1["new_text"], bundles)
        self.assertFalse(m2["changed"])
        self.assertEqual(m2["added_services"], [])
        self.assertEqual(m2["preexisting_services"], ["ntfy", "goatcounter"])

        # Conflicting port on preexisting service fails closed
        bad_port = m1["new_text"].replace("127.0.0.1:18081:80", "127.0.0.1:18999:80")
        with self.assertRaisesRegex(ValueError, "端口映射与预期"):
            dda.merge_compose_add_services(bad_port, bundles)

    def test_dry_run_flags_missing_dns_and_apply_blocks_before_remote_write(self):
        calls: list[str] = []

        def fake_inspect(host, known_hosts, remote_cmd, *, stdin_text=None, timeout=30):
            calls.append(remote_cmd)
            self.assertEqual(stdin_text, dda.REMOTE_INSPECT_SCRIPT)
            out = {
                "nginx_version_raw": "nginx version: nginx/1.26.2",
                "nginx_test_ok": True,
                "nginx_test_detail": "ok",
                "certbot_available": True,
                "certbot_reload_hook": {"path": dda.DEFAULT_RELOAD_HOOK, "exists": True, "symlink": False, "executable": True, "ok": True},
                "compose_cmd": ["docker", "compose"],
                "has_ipv6": True,
                "containers": {
                    "infra-caddy": {"exists": False, "status": "absent", "health": "none"},
                    "infra-vaultwarden": {"exists": True, "status": "running", "health": "healthy"},
                    "infra-ntfy": {"exists": False, "status": "absent", "health": "none"},
                    "infra-goatcounter": {"exists": False, "status": "absent", "health": "none"},
                },
                "apps": {
                    "ntfy": {"domain": "notify.example.com", "port": 18081, "port_listening": False, "cert_exists": False, "nginx_conf": {"exists": False, "text": "", "sha256": ""}},
                    "goatcounter": {"domain": "stats.example.com", "port": 18082, "port_listening": False, "cert_exists": False, "nginx_conf": {"exists": False, "text": "", "sha256": ""}},
                },
                "stream_conf": {"exists": True, "text": UNIFIED_STREAM, "sha256": hashlib.sha256(UNIFIED_STREAM.encode()).hexdigest()},
                "vault_conf": {"exists": True, "text": "server {}", "sha256": "abc"},
                "compose_file": {"exists": True, "text": UNIFIED_COMPOSE, "sha256": hashlib.sha256(UNIFIED_COMPOSE.encode()).hexdigest()},
                "backup_script": {"exists": True, "text": "#!/usr/bin/env bash\n", "sha256": hashlib.sha256(b"#!/usr/bin/env bash\n").hexdigest()},
            }
            return subprocess.CompletedProcess([], 0, json.dumps(out), "")

        # DNS not configured yet (empty A records)
        def missing_dns(resolver: str, domain: str, qtype: str):
            return {"ok": True, "ips": [], "error": None}

        dry = dda.run_deploy(
            FAKE_HOST,
            apps=("ntfy", "goatcounter"),
            mode="dry-run",
            dns_query=missing_dns,
            ssh_runner=fake_inspect,
        )
        self.assertTrue(dry["ok"])
        self.assertFalse(dry["ready_to_apply"])
        self.assertFalse(dry["dns"]["ok"])
        self.assertTrue(any("DNS" in r for r in dry["blocking_reasons"]))
        self.assertEqual(len(calls), 1)

        # --apply MUST block before sending REMOTE_APPLY_SCRIPT
        with self.assertRaisesRegex(RuntimeError, "DNS"):
            dda.run_deploy(
                FAKE_HOST,
                apps=("ntfy", "goatcounter"),
                mode="apply",
                dns_query=missing_dns,
                ssh_runner=fake_inspect,
            )
        # Only inspect ran, never apply!
        self.assertEqual(len(calls), 2)

        # With valid DNS, dry-run reports ready_to_apply=True
        dry_ok = dda.run_deploy(
            FAKE_HOST,
            apps=("ntfy", "goatcounter"),
            mode="dry-run",
            dns_query=_dns_exact("198.51.100.10"),
            ssh_runner=fake_inspect,
        )
        self.assertTrue(dry_ok["ready_to_apply"])
        self.assertEqual(dry_ok["blocking_reasons"], [])
        self.assertIn("apps-notify.conf", dry_ok["diffs"])
        self.assertIn("apps-stats.conf", dry_ok["diffs"])

    def test_rollback_security_guards_block_traversal_symlinks_whitelist_and_vaultwarden(self):
        for bad in (
            "/root/../etc/passwd",
            "/tmp/vps-apps-deploy-20261221-120000",
            "/root/vps-apps-deploy-20261221-120000/sub",
            "/root/vps-caddy-migration-20261221-120000",
            "/root/vps-apps-deploy-20261221-120000;id",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dda.validate_backup_dir(bad)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            sym = root / "vps-apps-deploy-20261221-120000"
            sym.symlink_to(real_dir)
            proc = subprocess.run(
                [sys.executable, "-B", "-", str(sym), str(root)],
                input=dda.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("非法", proc.stderr)

            # Out-of-whitelist target path
            evil = root / "vps-apps-deploy-20261221-120001"
            evil.mkdir()
            (evil / "e.bak").write_text("x", encoding="utf-8")
            (evil / "manifest.json").write_text(json.dumps({
                "added_containers": [],
                "files": {"f": {"path": "/etc/passwd", "existed": True, "backup_file": "e.bak", "mode": 0o644}},
            }), encoding="utf-8")
            p_evil = subprocess.run(
                [sys.executable, "-B", "-", str(evil), str(root)],
                input=dda.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(p_evil.returncode, 0)
            self.assertIn("白名单", p_evil.stderr)

            # Refuses manifest trying to delete infra-vaultwarden
            allowed = root / "allowed"
            allowed.mkdir()
            vw_bad = root / "vps-apps-deploy-20261221-120002"
            vw_bad.mkdir()
            (vw_bad / "c.bak").write_text("x", encoding="utf-8")
            (vw_bad / "manifest.json").write_text(json.dumps({
                "added_containers": ["infra-vaultwarden"],
                "files": {"f": {"path": str(allowed / "docker-compose.yml"), "existed": True, "backup_file": "c.bak", "mode": 0o644}},
            }), encoding="utf-8")
            p_vw = subprocess.run(
                [sys.executable, "-B", "-", str(vw_bad), str(root), "nginx", "systemctl", "docker", json.dumps([str(allowed) + "/"])],
                input=dda.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(p_vw.returncode, 0)
            self.assertIn("非法容器名", p_vw.stderr)

    def test_remote_apply_happy_path_auto_rollback_and_manual_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert_live = root / "live"
            backup_root = root / "root_backups"
            webroot = root / "vps-acme"
            conf_d = root / "conf.d"
            stream_conf = root / "streams-enabled" / "vps-stream.conf"
            compose_file = root / "infra" / "docker-compose.yml"
            backup_script = root / "infra" / "backup-infra.sh"
            reload_hook = root / "renewal-hooks" / "deploy" / "reload-nginx"
            for p in (stream_conf, compose_file, backup_script):
                p.parent.mkdir(parents=True, exist_ok=True)
            conf_d.mkdir(parents=True, exist_ok=True)
            stream_conf.write_text(UNIFIED_STREAM, encoding="utf-8")
            compose_file.write_text(UNIFIED_COMPOSE, encoding="utf-8")
            backup_script.write_text("#!/usr/bin/env bash\necho old\n", encoding="utf-8")
            os.chmod(compose_file, 0o600)
            os.chmod(backup_script, 0o700)

            cert_pem = root / "mock.crt"
            key_pem = root / "mock.key"
            _make_self_signed_cert(cert_pem, key_pem)

            ntfy_srv, ntfy_port = _start_local_http_app({"/v1/health": (200, b'{"healthy":true}')})
            stats_srv, stats_port = _start_local_http_app({"/status": (200, b"ok")})
            https_srv, https_port = _start_local_https_mock(cert_pem, key_pem)
            try:
                fake_bin = root / "bin"
                fake_bin.mkdir()
                log_file = root / "ops.log"
                state_dir = root / "containers"
                state_dir.mkdir()
                (state_dir / "infra-vaultwarden").write_text("running|healthy", encoding="utf-8")

                fake_nginx = _write_executable(fake_bin / "nginx", f'echo "nginx $*" >> "{log_file}"; exit 0')
                fake_systemctl = _write_executable(fake_bin / "systemctl", f'echo "systemctl $*" >> "{log_file}"; exit 0')
                fake_certbot = _write_executable(
                    fake_bin / "certbot",
                    f'echo "certbot $*" >> "{log_file}"\n'
                    'dom=""\n'
                    'while [ "$#" -gt 0 ]; do\n'
                    '  if [ "$1" = "-d" ]; then dom="$2"; shift 2; continue; fi\n'
                    '  shift\n'
                    'done\n'
                    f'mkdir -p "{cert_live}/$dom"\n'
                    f'cp "{cert_pem}" "{cert_live}/$dom/fullchain.pem"\n'
                    f'cp "{key_pem}" "{cert_live}/$dom/privkey.pem"\n'
                    'exit 0',
                )
                fake_docker = _write_executable(
                    fake_bin / "docker",
                    f'echo "docker $*" >> "{log_file}"\n'
                    'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "v2.29.0"; exit 0; fi\n'
                    'if [ "$1" = "pull" ]; then exit 0; fi\n'
                    'if [ "$1" = "run" ]; then echo "1000"; exit 0; fi\n'
                    'if [ "$1" = "compose" ]; then\n'
                    f'  echo "running|healthy" > "{state_dir}/infra-ntfy"\n'
                    f'  echo "running|healthy" > "{state_dir}/infra-goatcounter"\n'
                    '  exit 0\n'
                    'fi\n'
                    'if [ "$1" = "rm" ]; then\n'
                    '  for arg in "$@"; do last="$arg"; done\n'
                    f'  rm -f "{state_dir}/$last"\n'
                    '  exit 0\n'
                    'fi\n'
                    'if [ "$1" = "inspect" ]; then\n'
                    '  for arg in "$@"; do last="$arg"; done\n'
                    f'  if [ -f "{state_dir}/$last" ]; then cat "{state_dir}/$last"; exit 0; else exit 1; fi\n'
                    'fi\n'
                    'exit 0',
                )

                bundles = [
                    dda.rda.render_preset("ntfy", {"port": 18081}),
                    dda.rda.render_preset("goatcounter", {"port": 18082}),
                ]
                stream_plan = dda.transform_stream_sni_multi(UNIFIED_STREAM, [b["domain"] for b in bundles])
                compose_plan = dda.merge_compose_add_services(UNIFIED_COMPOSE, bundles)
                new_bscript = (PROJECT_ROOT / "outputs" / "vps-infra" / "backup-infra.sh.tmpl").read_text(encoding="utf-8")

                def build_payload(
                    target_https_port: int,
                    *,
                    verify_tls: bool = False,
                    systemctl_override: Path | None = None,
                    docker_override: Path | None = None,
                ) -> str:
                    app_items = []
                    for b, local_port in zip(bundles, (ntfy_port, stats_port)):
                        app_items.append({
                            "name": b["name"],
                            "container_name": b["container_name"],
                            "domain": b["domain"],
                            "port": local_port,
                            "image": b["image"],
                            "healthcheck_path": b["healthcheck_path"],
                            "expect_healthy_json": b["name"] == "ntfy",
                            "non_root": b["name"] == "goatcounter",
                            "default_uid": 1000,
                            "default_gid": 1000,
                            "host_dirs": [str(root / "data" / b["name"])],
                            "nginx_target_path": str(conf_d / b["nginx_filename"]),
                            "nginx_conf": b["nginx_conf"],
                            "temp_acme_conf_path": str(conf_d / f"apps-{b['name']}-acme.conf"),
                            "temp_acme_only_conf": dda.render_temp_acme_only_conf(b["domain"], webroot=str(webroot)),
                            "preexisting_service": False,
                        })
                    payload = {
                        "domain": "example.com",
                        "vault_domain": "vault.example.com",
                        "webroot": str(webroot),
                        "stream_conf_path": str(stream_conf),
                        "compose_path": str(compose_file),
                        "backup_script_path": str(backup_script),
                        "reload_hook_path": str(reload_hook),
                        "expected_stream_sha": hashlib.sha256(stream_conf.read_bytes()).hexdigest(),
                        "expected_compose_sha": hashlib.sha256(compose_file.read_bytes()).hexdigest(),
                        "expected_backup_script_sha": hashlib.sha256(backup_script.read_bytes()).hexdigest(),
                        "new_stream_text": stream_plan["new_text"],
                        "new_compose_text": compose_plan["new_text"],
                        "new_backup_script_text": new_bscript,
                        "apps": app_items,
                        "backup_root": str(backup_root),
                        "cert_live_dir": str(cert_live),
                        "nginx_bin": str(fake_nginx),
                        "systemctl_bin": str(systemctl_override or fake_systemctl),
                        "certbot_bin": str(fake_certbot),
                        "docker_bin": str(docker_override or fake_docker),
                        "https_port": target_https_port,
                        "verify_tls": verify_tls,
                    }
                    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")

                # 0) Default verify_tls=True fails against self-signed cert & auto-rolls back cleanly
                self.assertIn('payload.get("verify_tls", True)', dda.REMOTE_APPLY_SCRIPT)
                p_tls = subprocess.run(
                    [sys.executable, "-B", "-", build_payload(https_port, verify_tls=True)],
                    input=dda.REMOTE_APPLY_SCRIPT,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p_tls.returncode, 2)
                out_tls = json.loads(p_tls.stdout)
                self.assertFalse(out_tls["ok"])
                self.assertTrue(out_tls["rolled_back"])
                self.assertEqual(compose_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(compose_file.read_text(encoding="utf-8"), UNIFIED_COMPOSE)
                self.assertFalse((conf_d / "apps-notify.conf").exists())
                self.assertFalse((conf_d / "apps-stats.conf").exists())
                self.assertFalse((state_dir / "infra-ntfy").exists())
                self.assertTrue((state_dir / "infra-vaultwarden").exists())

                # Reset log & certs for happy path
                log_file.write_text("", encoding="utf-8")
                reload_hook.unlink(missing_ok=True)
                for dname in ("notify.example.com", "stats.example.com"):
                    cdir = cert_live / dname
                    if cdir.exists():
                        for f in cdir.iterdir():
                            f.unlink()
                        cdir.rmdir()

                # 1) Full happy path
                p_ok = subprocess.run(
                    [sys.executable, "-B", "-", build_payload(https_port, verify_tls=False)],
                    input=dda.REMOTE_APPLY_SCRIPT,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
                out_ok = json.loads(p_ok.stdout)
                self.assertTrue(out_ok["ok"])
                self.assertEqual(out_ok["certs_issued"], ["notify.example.com", "stats.example.com"])
                self.assertTrue(out_ok["reload_hook_installed"])
                self.assertTrue((conf_d / "apps-notify.conf").is_file())
                self.assertTrue((conf_d / "apps-stats.conf").is_file())
                self.assertFalse((conf_d / "apps-ntfy-acme.conf").exists())
                self.assertFalse((conf_d / "apps-goatcounter-acme.conf").exists())
                self.assertIn("notify.example.com 127.0.0.1:8443;", stream_conf.read_text(encoding="utf-8"))
                self.assertIn("stats.example.com 127.0.0.1:8443;", stream_conf.read_text(encoding="utf-8"))
                self.assertEqual(out_ok["checks"]["regression"]["vault_admin_status"], 404)
                self.assertEqual(out_ok["checks"]["apps"]["ntfy"]["alpn"], "h2")
                self.assertEqual(out_ok["checks"]["apps"]["goatcounter"]["status"], 200)
                ops = log_file.read_text(encoding="utf-8").splitlines()
                up_line = next(l for l in ops if "compose -f" in l and "up -d" in l)
                self.assertIn("--no-recreate", up_line)
                self.assertNotIn("vaultwarden", up_line)
                # P2-3: certbot certonly must NOT pass duplicate --deploy-hook when global reload-nginx hook is installed
                certbot_lines = [l for l in ops if l.startswith("certbot ")]
                self.assertEqual(len(certbot_lines), 2)
                for cb_line in certbot_lines:
                    self.assertNotIn("--deploy-hook", cb_line)

                # 2) Manual rollback restores original files/modes & removes only added containers
                rb = subprocess.run(
                    [
                        sys.executable, "-B", "-",
                        out_ok["backup_dir"], str(backup_root),
                        str(fake_nginx), str(fake_systemctl), str(fake_docker),
                        json.dumps([str(root) + "/"]),
                    ],
                    input=dda.REMOTE_ROLLBACK_SCRIPT,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
                rb_out = json.loads(rb.stdout)
                self.assertTrue(rb_out["ok"])
                self.assertEqual(rb_out["removed_containers"], ["infra-ntfy", "infra-goatcounter"])
                self.assertTrue((state_dir / "infra-vaultwarden").exists())
                self.assertFalse((state_dir / "infra-ntfy").exists())
                self.assertFalse((state_dir / "infra-goatcounter").exists())
                self.assertEqual(compose_file.read_text(encoding="utf-8"), UNIFIED_COMPOSE)
                self.assertEqual(compose_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(stream_conf.read_text(encoding="utf-8"), UNIFIED_STREAM)
                self.assertFalse((conf_d / "apps-notify.conf").exists())
                self.assertFalse((conf_d / "apps-stats.conf").exists())

                # 3) Rollback failure must accurately report rolled_back=False
                bad_srv, bad_port = _start_local_https_mock(cert_pem, key_pem, ntfy_healthy=False)
                try:
                    fail_counter = root / "sc.cnt"
                    fail_sc = _write_executable(
                        fake_bin / "systemctl_fail_rb",
                        f'n=0; [ -f "{fail_counter}" ] && n=$(cat "{fail_counter}"); n=$((n+1)); echo "$n" > "{fail_counter}"\n'
                        'if [ "$n" -ge 2 ]; then echo "reload failed" >&2; exit 1; fi\n'
                        'exit 0',
                    )
                    p_rbf = subprocess.run(
                        [sys.executable, "-B", "-", build_payload(bad_port, verify_tls=False, systemctl_override=fail_sc)],
                        input=dda.REMOTE_APPLY_SCRIPT,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(p_rbf.returncode, 2)
                    out_rbf = json.loads(p_rbf.stdout)
                    self.assertFalse(out_rbf["ok"])
                    self.assertFalse(out_rbf["rolled_back"])
                    self.assertIn("reload nginx", out_rbf["rollback_error"])

                    # 4) P1-5: docker rm -f failure during rollback MUST NOT skip Nginx config restore & reload
                    log_file.write_text("", encoding="utf-8")
                    fail_docker_rm = _write_executable(
                        fake_bin / "docker_fail_rm",
                        f'echo "docker $*" >> "{log_file}"\n'
                        'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "v2.29.0"; exit 0; fi\n'
                        'if [ "$1" = "pull" ]; then exit 0; fi\n'
                        'if [ "$1" = "run" ]; then echo "1000"; exit 0; fi\n'
                        'if [ "$1" = "compose" ]; then\n'
                        f'  echo "running|healthy" > "{state_dir}/infra-ntfy"\n'
                        f'  echo "running|healthy" > "{state_dir}/infra-goatcounter"\n'
                        '  exit 0\n'
                        'fi\n'
                        'if [ "$1" = "rm" ]; then echo "docker daemon busy" >&2; exit 1; fi\n'
                        'if [ "$1" = "inspect" ]; then\n'
                        '  for arg in "$@"; do last="$arg"; done\n'
                        f'  if [ -f "{state_dir}/$last" ]; then cat "{state_dir}/$last"; exit 0; else exit 1; fi\n'
                        'fi\n'
                        'exit 0',
                    )
                    p_rmf = subprocess.run(
                        [sys.executable, "-B", "-", build_payload(bad_port, verify_tls=False, docker_override=fail_docker_rm)],
                        input=dda.REMOTE_APPLY_SCRIPT,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(p_rmf.returncode, 2)
                    out_rmf = json.loads(p_rmf.stdout)
                    self.assertFalse(out_rmf["ok"])
                    self.assertFalse(out_rmf["rolled_back"])
                    self.assertIn("回滚清理新增容器", out_rmf["rollback_error"])
                    self.assertIn("docker daemon busy", out_rmf["rollback_error"])
                    # Crucially, Nginx & Compose files WERE restored and nginx reload ran BEFORE docker rm -f
                    self.assertEqual(stream_conf.read_text(encoding="utf-8"), UNIFIED_STREAM)
                    self.assertEqual(compose_file.read_text(encoding="utf-8"), UNIFIED_COMPOSE)
                    self.assertFalse((conf_d / "apps-notify.conf").exists())
                    self.assertFalse((conf_d / "apps-stats.conf").exists())
                    rb_ops = log_file.read_text(encoding="utf-8").splitlines()
                    reload_indices = [i for i, l in enumerate(rb_ops) if l == "systemctl reload nginx"]
                    rm_indices = [i for i, l in enumerate(rb_ops) if l.startswith("docker rm -f")]
                    self.assertTrue(reload_indices and rm_indices)
                    self.assertLess(reload_indices[-1], rm_indices[0])
                finally:
                    bad_srv.shutdown()
                    bad_srv.server_close()
            finally:
                ntfy_srv.shutdown()
                ntfy_srv.server_close()
                stats_srv.shutdown()
                stats_srv.server_close()
                https_srv.shutdown()
                https_srv.server_close()

    def test_zero_to_hero_blank_host_dry_run_without_preexisting_vaultwarden(self):
        """Fresh host with NO Vaultwarden / NO vault.conf / NO docker-compose.yml can deploy ntfy standalone."""
        fresh_stream = """stream {
    map $ssl_preread_server_name $veilport_sni_backend {
        ops.example.org 127.0.0.1:8443;
        default 127.0.0.1:9443;
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_pass $veilport_sni_backend;
    }
}
"""

        def fake_blank_inspect(host, known_hosts, remote_cmd, *, stdin_text=None, timeout=30):
            out = {
                "nginx_version_raw": "nginx version: nginx/1.22.1",
                "nginx_test_ok": True,
                "nginx_test_detail": "ok",
                "certbot_available": True,
                "certbot_reload_hook": {"path": dda.DEFAULT_RELOAD_HOOK, "exists": True, "symlink": False, "executable": True, "ok": True},
                "compose_cmd": ["docker", "compose"],
                "has_ipv6": False,
                "containers": {
                    "infra-caddy": {"exists": False, "status": "absent", "health": "none"},
                    "infra-vaultwarden": {"exists": False, "status": "absent", "health": "none"},
                    "infra-ntfy": {"exists": False, "status": "absent", "health": "none"},
                    "infra-goatcounter": {"exists": False, "status": "absent", "health": "none"},
                },
                "apps": {
                    "ntfy": {"domain": "notify.ops.example.org", "port": 18081, "port_listening": False, "cert_exists": False, "nginx_conf": {"exists": False, "text": "", "sha256": ""}},
                },
                "stream_conf": {"exists": True, "text": fresh_stream, "sha256": hashlib.sha256(fresh_stream.encode()).hexdigest()},
                "vault_conf": {"exists": False, "text": "", "sha256": ""},
                "compose_file": {"exists": False, "text": "", "sha256": ""},
                "backup_script": {"exists": False, "text": "", "sha256": ""},
            }
            return subprocess.CompletedProcess([], 0, json.dumps(out), "")

        dry = dda.run_deploy(
            FAKE_HOST,
            apps=("ntfy",),
            domain="ops.example.org",
            mode="dry-run",
            dns_query=_dns_exact("198.51.100.10"),
            ssh_runner=fake_blank_inspect,
        )
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["ready_to_apply"], dry["blocking_reasons"])
        self.assertEqual(dry["blocking_reasons"], [])
        self.assertIn("apps-notify.conf", dry["diffs"])
        self.assertIn("compose", dry["diffs"])
        # Nginx 1.22 (Debian 12) adapts to `listen 127.0.0.1:8443 ssl http2;` instead of `http2 on;`
        self.assertIn("listen 127.0.0.1:8443 ssl http2;", dry["diffs"]["apps-notify.conf"])
        self.assertNotIn("http2 on;", dry["diffs"]["apps-notify.conf"])

    def test_p1_1_zero_to_hero_vaultwarden_rollback_allowed_but_preexisting_protected(self):
        """P1-1: Newly installed --apps vaultwarden can be rolled back, while pre-existing Vaultwarden stays protected."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "allowed"
            allowed.mkdir()
            fake_bin = root / "bin"
            fake_bin.mkdir()
            ops_log = root / "ops.log"
            fake_nginx = _write_executable(fake_bin / "nginx", f'echo "nginx $*" >> "{ops_log}"; exit 0')
            fake_systemctl = _write_executable(fake_bin / "systemctl", f'echo "systemctl $*" >> "{ops_log}"; exit 0')
            fake_docker = _write_executable(
                fake_bin / "docker",
                f'echo "docker $*" >> "{ops_log}"\n'
                'if [ "$1" = "inspect" ]; then echo "running"; exit 0; fi\n'
                'exit 0',
            )

            # Case A: Fresh install (--apps vaultwarden, compose_file did NOT exist before) -> rollback succeeds!
            b_fresh = root / "vps-apps-deploy-20261226-120001"
            b_fresh.mkdir()
            compose_target = allowed / "docker-compose.yml"
            compose_target.write_text(UNIFIED_COMPOSE, encoding="utf-8")
            (b_fresh / "manifest.json").write_text(json.dumps({
                "apps": ["vaultwarden"],
                "added_containers": ["infra-vaultwarden"],
                "preexisting_containers": [],
                "files": {"compose_file": {"path": str(compose_target), "existed": False}},
            }), encoding="utf-8")
            p_ok = subprocess.run(
                [sys.executable, "-B", "-", str(b_fresh), str(root), str(fake_nginx), str(fake_systemctl), str(fake_docker), json.dumps([str(allowed) + "/"])],
                input=dda.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            out_ok = json.loads(p_ok.stdout)
            self.assertTrue(out_ok["ok"])
            self.assertIn("infra-vaultwarden", out_ok["removed_containers"])
            self.assertFalse(compose_target.exists())

            # Case B: Pre-existing Vaultwarden (compose_file backup already had vaultwarden) -> rollback MUST reject!
            b_pre = root / "vps-apps-deploy-20261226-120002"
            b_pre.mkdir()
            (b_pre / "compose_file.bak").write_text(UNIFIED_COMPOSE, encoding="utf-8")
            (b_pre / "manifest.json").write_text(json.dumps({
                "apps": ["vaultwarden"],
                "added_containers": ["infra-vaultwarden"],
                "preexisting_containers": [],
                "files": {"compose_file": {"path": str(compose_target), "existed": True, "backup_file": "compose_file.bak", "mode": 0o600}},
            }), encoding="utf-8")
            p_block = subprocess.run(
                [sys.executable, "-B", "-", str(b_pre), str(root), str(fake_nginx), str(fake_systemctl), str(fake_docker), json.dumps([str(allowed) + "/"])],
                input=dda.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(p_block.returncode, 0)
            self.assertIn("非法容器名", p_block.stderr)


if __name__ == "__main__":
    unittest.main()
