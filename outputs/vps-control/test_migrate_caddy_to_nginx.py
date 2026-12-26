"""Offline unit tests for work/migrate_caddy_to_nginx.py (zero production SSH)."""
from __future__ import annotations

import ast
import base64
import hashlib
import http.server
import json
import os
import shlex
import socket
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

import migrate_caddy_to_nginx as mcn

LEGACY_STREAM = """stream {
    map $ssl_preread_server_name $veilport_sni_backend {
        example.com 127.0.0.1:8443;
        vault.example.com 127.0.0.1:18443;
        default 127.0.0.1:9443;
    }
    server {
        listen 443 fastopen=256 so_keepalive=30s:15s:4;
        ssl_preread on;
        proxy_pass $veilport_sni_backend;
    }
}
"""

LEGACY_COMPOSE = """services:
  caddy:
    image: caddy:2-alpine
    container_name: infra-caddy
    ports:
      - "127.0.0.1:18080:80"
      - "127.0.0.1:18443:443"
  vaultwarden:
    image: vaultwarden/server:1.33.2
    container_name: infra-vaultwarden
    volumes:
      - /opt/infra/vaultwarden/data:/data
"""

LEGACY_VAULT_ACME = """server {
    listen 80;
    server_name vault.example.com;
    location / { proxy_pass http://127.0.0.1:18080; }
}
"""

FAKE_HOST = {
    "id": "primary-vps",
    "host": "198.51.100.10",
    "port": 22,
    "user": "root",
    "identity": "/tmp/fake-key",
    "host_key_alias": "primary-vps",
}


def _make_self_signed_cert(cert_path: Path, key_path: Path, cn: str = "vault.example.com") -> None:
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


def _start_local_http_alive(status_code: int = 200) -> tuple[http.server.ThreadingHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'"2026-12-21T00:00:00Z"')

        def log_message(self, *args):
            return

    class QuietTLSServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            return

    srv = QuietTLSServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _start_local_https_mock(
    cert_path: Path,
    key_path: Path,
    *,
    admin_status: int = 404,
    include_alt_svc: bool = False,
) -> tuple[http.server.ThreadingHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            if host == "vault.example.com" and self.path == "/admin":
                self.send_response(admin_status)
                if include_alt_svc:
                    self.send_header("Alt-Svc", 'h3=":443"; ma=2592000')
                self.end_headers()
                self.wfile.write(b"not found")
                return
            if host == "vault.example.com" and self.path == "/alive":
                self.send_response(200)
                if include_alt_svc:
                    self.send_header("Alt-Svc", 'h3=":443"; ma=2592000')
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'"2026-12-21T00:00:00Z"')
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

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
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _write_executable(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)
    return path


class MigrateCaddyToNginxTest(unittest.TestCase):
    def test_embedded_remote_scripts_parse_with_ast(self):
        for name, src in (
            ("REMOTE_INSPECT_SCRIPT", mcn.REMOTE_INSPECT_SCRIPT),
            ("REMOTE_APPLY_SCRIPT", mcn.REMOTE_APPLY_SCRIPT),
            ("REMOTE_ROLLBACK_SCRIPT", mcn.REMOTE_ROLLBACK_SCRIPT),
        ):
            with self.subTest(script=name):
                ast.parse(src, filename=name)

    def test_stream_and_compose_transforms_are_idempotent(self):
        s1 = mcn.transform_stream_sni_config(LEGACY_STREAM, "vault.example.com")
        self.assertTrue(s1["changed"])
        self.assertIn("vault.example.com 127.0.0.1:8443;", s1["new_text"])
        self.assertIn("example.com 127.0.0.1:8443;", s1["new_text"])
        self.assertIn("default 127.0.0.1:9443;", s1["new_text"])
        self.assertNotIn("18443", s1["new_text"])
        s2 = mcn.transform_stream_sni_config(s1["new_text"], "vault.example.com")
        self.assertFalse(s2["changed"])
        self.assertEqual(s2["diff"], "")

        # Brace-depth scan handles '#' comments containing '}' inside map block
        stream_with_comment = LEGACY_STREAM.replace(
            "example.com 127.0.0.1:8443;",
            "# note: {example} comment }\n        example.com 127.0.0.1:8443;",
        )
        sc = mcn.transform_stream_sni_config(stream_with_comment, "vault.example.com")
        self.assertTrue(sc["changed"])
        self.assertIn("vault.example.com 127.0.0.1:8443;", sc["new_text"])
        self.assertNotIn("18443", sc["new_text"])

        c1 = mcn.transform_compose_remove_caddy(LEGACY_COMPOSE, vault_domain="vault.example.com", vault_port=18000)
        self.assertTrue(c1["changed"])
        self.assertFalse(c1["already_migrated"])
        self.assertIn("image: vaultwarden/server:1.33.2", c1["new_text"])
        self.assertIn("container_name: infra-vaultwarden", c1["new_text"])
        self.assertIn('127.0.0.1:18000:80', c1["new_text"])
        self.assertNotIn("caddy", c1["new_text"].lower())

        c2 = mcn.transform_compose_remove_caddy(c1["new_text"], vault_domain="vault.example.com", vault_port=18000)
        self.assertFalse(c2["changed"])
        self.assertTrue(c2["already_migrated"])

    def test_transform_compose_fail_closed_on_extra_services_volumes_or_env(self):
        # Extra service must be rejected fail-closed
        extra_svc = LEGACY_COMPOSE + """  memos:
    image: neosmemo/memos:stable
    container_name: infra-memos
"""
        with self.assertRaisesRegex(ValueError, "额外服务"):
            mcn.transform_compose_remove_caddy(extra_svc)

        # Missing standard data volume
        wrong_vol = LEGACY_COMPOSE.replace("/opt/infra/vaultwarden/data:/data", "/srv/custom/vw:/data")
        with self.assertRaisesRegex(ValueError, "标准持久化目录"):
            mcn.transform_compose_remove_caddy(wrong_vol)

        # Extra unrecognized volume mount
        extra_vol = LEGACY_COMPOSE + "      - /opt/infra/extra:/extra\n"
        with self.assertRaisesRegex(ValueError, "额外挂载卷"):
            mcn.transform_compose_remove_caddy(extra_vol)

        # Custom env_file
        with_env_file = LEGACY_COMPOSE + "    env_file:\n      - .custom.env\n"
        with self.assertRaisesRegex(ValueError, "env_file"):
            mcn.transform_compose_remove_caddy(with_env_file)

        # Non-default custom environment variable
        custom_env = LEGACY_COMPOSE + "    environment:\n      SMTP_HOST: smtp.example.com\n"
        with self.assertRaisesRegex(ValueError, "非默认自定义环境变量"):
            mcn.transform_compose_remove_caddy(custom_env)

        # Non-empty ADMIN_TOKEN
        admin_env = LEGACY_COMPOSE + '    environment:\n      ADMIN_TOKEN: "secret-token"\n'
        with self.assertRaisesRegex(ValueError, "ADMIN_TOKEN"):
            mcn.transform_compose_remove_caddy(admin_env)

        # Path traversal relative volume must be rejected fail-closed
        trav_vol = LEGACY_COMPOSE.replace("/opt/infra/vaultwarden/data:/data", "../vaultwarden/data:/data")
        with self.assertRaisesRegex(ValueError, "标准持久化目录"):
            mcn.transform_compose_remove_caddy(trav_vol)

        # Read-only mount on /data must be rejected fail-closed
        ro_vol = LEGACY_COMPOSE.replace("/opt/infra/vaultwarden/data:/data", "./vaultwarden/data:/data:ro")
        with self.assertRaisesRegex(ValueError, "标准持久化目录"):
            mcn.transform_compose_remove_caddy(ro_vol)

        # DOMAIN="https://${VAULT_DOMAIN}" without matching .env VAULT_DOMAIN must be rejected
        env_dom_compose = LEGACY_COMPOSE + '    environment:\n      DOMAIN: "https://${VAULT_DOMAIN}"\n'
        with self.assertRaisesRegex(ValueError, r"\.env"):
            mcn.transform_compose_remove_caddy(env_dom_compose, vault_domain="vault.example.com")
        with self.assertRaisesRegex(ValueError, r"\.env"):
            mcn.transform_compose_remove_caddy(
                env_dom_compose, vault_domain="vault.example.com", env_vault_domain="other.example.com"
            )

        # Multiple custom networks must be rejected fail-closed
        multi_net = LEGACY_COMPOSE + "    networks:\n      - infra_net\n      - extra_net\n"
        with self.assertRaisesRegex(ValueError, "多个自定义网络"):
            mcn.transform_compose_remove_caddy(multi_net)

    def test_transform_compose_supports_primaryvps_live_relative_volume_env_and_network_preservation(self):
        primaryvps_live_compose = """services:
  caddy:
    image: caddy:2-alpine
    container_name: infra-caddy
    restart: unless-stopped
    ports:
      - "127.0.0.1:18080:80"
      - "127.0.0.1:18443:443"
    environment:
      VAULT_DOMAIN: ${VAULT_DOMAIN}
    volumes:
      - ./caddy/Caddyfile:/etc/caddy/Caddyfile:ro
    networks:
      - infra_net

  vaultwarden:
    image: vaultwarden/server:latest
    container_name: infra-vaultwarden
    restart: unless-stopped
    environment:
      DOMAIN: "https://${VAULT_DOMAIN}"
      SIGNUPS_ALLOWED: "${VW_SIGNUPS_ALLOWED:-false}"
      INVITATIONS_ALLOWED: "false"
      SHOW_PASSWORD_HINT: "false"
      WEBSOCKET_ENABLED: "true"
      EXTENDED_LOGGING: "true"
      LOG_LEVEL: "warn"
      TZ: "Asia/Shanghai"
    volumes:
      - ./vaultwarden/data:/data
    networks:
      - infra_net

networks:
  infra_net:
    driver: bridge
"""
        res = mcn.transform_compose_remove_caddy(
            primaryvps_live_compose,
            vault_domain="vault.example.com",
            vault_port=18000,
            compose_path="/opt/infra/docker-compose.yml",
            env_vault_domain="vault.example.com",
        )
        self.assertTrue(res["changed"])
        self.assertFalse(res["already_migrated"])
        out = res["new_text"]
        self.assertIn("- /opt/infra/vaultwarden/data:/data", out)
        self.assertIn('DOMAIN: "https://vault.example.com"', out)
        self.assertIn('SIGNUPS_ALLOWED: "${VW_SIGNUPS_ALLOWED:-false}"', out)
        self.assertIn('INVITATIONS_ALLOWED: "false"', out)
        self.assertIn('SHOW_PASSWORD_HINT: "false"', out)
        self.assertIn('WEBSOCKET_ENABLED: "true"', out)
        self.assertIn('EXTENDED_LOGGING: "true"', out)
        self.assertIn('LOG_LEVEL: "warn"', out)
        self.assertIn('TZ: "Asia/Shanghai"', out)
        # Preserve infra_net so live infra-caddy can still reach vaultwarden:80 during cutover
        self.assertIn("    networks:\n      - infra_net", out)
        self.assertIn("\nnetworks:\n  infra_net:\n    driver: bridge\n", out)
        self.assertNotIn("infra-caddy", out)

    def test_remote_inspect_reads_only_vault_domain_from_dotenv_without_leaking_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            infra_dir = root / "infra"
            infra_dir.mkdir()
            (infra_dir / "docker-compose.yml").write_text(LEGACY_COMPOSE, encoding="utf-8")
            (infra_dir / ".env").write_text(
                'VAULT_DOMAIN="vault.example.com"\nBACKUP_PASSPHRASE="super-secret-pass"\nADMIN_TOKEN="secret-tok"\n',
                encoding="utf-8",
            )
            stream_f = root / "vps-stream.conf"
            stream_f.write_text(LEGACY_STREAM, encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable, "-B", "-",
                    str(stream_f), str(root / "vault.conf"), str(root / "vault-acme.conf"),
                    str(infra_dir / "docker-compose.yml"), "vault.example.com", "18000",
                    str(root / "reload-nginx"),
                ],
                input=mcn.REMOTE_INSPECT_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("super-secret-pass", proc.stdout)
            self.assertNotIn("secret-tok", proc.stdout)
            data = json.loads(proc.stdout)
            self.assertEqual(data["env_vault_domain"], "vault.example.com")

    def test_load_host_requires_explicit_active_pinned_host_and_ssh_has_no_tty(self):
        # CLI requires --host-id
        import contextlib
        import io
        parser = mcn.build_parser()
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
                            "id": "retired-host",
                            "host": "198.51.100.11",
                            "identity": "/tmp/id_ed25519",
                            "host_key_alias": "retired-ed25519",
                            "retirement": {"state": "retired"},
                        },
                        {
                            "id": "revoked-host",
                            "host": "198.51.100.12",
                            "identity": "/tmp/id_ed25519",
                            "host_key_alias": "revoked-ed25519",
                            "revocation": {"at": "2026-12-01"},
                        },
                        {
                            "id": "status-retired",
                            "host": "198.51.100.13",
                            "identity": "/tmp/id_ed25519",
                            "host_key_alias": "sr-ed25519",
                            "status": "retired",
                        },
                        {
                            "id": "no-alias",
                            "host": "198.51.100.14",
                            "identity": "/tmp/id_ed25519",
                        },
                        {
                            "id": "no-identity",
                            "host": "198.51.100.15",
                            "host_key_alias": "ni-ed25519",
                        },
                    ]
                }),
                encoding="utf-8",
            )

            h = mcn.load_host("active-primaryvps", hosts_file)
            self.assertEqual(h["id"], "active-primaryvps")
            ssh_cmd = mcn.build_ssh_command(h, Path(tmp) / "known_hosts")
            self.assertIn("-T", ssh_cmd)

            for bad_id in ("", "   ", "missing-id", "retired-host", "revoked-host", "status-retired", "no-alias", "no-identity"):
                with self.subTest(bad_id=bad_id):
                    with self.assertRaises(ValueError):
                        mcn.load_host(bad_id, hosts_file)

            with self.assertRaises(ValueError):
                mcn.build_ssh_command({"host": "198.51.100.10", "identity": "/tmp/k"})
            with self.assertRaises(ValueError):
                mcn.build_ssh_command({"host": "198.51.100.10", "host_key_alias": "a"})

    def test_dry_run_plan_and_shlex_quoting(self):
        captured_cmds: list[str] = []

        def fake_ssh(host, known_hosts, remote_cmd, *, stdin_text=None, timeout=30):
            captured_cmds.append(remote_cmd)
            self.assertEqual(stdin_text, mcn.REMOTE_INSPECT_SCRIPT)
            out = {
                "nginx_version_raw": "nginx version: nginx/1.26.2",
                "nginx_test_ok": True,
                "nginx_test_detail": "syntax is ok",
                "certbot_available": True,
                "vault_cert_exists": False,
                "certbot_reload_hook": {
                    "path": "/etc/letsencrypt/renewal-hooks/deploy/reload-nginx",
                    "exists": False,
                    "symlink": False,
                    "executable": False,
                    "ok": False,
                },
                "compose_cmd": ["docker", "compose"],
                "has_ipv6": True,
                "port_listening": False,
                "containers": {
                    "infra-caddy": {"exists": True, "status": "running", "health": "none"},
                    "infra-vaultwarden": {"exists": True, "status": "running", "health": "healthy"},
                },
                "stream_conf": {
                    "exists": True,
                    "text": LEGACY_STREAM,
                    "sha256": hashlib.sha256(LEGACY_STREAM.encode()).hexdigest(),
                },
                "vault_conf": {"exists": False, "text": "", "sha256": ""},
                "vault_acme_conf": {"exists": True, "text": LEGACY_VAULT_ACME, "sha256": "abc"},
                "compose_file": {
                    "exists": True,
                    "text": LEGACY_COMPOSE,
                    "sha256": hashlib.sha256(LEGACY_COMPOSE.encode()).hexdigest(),
                },
            }
            return subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(out), stderr="")

        res = mcn.run_migrate(FAKE_HOST, mode="dry-run", ssh_runner=fake_ssh)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "dry-run")
        self.assertTrue(res["needs_cert_issuance"])
        self.assertTrue(res["will_install_reload_hook"])
        self.assertFalse(res["certbot_reload_hook"]["ok"])
        self.assertTrue(res["removes_legacy_vault_acme_conf"])
        self.assertTrue(res["changes"]["stream_conf_changed"])
        self.assertTrue(res["changes"]["vault_conf_changed"])
        self.assertTrue(res["changes"]["compose_changed"])
        self.assertIn("127.0.0.1:8443", res["diffs"]["stream_conf"])
        self.assertIn("location ^~ /admin", res["diffs"]["vault_conf"])
        self.assertEqual(len(captured_cmds), 1)
        tokens = shlex.split(captured_cmds[0])
        self.assertEqual(tokens[:3], ["python3", "-B", "-"])

    def test_rollback_path_traversal_and_invalid_names_blocked(self):
        for bad in (
            "/root/../etc/passwd",
            "/tmp/vps-caddy-migration-20261221-120000",
            "/root/vps-caddy-migration-20261221-120000/sub",
            "/root/other-dir",
            "vps-caddy-migration-20261221-120000",
            "/root/vps-caddy-migration-20261221-120000;rm -rf /",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mcn.validate_backup_dir(bad)

        # Also confirm REMOTE_ROLLBACK_SCRIPT rejects symlink backup dir on remote side
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            sym = root / "vps-caddy-migration-20261221-120000"
            sym.symlink_to(real_dir)
            proc = subprocess.run(
                [sys.executable, "-B", "-", str(sym), str(root)],
                input=mcn.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("非法", proc.stderr)

            # Confirm REMOTE_ROLLBACK_SCRIPT rejects out-of-whitelist target paths (/etc/passwd)
            evil_dir = root / "vps-caddy-migration-20261221-120001"
            evil_dir.mkdir()
            (evil_dir / "evil.bak").write_text("pwned", encoding="utf-8")
            (evil_dir / "manifest.json").write_text(
                json.dumps({
                    "files": {
                        "stream_conf": {
                            "path": "/etc/passwd",
                            "existed": True,
                            "backup_file": "evil.bak",
                            "mode": 0o644,
                        }
                    }
                }),
                encoding="utf-8",
            )
            proc_evil = subprocess.run(
                [sys.executable, "-B", "-", str(evil_dir), str(root)],
                input=mcn.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(proc_evil.returncode, 0)
            self.assertIn("白名单", proc_evil.stderr)

            # Confirm REMOTE_ROLLBACK_SCRIPT rejects symlink parent directory under allowed prefix
            allowed_base = root / "allowed"
            allowed_base.mkdir()
            outside = root / "outside"
            outside.mkdir()
            sym_parent = allowed_base / "conf.d"
            sym_parent.symlink_to(outside)
            sym_bdir = root / "vps-caddy-migration-20261221-120002"
            sym_bdir.mkdir()
            (sym_bdir / "s.bak").write_text("x", encoding="utf-8")
            (sym_bdir / "manifest.json").write_text(
                json.dumps({
                    "files": {
                        "stream_conf": {
                            "path": str(sym_parent / "vps-stream.conf"),
                            "existed": True,
                            "backup_file": "s.bak",
                            "mode": 0o644,
                        }
                    }
                }),
                encoding="utf-8",
            )
            proc_sym_parent = subprocess.run(
                [
                    sys.executable, "-B", "-", str(sym_bdir), str(root),
                    "nginx", "systemctl", "docker", json.dumps([str(allowed_base) + "/"]),
                ],
                input=mcn.REMOTE_ROLLBACK_SCRIPT,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(proc_sym_parent.returncode, 0)
            self.assertIn("符号链接", proc_sym_parent.stderr)

    def test_remote_apply_success_rollback_on_failure_and_manual_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert_live = root / "live"
            backup_root = root / "root_backups"
            webroot = root / "vps-acme"
            stream_conf = root / "streams-enabled" / "vps-stream.conf"
            vault_conf = root / "conf.d" / "vault.conf"
            vault_acme = root / "conf.d" / "vault-acme.conf"
            compose_file = root / "infra" / "docker-compose.yml"
            reload_hook = root / "renewal-hooks" / "deploy" / "reload-nginx"
            for p in (stream_conf, vault_conf, vault_acme, compose_file):
                p.parent.mkdir(parents=True, exist_ok=True)
            stream_conf.write_text(LEGACY_STREAM, encoding="utf-8")
            vault_acme.write_text(LEGACY_VAULT_ACME, encoding="utf-8")
            compose_file.write_text(LEGACY_COMPOSE, encoding="utf-8")
            # Set restricted 0600 mode on compose_file to verify P0-2 preserves original permissions on rollback
            os.chmod(compose_file, 0o600)

            cert_pem = root / "mock.crt"
            key_pem = root / "mock.key"
            _make_self_signed_cert(cert_pem, key_pem)

            alive_srv, alive_port = _start_local_http_alive(200)
            https_srv, https_port = _start_local_https_mock(cert_pem, key_pem, admin_status=404, include_alt_svc=False)
            try:
                fake_bin = root / "bin"
                fake_bin.mkdir()
                log_file = root / "ops.log"
                caddy_state = root / "caddy.present"
                caddy_state.write_text("running", encoding="utf-8")
                fake_nginx = _write_executable(fake_bin / "nginx", f'echo "nginx $*" >> "{log_file}"; exit 0')
                fake_systemctl = _write_executable(fake_bin / "systemctl", f'echo "systemctl $*" >> "{log_file}"; exit 0')
                fake_certbot = _write_executable(
                    fake_bin / "certbot",
                    f'echo "certbot $*" >> "{log_file}"\n'
                    # Verify port-80 ACME switched to webroot & 443 Stream STILL points to Caddy before certbot runs
                    f'grep -q "root {webroot};" "{vault_acme}" || {{ echo "acme webroot not ready" >&2; exit 91; }}\n'
                    f'grep -q "18080" "{vault_acme}" && {{ echo "legacy 18080 still active" >&2; exit 92; }}\n'
                    f'grep -q "vault.example.com 127.0.0.1:18443;" "{stream_conf}" || {{ echo "443 cut over too early" >&2; exit 93; }}\n'
                    f'mkdir -p "{cert_live}/vault.example.com"\n'
                    f'cp "{cert_pem}" "{cert_live}/vault.example.com/fullchain.pem"\n'
                    f'cp "{key_pem}" "{cert_live}/vault.example.com/privkey.pem"\n'
                    f'exit 0',
                )
                fake_docker = _write_executable(
                    fake_bin / "docker",
                    f'echo "docker $*" >> "{log_file}"\n'
                    'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "v2.29.0"; exit 0; fi\n'
                    'if [ "$1" = "compose" ]; then exit 0; fi\n'
                    'if [ "$1" = "rm" ]; then\n'
                    f'  rm -f "{caddy_state}"\n'
                    '  exit 0\n'
                    'fi\n'
                    'if [ "$1" = "inspect" ]; then\n'
                    '  for arg in "$@"; do last="$arg"; done\n'
                    '  if [ "$last" = "infra-caddy" ]; then\n'
                    f'    if [ -f "{caddy_state}" ]; then echo "running"; exit 0; else exit 1; fi\n'
                    '  fi\n'
                    '  if [ "$last" = "infra-vaultwarden" ]; then echo "running|healthy"; exit 0; fi\n'
                    'fi\n'
                    'exit 0',
                )

                stream_plan = mcn.transform_stream_sni_config(LEGACY_STREAM, "vault.example.com")
                compose_plan = mcn.transform_compose_remove_caddy(LEGACY_COMPOSE, vault_domain="vault.example.com", vault_port=18000)
                vault_bundle = mcn.rda.render_preset("vaultwarden", {"domain": "vault.example.com", "port": 18000})

                def build_payload(
                    target_https_port: int,
                    *,
                    verify_tls: bool = False,
                    nginx_override: Path | None = None,
                    systemctl_override: Path | None = None,
                    docker_override: Path | None = None,
                ) -> str:
                    p = {
                        "domain": "example.com",
                        "vault_domain": "vault.example.com",
                        "vault_port": alive_port,
                        "webroot": str(webroot),
                        "stream_conf_path": str(stream_conf),
                        "vault_conf_path": str(vault_conf),
                        "vault_acme_conf_path": str(vault_acme),
                        "compose_path": str(compose_file),
                        "reload_hook_path": str(reload_hook),
                        "expected_stream_sha": hashlib.sha256(stream_conf.read_bytes()).hexdigest(),
                        "expected_compose_sha": hashlib.sha256(compose_file.read_bytes()).hexdigest(),
                        "new_stream_text": stream_plan["new_text"],
                        "new_vault_conf_text": vault_bundle["nginx_conf"],
                        "new_compose_text": compose_plan["new_text"],
                        "temp_acme_only_conf": mcn.render_temp_acme_only_conf("vault.example.com", webroot=str(webroot)),
                        "backup_root": str(backup_root),
                        "cert_live_dir": str(cert_live),
                        "nginx_bin": str(nginx_override or fake_nginx),
                        "systemctl_bin": str(systemctl_override or fake_systemctl),
                        "certbot_bin": str(fake_certbot),
                        "docker_bin": str(docker_override or fake_docker),
                        "https_port": target_https_port,
                        "verify_tls": verify_tls,
                    }
                    return base64.b64encode(json.dumps(p).encode("utf-8")).decode("ascii")

                # 0) Confirm default https_port=443 & verify_tls=True in REMOTE_APPLY_SCRIPT;
                # passing verify_tls=True against self-signed cert must fail TLS verification and auto-rollback
                self.assertIn('payload.get("https_port", 443)', mcn.REMOTE_APPLY_SCRIPT)
                self.assertIn('payload.get("verify_tls", True)', mcn.REMOTE_APPLY_SCRIPT)
                proc_tls_fail = subprocess.run(
                    [sys.executable, "-B", "-", build_payload(https_port, verify_tls=True)],
                    input=mcn.REMOTE_APPLY_SCRIPT,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(proc_tls_fail.returncode, 2)
                out_tls_fail = json.loads(proc_tls_fail.stdout)
                self.assertFalse(out_tls_fail["ok"])
                self.assertTrue(out_tls_fail["rolled_back"])
                # Original 0600 mode preserved after automatic rollback
                self.assertEqual(compose_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(compose_file.read_text(encoding="utf-8"), LEGACY_COMPOSE)
                # Reset log & reload_hook & cert_live for happy-path verification
                log_file.write_text("", encoding="utf-8")
                reload_hook.unlink(missing_ok=True)
                shutil_dir = cert_live / "vault.example.com"
                if shutil_dir.exists():
                    for f in shutil_dir.iterdir():
                        f.unlink()
                    shutil_dir.rmdir()

                # 1) Full happy path: reload-nginx hook installed -> cert issued with --deploy-hook ->
                # compose up -d (NO --remove-orphans) -> nginx reload -> verify -> docker rm -f infra-caddy
                proc_ok = subprocess.run(
                    [sys.executable, "-B", "-", build_payload(https_port, verify_tls=False)],
                    input=mcn.REMOTE_APPLY_SCRIPT,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
                out_ok = json.loads(proc_ok.stdout)
                self.assertTrue(out_ok["ok"])
                self.assertTrue(out_ok["cert_issued"])
                self.assertTrue(out_ok["reload_hook_installed"])
                self.assertTrue(out_ok["caddy_removed"])
                self.assertTrue(reload_hook.is_file())
                self.assertEqual(reload_hook.stat().st_mode & 0o777, 0o755)
                self.assertIn("/usr/sbin/nginx -t && /bin/systemctl reload nginx", reload_hook.read_text(encoding="utf-8"))
                self.assertEqual(out_ok["checks"]["vault_admin_status"], 404)
                self.assertEqual(out_ok["checks"]["vault_alive_alpn"], "h2")
                self.assertFalse(out_ok["checks"]["vault_has_alt_svc"])
                self.assertFalse(out_ok["checks"]["infra_caddy_running"])
                self.assertFalse(vault_acme.exists())
                self.assertTrue(vault_conf.is_file())
                self.assertIn("vault.example.com 127.0.0.1:8443;", stream_conf.read_text(encoding="utf-8"))
                self.assertNotIn("infra-caddy", compose_file.read_text(encoding="utf-8"))
                # Verify zero-downtime sequence (P1-3 + P1-4):
                # certbot (--deploy-hook) < compose up -d (NO --remove-orphans) < nginx reload < docker rm -f infra-caddy
                ops = log_file.read_text(encoding="utf-8").splitlines()
                cert_line = next(l for l in ops if l.startswith("certbot "))
                self.assertIn("--deploy-hook", cert_line)
                cert_idx = ops.index(cert_line)
                up_idx = next(i for i, l in enumerate(ops) if "compose -f" in l and "up -d" in l)
                self.assertNotIn("--remove-orphans", ops[up_idx])
                reload_indices = [i for i, l in enumerate(ops) if l == "systemctl reload nginx"]
                self.assertGreaterEqual(len(reload_indices), 2, "必须先重载 80 ACME 配置，再重载 443 切流配置")
                acme_reload_idx = reload_indices[0]
                cutover_reload_idx = reload_indices[-1]
                rm_caddy_idx = next(i for i, l in enumerate(ops) if l == "docker rm -f infra-caddy")
                self.assertLess(acme_reload_idx, cert_idx, "必须在 certbot 签发前先重载 80 ACME webroot 配置")
                self.assertLess(cert_idx, up_idx, "必须先签发 Certbot 证书，再重建 vaultwarden")
                self.assertLess(up_idx, cutover_reload_idx, "必须先启动 vaultwarden 就绪，再 reload nginx 切流")
                self.assertLess(cutover_reload_idx, rm_caddy_idx, "必须在 nginx 切流并验活后再退役 infra-caddy")

                # 2) Manual --rollback restores compose FIRST then reloads nginx, preserving 0600 mode
                log_file.write_text("", encoding="utf-8")
                rb_proc = subprocess.run(
                    [
                        sys.executable, "-B", "-",
                        out_ok["backup_dir"], str(backup_root),
                        str(fake_nginx), str(fake_systemctl), str(fake_docker),
                        json.dumps([str(root) + "/"]),
                    ],
                    input=mcn.REMOTE_ROLLBACK_SCRIPT,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(rb_proc.returncode, 0, rb_proc.stdout + rb_proc.stderr)
                rb_out = json.loads(rb_proc.stdout)
                self.assertTrue(rb_out["ok"])
                self.assertTrue(rb_out["compose_restarted"])
                self.assertEqual(stream_conf.read_text(encoding="utf-8"), LEGACY_STREAM)
                self.assertEqual(compose_file.read_text(encoding="utf-8"), LEGACY_COMPOSE)
                self.assertEqual(compose_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(vault_acme.read_text(encoding="utf-8"), LEGACY_VAULT_ACME)
                self.assertFalse(vault_conf.exists())
                rb_ops = log_file.read_text(encoding="utf-8").splitlines()
                rb_up_idx = next(i for i, l in enumerate(rb_ops) if "compose -f" in l and "--remove-orphans" in l)
                rb_reload_idx = next(i for i, l in enumerate(rb_ops) if l == "systemctl reload nginx")
                self.assertLess(rb_up_idx, rb_reload_idx, "回滚必须先拉起 Compose 容器再重载 Nginx")

                # 3) Automatic rollback when /admin returns 200 or Alt-Svc leaks (compose up BEFORE nginx reload)
                bad_srv, bad_port = _start_local_https_mock(cert_pem, key_pem, admin_status=200, include_alt_svc=True)
                try:
                    log_file.write_text("", encoding="utf-8")
                    proc_bad = subprocess.run(
                        [sys.executable, "-B", "-", build_payload(bad_port, verify_tls=False)],
                        input=mcn.REMOTE_APPLY_SCRIPT,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(proc_bad.returncode, 2)
                    out_bad = json.loads(proc_bad.stdout)
                    self.assertFalse(out_bad["ok"])
                    self.assertTrue(out_bad["rolled_back"])
                    self.assertIsNone(out_bad["rollback_error"])
                    self.assertEqual(stream_conf.read_text(encoding="utf-8"), LEGACY_STREAM)
                    self.assertEqual(compose_file.read_text(encoding="utf-8"), LEGACY_COMPOSE)
                    self.assertEqual(compose_file.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(vault_acme.read_text(encoding="utf-8"), LEGACY_VAULT_ACME)
                    self.assertFalse(vault_conf.exists())
                    bad_ops = log_file.read_text(encoding="utf-8").splitlines()
                    rb_compose_idx = next(i for i, l in enumerate(bad_ops) if "--remove-orphans" in l)
                    last_reload_idx = max(i for i, l in enumerate(bad_ops) if l == "systemctl reload nginx")
                    self.assertLess(rb_compose_idx, last_reload_idx)

                    # 4) P0-2: When rollback itself fails (systemctl reload fails on rollback), MUST report rolled_back=False
                    rb_fail_counter = root / "reload.count"
                    rb_fail_counter.write_text("0", encoding="utf-8")
                    flaky_systemctl = _write_executable(
                        fake_bin / "systemctl_fail_rb",
                        f'c=$(cat "{rb_fail_counter}"); c=$((c+1)); echo "$c" > "{rb_fail_counter}"\n'
                        'if [ "$c" -ge 2 ]; then echo "reload failed on rollback" >&2; exit 1; fi\n'
                        'exit 0',
                    )
                    proc_rb_fail = subprocess.run(
                        [sys.executable, "-B", "-", build_payload(bad_port, verify_tls=False, systemctl_override=flaky_systemctl)],
                        input=mcn.REMOTE_APPLY_SCRIPT,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(proc_rb_fail.returncode, 2)
                    out_rb_fail = json.loads(proc_rb_fail.stdout)
                    self.assertFalse(out_rb_fail["ok"])
                    self.assertFalse(out_rb_fail["rolled_back"])
                    self.assertIn("reload nginx 失败", out_rb_fail["rollback_error"])
                finally:
                    bad_srv.shutdown()
                    bad_srv.server_close()
            finally:
                alive_srv.shutdown()
                alive_srv.server_close()
                https_srv.shutdown()
                https_srv.server_close()


if __name__ == "__main__":
    unittest.main()
