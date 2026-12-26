"""Unit tests for outputs/vps-infra templates and render_docker_app.py."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
INFRA_DIR = PROJECT_ROOT / "outputs" / "vps-infra"
BACKUP_DIR = PROJECT_ROOT / "outputs" / "vps-backup"
for p in (INFRA_DIR, BACKUP_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pull_infra_backups as pib
import render_docker_app as rda


class VpsInfraTemplateTest(unittest.TestCase):
    def test_vaultwarden_compose_template_hardened_and_zero_caddy(self):
        compose = (INFRA_DIR / "docker-compose.vaultwarden.yml").read_text(encoding="utf-8")
        self.assertIn("container_name: infra-vaultwarden", compose)
        self.assertIn('127.0.0.1:18000:80', compose)
        self.assertIn("restart: unless-stopped", compose)
        self.assertIn("mem_limit:", compose)
        self.assertIn("healthcheck:", compose)
        self.assertIn("/alive", compose)
        self.assertIn("max-size:", compose)
        self.assertIn("max-file:", compose)
        self.assertIn("VW_SIGNUPS_ALLOWED:-false", compose)
        self.assertIn('EXTENDED_LOGGING: "true"', compose)
        self.assertIn('LOG_LEVEL: "warn"', compose)
        self.assertIn('TZ: "Asia/Shanghai"', compose)
        self.assertNotIn("infra-caddy", compose)
        self.assertNotIn("Caddyfile", compose)
        self.assertNotIn("18080", compose)
        self.assertNotIn("18443", compose)
        self.assertNotIn("0.0.0.0:18000", compose)

    def test_backup_script_template_matches_pull_infra_backups_contract(self):
        script = (INFRA_DIR / "backup-infra.sh.tmpl").read_text(encoding="utf-8")
        self.assertIn("date -u +%Y%m%d-%H%M%S", script)
        self.assertIn("sqlite3", script)
        self.assertIn(".backup", script)
        self.assertIn(f'CIPHER="{pib.DEFAULT_CIPHER}"', script)
        self.assertIn(f'PBKDF2_ITER="{pib.DEFAULT_PBKDF2_ITER}"', script)
        self.assertIn(f"KEEP_COUNT={pib.DEFAULT_KEEP}", script)
        self.assertIn("-pass env:BACKUP_PASSPHRASE", script)
        self.assertNotIn("-pass pass:", script)
        # Multi-DB SQLite hot backup for ntfy & GoatCounter
        self.assertIn("ntfy/lib/user.db", script)
        self.assertIn("ntfy/cache/cache.db", script)
        self.assertIn("goatcounter/data/goatcounter.sqlite3", script)
        self.assertIn("backup_sqlite_if_present", script)
        # Fallback to standalone .backup-passphrase file when .env lacks BACKUP_PASSPHRASE
        self.assertIn('.backup-passphrase', script)
        # Ensure bash syntax is valid
        res = subprocess.run(["bash", "-n", str(INFRA_DIR / "backup-infra.sh.tmpl")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_preset_ntfy_and_goatcounter_and_multi_stack_render(self):
        ntfy = rda.render_preset("ntfy")
        self.assertEqual(ntfy["domain"], "notify.example.com")
        self.assertEqual(ntfy["port"], 18081)
        self.assertEqual(ntfy["container_port"], 80)
        self.assertEqual(ntfy["nginx_filename"], "apps-notify.conf")
        self.assertEqual(ntfy["healthcheck_path"], "/v1/health")
        n_ng = ntfy["nginx_conf"]
        self.assertIn("map $http_upgrade $ntfy_connection_upgrade", n_ng)
        self.assertIn("proxy_set_header Upgrade $http_upgrade;", n_ng)
        self.assertIn("proxy_set_header Connection $ntfy_connection_upgrade;", n_ng)
        self.assertNotIn('Connection "upgrade"', n_ng)
        self.assertIn("proxy_buffering off;", n_ng)
        self.assertIn("proxy_request_buffering off;", n_ng)
        self.assertIn("proxy_read_timeout 3m;", n_ng)
        self.assertIn("client_max_body_size 15m;", n_ng)
        self.assertNotIn("alt-svc", n_ng.lower())
        n_comp = ntfy["compose_snippet"]
        self.assertIn("image: binwiederhier/ntfy:latest", n_comp)
        self.assertIn("container_name: infra-ntfy", n_comp)
        self.assertIn("init: true", n_comp)
        self.assertIn('127.0.0.1:18081:80', n_comp)
        self.assertIn('NTFY_AUTH_DEFAULT_ACCESS: "deny-all"', n_comp)
        self.assertIn('NTFY_ENABLE_SIGNUP: "false"', n_comp)
        self.assertIn('NTFY_ENABLE_LOGIN: "true"', n_comp)
        self.assertIn('NTFY_UPSTREAM_BASE_URL: "https://ntfy.sh"', n_comp)
        self.assertIn('NTFY_BEHIND_PROXY: "true"', n_comp)
        self.assertIn("wget -q -T 3 --tries=1 http://127.0.0.1:80/v1/health", n_comp)

        gc = rda.render_preset("goatcounter")
        self.assertEqual(gc["domain"], "stats.example.com")
        self.assertEqual(gc["port"], 18082)
        self.assertEqual(gc["container_port"], 8080)
        self.assertEqual(gc["nginx_filename"], "apps-stats.conf")
        self.assertEqual(gc["healthcheck_path"], "/status")
        g_ng = gc["nginx_conf"]
        self.assertIn("location = /count.js {", g_ng)
        self.assertIn("location = /count {", g_ng)
        self.assertIn('Cross-Origin-Resource-Policy "cross-origin"', g_ng)
        self.assertIn("proxy_pass http://127.0.0.1:18082;", g_ng)
        self.assertNotIn("alt-svc", g_ng.lower())
        g_comp = gc["compose_snippet"]
        self.assertIn("image: arp242/goatcounter:latest", g_comp)
        self.assertIn("container_name: infra-goatcounter", g_comp)
        self.assertIn('127.0.0.1:18082:8080', g_comp)
        self.assertIn("/opt/infra/goatcounter/data:/home/goatcounter/goatcounter-data", g_comp)
        self.assertIn("-automigrate", g_comp)
        self.assertIn('"-tls"', g_comp)
        self.assertIn('"http"', g_comp)
        self.assertNotIn('"none"', g_comp)
        self.assertIn("goatcounter.sqlite3", g_comp)
        self.assertIn("/status", g_comp)

        stack = rda.render_compose_stack(["vaultwarden", "ntfy", "goatcounter"])
        self.assertIn("infra-vaultwarden", stack)
        self.assertIn("infra-ntfy", stack)
        self.assertIn("infra-goatcounter", stack)

    def test_preset_vaultwarden_renders_complete_hardened_bundle(self):
        bundle = rda.render_preset("vaultwarden")
        self.assertEqual(bundle["name"], "vaultwarden")
        self.assertEqual(bundle["domain"], "vault.example.com")
        self.assertEqual(bundle["port"], 18000)
        self.assertEqual(bundle["nginx_filename"], "vault.conf")
        self.assertEqual(bundle["nginx_target_path"], "/etc/nginx/conf.d/vault.conf")

        ng = bundle["nginx_conf"]
        self.assertIn("listen 80;", ng)
        self.assertIn("root /var/www/vps-acme;", ng)
        self.assertIn("return 301 https://vault.example.com$request_uri;", ng)
        self.assertIn("listen 127.0.0.1:8443 ssl;", ng)
        self.assertIn("http2 on;", ng)
        self.assertIn("server_name vault.example.com;", ng)
        self.assertIn("/etc/letsencrypt/live/vault.example.com/fullchain.pem;", ng)
        self.assertIn("location ^~ /admin {\n        return 404;\n    }", ng)
        # P1-1: /notifications/hub/negotiate must be plain HTTP proxy (no Upgrade/Connection upgrade),
        # while WebSocket is strictly exact-matched to /notifications/hub
        self.assertIn("location = /notifications/hub/negotiate {", ng)
        neg_start = ng.index("location = /notifications/hub/negotiate {")
        neg_end = ng.index("}", neg_start)
        neg_block = ng[neg_start:neg_end]
        self.assertNotIn("Upgrade", neg_block)
        self.assertNotIn('Connection "upgrade"', neg_block)
        self.assertIn("location = /notifications/hub {", ng)
        ws_start = ng.index("location = /notifications/hub {")
        ws_end = ng.index("}", ws_start)
        ws_block = ng[ws_start:ws_end]
        self.assertIn("proxy_set_header Upgrade $http_upgrade;", ws_block)
        self.assertIn('proxy_set_header Connection "upgrade";', ws_block)
        self.assertIn("proxy_pass http://127.0.0.1:18000;", ng)
        # Security headers
        for hdr in (
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "X-Robots-Tag",
            "Cross-Origin-Resource-Policy",
            "Permissions-Policy",
        ):
            self.assertIn(hdr, ng)
        # Zero Alt-Svc / h3 / placeholders
        self.assertNotIn("alt-svc", ng.lower())
        self.assertNotIn("h3=", ng.lower())
        self.assertNotIn("{domain}", ng)

        # Stream SNI snippet
        self.assertIn("vault.example.com 127.0.0.1:8443;", bundle["stream_sni_snippet"])
        # Compose snippet
        comp = bundle["compose_snippet"]
        self.assertIn("container_name: infra-vaultwarden", comp)
        self.assertIn('127.0.0.1:18000:80', comp)
        self.assertIn("mem_limit: 256m", comp)
        self.assertIn("/alive", comp)
        self.assertNotIn("caddy", comp.lower())
        # Certbot command
        self.assertIn("certbot certonly --webroot -w /var/www/vps-acme -d vault.example.com", bundle["certbot_command"])
        self.assertTrue(bundle["nftables_checklist"])

    def test_custom_docker_app_cli_and_out_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "memos"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(INFRA_DIR / "render_docker_app.py"),
                    "--name", "memos",
                    "--domain", "notes.example.com",
                    "--port", "18020",
                    "--container-port", "5230",
                    "--image", "neosmemo/memos:stable",
                    "--mem-limit", "192m",
                    "--websocket-paths", "/ws,/api/stream",
                    "--block-paths", "/admin,/metrics",
                    "--client-max-body", "32m",
                    "--out-dir", str(out_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(proc.stdout)
            self.assertEqual(data["nginx_filename"], "apps-memos.conf")
            self.assertEqual(data["port"], 18020)
            self.assertEqual(data["container_port"], 5230)
            self.assertEqual(len(data["written_files"]), 4)
            self.assertTrue((out_dir / "apps-memos.conf").is_file())
            self.assertTrue((out_dir / "stream-sni-memos.snippet.conf").is_file())
            self.assertTrue((out_dir / "docker-compose.memos.snippet.yml").is_file())
            self.assertTrue((out_dir / "README-memos.txt").is_file())
            conf_text = (out_dir / "apps-memos.conf").read_text(encoding="utf-8")
            self.assertIn("location ^~ /metrics {\n        return 404;\n    }", conf_text)
            self.assertIn("location /api/stream {", conf_text)
            self.assertIn("proxy_pass http://127.0.0.1:18020;", conf_text)

    def test_validation_rejects_unsafe_inputs(self):
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="caddy", domain="c.example.com", port=18010)
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="example.com", port=18010)
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=8443)
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=18080)
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=18443)
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=9000)
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=18010, block_paths=["/admin; return 200;"])
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=18010, block_paths=["/"])
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=18010, webroot="/var/www/../etc")
        with self.assertRaises(ValueError):
            rda.render_docker_app(name="app1", domain="a.example.com", port=18010, image="bad image; rm -rf /")
        # P2-6: YAML injection prevention in volumes / extra_env & CLI --container-port 0 rejection
        with self.assertRaises(ValueError):
            rda.render_compose_snippet(
                name="app1", domain="a.example.com", port=18010, volumes=["/opt/infra/a:/data\n    privileged: true"]
            )
        with self.assertRaises(ValueError):
            rda.render_compose_snippet(
                name="app1", domain="a.example.com", port=18010, extra_env={"BAD\nKEY": "1"}
            )
        with self.assertRaises(ValueError):
            rda.render_compose_snippet(
                name="app1", domain="a.example.com", port=18010, extra_env={"GOOD": "val\ninjected: true"}
            )
        proc_zero = subprocess.run(
            [
                sys.executable, "-B", str(INFRA_DIR / "render_docker_app.py"),
                "--name", "app1", "--domain", "a.example.com", "--port", "18010", "--container-port", "0",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc_zero.returncode, 0)
        self.assertIn("容器内端口非法", proc_zero.stderr)


if __name__ == "__main__":
    unittest.main()
