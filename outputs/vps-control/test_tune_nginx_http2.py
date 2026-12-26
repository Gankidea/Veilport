"""Offline unit tests for idempotent Nginx 127.0.0.1:8443 HTTP/2 tuning tool."""
import ast
import json
import subprocess
import sys
import unittest
from pathlib import Path

WORK_DIR = Path(__file__).resolve().parents[2] / "work"
if str(WORK_DIR) not in sys.path:
    sys.path.insert(0, str(WORK_DIR))

import tune_nginx_http2 as tuner

SAMPLE_CONF = """limit_req_zone $binary_remote_addr zone=vps_login:1m rate=5r/m;
server {
    listen 80;
    server_name example.com;
    location / { return 301 https://example.com$request_uri; }
}
server {
    listen 127.0.0.1:8443 ssl;
    server_name example.com;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
"""

SAMPLE_CONF_WITH_STREAM = SAMPLE_CONF + """
stream {
    server {
        listen 443 fastopen=256 so_keepalive=30s:15s:4;
        ssl_preread on;
        proxy_pass $veilport_sni_backend;
    }
}
"""

FAKE_HOST = {
    "id": "primary-test",
    "host": "198.51.100.10",
    "port": 22,
    "user": "root",
    "identity": "/tmp/fake-key",
    "host_key_alias": "vps-ed25519-test",
}


class TestTuneNginxHttp2(unittest.TestCase):
    def test_embedded_remote_scripts_parse_cleanly(self):
        ast.parse(tuner.REMOTE_INSPECT_SCRIPT, filename="REMOTE_INSPECT_SCRIPT")
        ast.parse(tuner.REMOTE_APPLY_SCRIPT, filename="REMOTE_APPLY_SCRIPT")
        ast.parse(tuner.REMOTE_ROLLBACK_SCRIPT, filename="REMOTE_ROLLBACK_SCRIPT")

    def test_modern_nginx_inserts_http2_on_and_is_idempotent(self):
        res1 = tuner.transform_nginx_http2_config(SAMPLE_CONF_WITH_STREAM, nginx_version=(1, 26, 3))
        self.assertTrue(res1["changed"])
        self.assertEqual(res1["syntax"], "http2_directive")
        self.assertIn("    listen 127.0.0.1:8443 ssl;\n    http2 on;\n", res1["updated_text"])
        # Stream 443 block remains completely untouched
        self.assertIn("listen 443 fastopen=256 so_keepalive=30s:15s:4;", res1["updated_text"])
        self.assertEqual(res1["updated_text"].count("http2 on;"), 1)

        # Second run is strictly idempotent
        res2 = tuner.transform_nginx_http2_config(res1["updated_text"], nginx_version=(1, 26, 3))
        self.assertFalse(res2["changed"])
        self.assertEqual(res2["updated_text"], res1["updated_text"])
        self.assertEqual(res2["diff"], "")

    def test_deprecated_listen_ssl_http2_normalized_on_modern_nginx(self):
        legacy_conf = SAMPLE_CONF.replace("listen 127.0.0.1:8443 ssl;", "listen 127.0.0.1:8443 ssl http2;")
        res = tuner.transform_nginx_http2_config(legacy_conf, nginx_version=(1, 26, 0))
        self.assertTrue(res["changed"])
        self.assertNotIn("ssl http2;", res["updated_text"])
        self.assertIn("    listen 127.0.0.1:8443 ssl;\n    http2 on;\n", res["updated_text"])

    def test_older_nginx_uses_listen_http2_param(self):
        res = tuner.transform_nginx_http2_config(SAMPLE_CONF, nginx_version=(1, 24, 0))
        self.assertTrue(res["changed"])
        self.assertEqual(res["syntax"], "listen_http2_param")
        self.assertIn("listen 127.0.0.1:8443 ssl http2;", res["updated_text"])
        self.assertNotIn("http2 on;", res["updated_text"])
        # Idempotent on legacy nginx too
        res2 = tuner.transform_nginx_http2_config(res["updated_text"], nginx_version=(1, 24, 0))
        self.assertFalse(res2["changed"])

    def test_dry_run_makes_single_read_only_ssh_call(self):
        calls = []

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            calls.append((cmd, stdin_text))
            return subprocess.CompletedProcess(
                [], 0,
                json.dumps({
                    "nginx_version_raw": "nginx version: nginx/1.26.3",
                    "config_path": "/etc/nginx/conf.d/vps-site.conf",
                    "config_text": SAMPLE_CONF,
                }),
                "",
            )

        res = tuner.run_tune_http2(FAKE_HOST, mode="dry-run", ssh_runner=fake_ssh)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "dry-run")
        self.assertTrue(res["changed"])
        self.assertEqual(len(calls), 1)
        self.assertIn("+    http2 on;", res["diff"])

    def test_apply_handles_nginx_test_failure_with_automatic_rollback(self):
        calls = []

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            calls.append(cmd)
            if len(calls) == 1:
                return subprocess.CompletedProcess(
                    [], 0,
                    json.dumps({
                        "nginx_version_raw": "nginx version: nginx/1.26.3",
                        "config_path": "/etc/nginx/conf.d/vps-site.conf",
                        "config_text": SAMPLE_CONF,
                    }),
                    "",
                )
            # Simulate remote apply script failing nginx -t and reporting rolled_back=True
            return subprocess.CompletedProcess(
                [], 2,
                json.dumps({
                    "ok": False,
                    "applied": False,
                    "rolled_back": True,
                    "backup_path": "/root/vps-nginx-http2-20261220-100000.conf",
                    "error": "nginx -t 校验失败，已自动回滚原配置",
                }),
                "",
            )

        res = tuner.run_tune_http2(FAKE_HOST, mode="apply", ssh_runner=fake_ssh)
        self.assertFalse(res["ok"])
        self.assertTrue(res["rolled_back"])
        self.assertEqual(len(calls), 2)

    def test_rollback_mode_validates_backup_path_and_restores(self):
        with self.assertRaises(ValueError):
            tuner.run_tune_http2(FAKE_HOST, mode="rollback", backup_path=None)

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            self.assertIn("/root/vps-nginx-http2-20261220-100000.conf", cmd)
            return subprocess.CompletedProcess(
                [], 0,
                json.dumps({
                    "ok": True,
                    "rolled_back": True,
                    "restored_from": "/root/vps-nginx-http2-20261220-100000.conf",
                    "config_path": "/etc/nginx/conf.d/vps-site.conf",
                }),
                "",
            )

        res = tuner.run_tune_http2(
            FAKE_HOST,
            mode="rollback",
            backup_path="/root/vps-nginx-http2-20261220-100000.conf",
            ssh_runner=fake_ssh,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["rolled_back"])

    def test_p0_1_rejects_shell_metacharacters_and_quotes_ssh_args(self):
        for bad_conf in ("/etc/nginx/vps-site.conf; id", "/etc/nginx/a b.conf", "/etc/nginx/../etc/shadow", "relative.conf"):
            with self.assertRaises(ValueError):
                tuner.run_tune_http2(FAKE_HOST, mode="dry-run", conf_path=bad_conf)
        for bad_domain in ("example.com; id", "$(whoami).example.com", "bad domain.com", ""):
            with self.assertRaises(ValueError):
                tuner.run_tune_http2(FAKE_HOST, mode="dry-run", domain=bad_domain)
        for bad_bak in (
            "/root/vps-nginx-http2-../../etc/passwd",
            "/root/vps-nginx-http2-20261220-000000.conf; id",
            "/tmp/vps-nginx-http2-20261220-000000.conf",
        ):
            with self.assertRaises(ValueError):
                tuner.run_tune_http2(FAKE_HOST, mode="rollback", backup_path=bad_bak)

    def test_p0_2_remote_rollback_script_blocks_path_traversal_and_symlinks(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            target_conf = td / "vps-site.conf"
            target_conf.write_text("ORIGINAL_CONTENT\n", encoding="utf-8")

            # 1) Direct traversal strings rejected without touching target_conf
            for evil_backup in (
                "/root/vps-nginx-http2-../../etc/passwd",
                "/root/vps-nginx-http2-20261220-000000.conf/../../x",
                "/root/not-matching.conf",
            ):
                proc = subprocess.run(
                    [sys.executable, "-B", "-", str(target_conf), evil_backup],
                    input=tuner.REMOTE_ROLLBACK_SCRIPT,
                    text=True,
                    capture_output=True,
                    timeout=10,
                )
                self.assertNotEqual(proc.returncode, 0, evil_backup)
                self.assertEqual(target_conf.read_text(encoding="utf-8"), "ORIGINAL_CONTENT\n")

            # 2) Symlinked backup inside isolated fake /root is strictly rejected
            fake_root = td / "fake_root"
            fake_root.mkdir()
            secret = td / "secret.txt"
            secret.write_text("SECRET_DO_NOT_COPY\n", encoding="utf-8")
            sym_backup = fake_root / "vps-nginx-http2-20261220-000000.conf"
            sym_backup.symlink_to(secret)
            adapted_script = tuner.REMOTE_ROLLBACK_SCRIPT.replace('pathlib.Path("/root")', f'pathlib.Path({str(fake_root)!r})')
            proc = subprocess.run(
                [sys.executable, "-B", "-", str(target_conf), str(sym_backup)],
                input=adapted_script,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(target_conf.read_text(encoding="utf-8"), "ORIGINAL_CONTENT\n")

    def test_p1_1_handles_leading_comments_commented_blocks_and_inline_comments(self):
        commented_conf = """# Managed by vps-control
# Example old block with braces:
# server {
#     listen 127.0.0.1:8443 ssl;
# }
limit_req_zone $binary_remote_addr zone=vps_login:1m rate=5r/m; # login limit
# HTTP redirect server
server # inline comment before brace
{
    listen 80;
    server_name example.com;
    location / { return 301 https://example.com$request_uri; }
}
# Primary loopback HTTPS server
server {
    listen 127.0.0.1:8443 ssl; # loopback TLS
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
# Stream 443 router must stay untouched
stream {
    server {
        listen 443 fastopen=256 so_keepalive=30s:15s:4;
        ssl_preread on;
        proxy_pass $veilport_sni_backend;
    }
}
"""
        res = tuner.transform_nginx_http2_config(commented_conf, nginx_version=(1, 26, 3))
        self.assertTrue(res["changed"])
        self.assertIn("    listen 127.0.0.1:8443 ssl; # loopback TLS\n    http2 on;\n", res["updated_text"])
        self.assertEqual(res["updated_text"].count("http2 on;"), 1)
        self.assertIn("listen 443 fastopen=256 so_keepalive=30s:15s:4;", res["updated_text"])

    def test_remote_apply_retries_alpn_after_async_nginx_reload(self):
        import base64
        import hashlib
        import tempfile

        harness = r'''
import contextlib, socket, ssl, subprocess, time
_alpn_seq = iter(ALPN_SEQ)
time.sleep = lambda _s: None
_real_run = subprocess.run
def _fake_run(cmd, **kw):
    if cmd[:2] in (["nginx", "-t"], ["systemctl", "reload"]):
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return _real_run(cmd, **kw)
subprocess.run = _fake_run

class _FakeSSLSock:
    def __init__(self, proto):
        self._proto = proto
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def selected_alpn_protocol(self): return self._proto
    def version(self): return "TLSv1.3"

class _FakeCtx:
    def set_alpn_protocols(self, protos): self.protos = protos
    def wrap_socket(self, sock, server_hostname=None):
        return _FakeSSLSock(next(_alpn_seq, "http/1.1"))

ssl.create_default_context = lambda: _FakeCtx()
socket.create_connection = lambda addr, timeout=8: contextlib.nullcontext()
'''
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            conf = td / "vps-site.conf"
            fake_root = td / "root"
            fake_root.mkdir()
            conf.write_text(SAMPLE_CONF, encoding="utf-8")
            old_sha = hashlib.sha256(SAMPLE_CONF.encode("utf-8")).hexdigest()
            updated = tuner.transform_nginx_http2_config(SAMPLE_CONF, nginx_version=(1, 26, 3))["updated_text"]
            new_b64 = base64.b64encode(updated.encode("utf-8")).decode("ascii")

            def run_apply_with_seq(seq):
                script = (
                    f"ALPN_SEQ = {seq!r}\n"
                    + harness
                    + f"\nNEW_B64 = {new_b64!r}\n"
                    + tuner.REMOTE_APPLY_SCRIPT
                    .replace('pathlib.Path("/root")', f'pathlib.Path({str(fake_root)!r})')
                    .replace("new_bytes = base64.b64decode(sys.stdin.read().strip())", "new_bytes = base64.b64decode(NEW_B64)")
                )
                return subprocess.run(
                    [sys.executable, "-B", "-", str(conf), "example.com", old_sha],
                    input=script,
                    text=True,
                    capture_output=True,
                    timeout=10,
                )

            # Case 1: First probe hits old worker (http/1.1), next two hit new worker (h2) -> succeeds
            p_ok = run_apply_with_seq(["http/1.1", "h2", "h2"])
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            out_ok = json.loads(p_ok.stdout)
            self.assertTrue(out_ok["ok"] and out_ok["applied"] and out_ok["alpn"] == "h2")
            self.assertEqual(out_ok["alpn_confirmations"], 2)
            self.assertIn("http2 on;", conf.read_text(encoding="utf-8"))

            # Case 2: Reset config and simulate persistent http/1.1 -> auto-rolls back cleanly
            conf.write_text(SAMPLE_CONF, encoding="utf-8")
            for f in fake_root.iterdir():
                f.unlink()
            p_fail = run_apply_with_seq(["http/1.1"] * 12)
            self.assertEqual(p_fail.returncode, 2)
            out_fail = json.loads(p_fail.stdout)
            self.assertFalse(out_fail["ok"])
            self.assertTrue(out_fail["rolled_back"])
            self.assertEqual(conf.read_text(encoding="utf-8"), SAMPLE_CONF)

    def test_remote_apply_verifies_vault_alive_and_rolls_back_on_vault_failure(self):
        import base64
        import hashlib
        import tempfile

        self.assertIsNone(tuner.resolve_vault_domain("example.com"))
        self.assertEqual(tuner.resolve_vault_domain("example.com", "vault.example.com"), "vault.example.com")
        self.assertIsNone(tuner.resolve_vault_domain("example.com", "vault.example.com", skip_vault_check=True))
        with self.assertRaises(ValueError):
            tuner.resolve_vault_domain("example.com", "vault.example.com; id")

        harness = r'''
import contextlib, http.client, socket, ssl, subprocess, time
time.sleep = lambda _s: None
_real_run = subprocess.run
def _fake_run(cmd, **kw):
    if cmd[:2] in (["nginx", "-t"], ["systemctl", "reload"]):
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return _real_run(cmd, **kw)
subprocess.run = _fake_run

class _FakeSSLSock:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def selected_alpn_protocol(self): return "h2"
    def version(self): return "TLSv1.3"

class _FakeCtx:
    def set_alpn_protocols(self, protos): pass
    def wrap_socket(self, sock, server_hostname=None): return _FakeSSLSock()

class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body
    def read(self, n=-1): return self._body

class _FakeHTTPSConn:
    def __init__(self, host, timeout=6):
        self.host = host
    def request(self, method, path, headers=None):
        self.path = path
    def getresponse(self):
        return _FakeResp(VAULT_STATUS, VAULT_BODY)
    def close(self): pass

ssl.create_default_context = lambda: _FakeCtx()
socket.create_connection = lambda addr, timeout=8: contextlib.nullcontext()
http.client.HTTPSConnection = _FakeHTTPSConn
'''
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            conf = td / "vps-site.conf"
            fake_root = td / "root"
            fake_root.mkdir()
            conf.write_text(SAMPLE_CONF, encoding="utf-8")
            old_sha = hashlib.sha256(SAMPLE_CONF.encode("utf-8")).hexdigest()
            updated = tuner.transform_nginx_http2_config(SAMPLE_CONF, nginx_version=(1, 26, 3))["updated_text"]
            new_b64 = base64.b64encode(updated.encode("utf-8")).decode("ascii")

            def run_with_vault(status_code, body_bytes):
                script = (
                    f"VAULT_STATUS = {status_code!r}\nVAULT_BODY = {body_bytes!r}\n"
                    + harness
                    + f"\nNEW_B64 = {new_b64!r}\n"
                    + tuner.REMOTE_APPLY_SCRIPT
                    .replace('pathlib.Path("/root")', f'pathlib.Path({str(fake_root)!r})')
                    .replace("new_bytes = base64.b64decode(sys.stdin.read().strip())", "new_bytes = base64.b64decode(NEW_B64)")
                )
                return subprocess.run(
                    [sys.executable, "-B", "-", str(conf), "example.com", old_sha, "vault.example.com"],
                    input=script,
                    text=True,
                    capture_output=True,
                    timeout=10,
                )

            p_ok = run_with_vault(200, b'"2026-12-21T11:26:19Z"')
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            out_ok = json.loads(p_ok.stdout)
            self.assertTrue(out_ok["vault_verified"])
            self.assertEqual(out_ok["vault_domain"], "vault.example.com")

            conf.write_text(SAMPLE_CONF, encoding="utf-8")
            for f in fake_root.iterdir():
                f.unlink()
            p_bad = run_with_vault(502, b"bad gateway")
            self.assertEqual(p_bad.returncode, 2)
            out_bad = json.loads(p_bad.stdout)
            self.assertFalse(out_bad["ok"])
            self.assertTrue(out_bad["rolled_back"])
            self.assertEqual(conf.read_text(encoding="utf-8"), SAMPLE_CONF)


if __name__ == "__main__":
    unittest.main()
