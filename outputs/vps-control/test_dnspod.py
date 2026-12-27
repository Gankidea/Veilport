import errno
import hashlib
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vps-backup"))
import app
import dnspod
import restore_service


class DnspodUnitTests(unittest.TestCase):
    def test_tc3_signature_and_headers_format(self):
        h1, p1 = dnspod.build_tc3_headers(
            "AKIDexample123456",
            "SecretKeyExample",
            "DescribeRecordList",
            {"Domain": "example.com", "Limit": 100},
            timestamp=1700000000,
        )
        h2, p2 = dnspod.build_tc3_headers(
            "AKIDexample123456",
            "SecretKeyExample",
            "DescribeRecordList",
            {"Domain": "example.com", "Limit": 100},
            timestamp=1700000000,
        )
        self.assertEqual(h1["Authorization"], h2["Authorization"])
        self.assertEqual(p1, b'{"Domain":"example.com","Limit":100}')
        self.assertTrue(h1["Authorization"].startswith("TC3-HMAC-SHA256 Credential=AKIDexample123456/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="))
        self.assertEqual(h1["X-TC-Action"], "DescribeRecordList")
        self.assertEqual(h1["X-TC-Version"], "2021-03-23")

    def test_local_config_store_permissions_masking_and_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            self.assertFalse(dnspod.status(data_dir)["configured"])
            st = dnspod.save_config(data_dir, "AKID1234567890ABCD", "VerySecretKey999", domain="EXAMPLE.COM")
            self.assertTrue(st["configured"])
            self.assertEqual(st["secret_id_masked"], "AKID****ABCD")
            self.assertEqual(st["domain"], "example.com")
            self.assertNotIn("secret_key", json.dumps(st))
            cfg_file = data_dir / "dnspod.json"
            self.assertEqual(os.stat(cfg_file).st_mode & 0o777, 0o600)
            cleared = dnspod.clear_config(data_dir)
            self.assertFalse(cleared["configured"])
            self.assertFalse(cfg_file.exists())

    def test_switch_a_records_modify_idempotent_verify_and_rollback(self):
        # State backed by simulated authoritative store
        store = [
            {"RecordId": 101, "Name": "@", "Type": "A", "Value": "192.0.2.18", "Line": "默认", "LineId": "0", "TTL": 600, "Status": "ENABLE"},
            {"RecordId": 102, "Name": "node", "Type": "A", "Value": "192.0.2.18", "Line": "默认", "LineId": "0", "TTL": 600, "Status": "ENABLE"},
        ]
        calls = []

        def fake_tc3(sid, skey, action, params, endpoint=dnspod.DEFAULT_ENDPOINT, timeout=15):
            calls.append((action, params))
            if action == "DescribeRecordList":
                return {"RecordList": [dict(r) for r in store]}
            if action == "ModifyRecord":
                for r in store:
                    if r["RecordId"] == params["RecordId"]:
                        r["Value"] = params["Value"]
                        return {"RecordId": r["RecordId"]}
                raise dnspod.DnspodError("InvalidParameter", "not found")
            if action == "CreateRecord":
                new_id = 200 + len(store)
                store.append({
                    "RecordId": new_id,
                    "Name": params["SubDomain"],
                    "Type": "A",
                    "Value": params["Value"],
                    "Line": params["RecordLine"],
                    "LineId": "0",
                    "TTL": params["TTL"],
                    "Status": "ENABLE",
                })
                return {"RecordId": new_id}
            raise AssertionError(action)

        with patch.object(dnspod, "tc3_request", side_effect=fake_tc3):
            res = dnspod.switch_a_records("sid", "skey", "192.0.2.19", domain="example.com")
        self.assertEqual(len(res["changed"]), 2)
        self.assertEqual(res["previous"], {"example.com": "192.0.2.18", "node.example.com": "192.0.2.18"})
        self.assertEqual([r["Value"] for r in store], ["192.0.2.19", "192.0.2.19"])

        # Re-running when already pointing to target IP should be idempotent (0 ModifyRecord calls)
        calls.clear()
        with patch.object(dnspod, "tc3_request", side_effect=fake_tc3):
            res2 = dnspod.switch_a_records("sid", "skey", "192.0.2.19", domain="example.com")
        self.assertEqual(res2["changed"], [])
        self.assertTrue(all(a == "DescribeRecordList" for a, _ in calls))

        # Rollback when 2nd ModifyRecord fails
        def fail_second(sid, skey, action, params, endpoint=dnspod.DEFAULT_ENDPOINT, timeout=15):
            if action == "ModifyRecord" and params["SubDomain"] == "node" and params["Value"] == "192.0.2.55":
                raise dnspod.DnspodError("InternalError", "simulated failure")
            return fake_tc3(sid, skey, action, params, endpoint=endpoint, timeout=timeout)

        with patch.object(dnspod, "tc3_request", side_effect=fail_second):
            with self.assertRaises(dnspod.DnspodError):
                dnspod.switch_a_records("sid", "skey", "192.0.2.55", domain="example.com")
        # Both records must still be rolled back to 192.0.2.19
        self.assertEqual([r["Value"] for r in store], ["192.0.2.19", "192.0.2.19"])

    def test_switch_a_records_blocks_aaaa_and_multiple_a_records(self):
        with patch.object(dnspod, "tc3_request", return_value={"RecordList": [
            {"RecordId": 1, "Name": "@", "Type": "A", "Value": "192.0.2.18", "Status": "ENABLE"},
            {"RecordId": 2, "Name": "@", "Type": "AAAA", "Value": "2001:db8::1", "Status": "ENABLE"},
            {"RecordId": 3, "Name": "node", "Type": "A", "Value": "192.0.2.18", "Status": "ENABLE"},
        ]}):
            with self.assertRaisesRegex(dnspod.DnspodError, "AAAA"):
                dnspod.switch_a_records("sid", "skey", "192.0.2.19", domain="example.com")

        with patch.object(dnspod, "tc3_request", return_value={"RecordList": [
            {"RecordId": 1, "Name": "@", "Type": "A", "Value": "192.0.2.18", "Status": "ENABLE"},
            {"RecordId": 2, "Name": "node", "Type": "A", "Value": "192.0.2.18", "Status": "ENABLE"},
            {"RecordId": 3, "Name": "node", "Type": "A", "Value": "192.0.2.10", "Status": "ENABLE"},
        ]}):
            with self.assertRaisesRegex(dnspod.DnspodError, "2 条启用的 A 记录"):
                dnspod.switch_a_records("sid", "skey", "192.0.2.19", domain="example.com")

    def test_app_manage_dnspod_rejects_hosted_and_validates_save(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)):
            with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
                with self.assertRaisesRegex(ValueError, "仅允许在管理电脑"):
                    app.manage_dnspod({"op": "status"})

            with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}), \
                    patch.object(dnspod, "list_records", return_value={"domain": "example.com", "records": []}):
                saved = app.manage_dnspod({
                    "op": "save",
                    "secret_id": "AKID1234567890XYZ",
                    "secret_key": "TestSecretKey",
                    "domain": "example.com",
                })
            self.assertTrue(saved["status"]["configured"])
            self.assertEqual(saved["status"]["secret_id_masked"], "AKID****0XYZ")

    def test_confirm_website_cutover_auto_switches_dnspod_before_doh_propagates(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            dnspod.save_config(Path(tmp), "AKID1234567890XYZ", "TestSecretKey", domain="example.com")
            source = {"id": "phx", "host": "192.0.2.18", "port": 2222, "user": "root", "identity": "/tmp/p", "host_key_alias": "phx-pin"}
            target = {"id": "dg", "host": "192.0.2.19", "port": 22, "user": "root", "identity": "/tmp/d", "host_key_alias": "dg-pin"}
            app.save_hosts({"hosts": [source, target]})
            path = app.migration_path(source, target)
            app.remote.atomic(path, {
                "source_id": "phx", "target_id": "dg",
                "binding": {"phx": ["192.0.2.18", 2222, "phx-pin"], "dg": ["192.0.2.19", 22, "dg-pin"]},
                "state": "awaiting_confirmation", "phase": "confirm_cutover", "steps": ["隔离通过"],
            })

            events = []
            def fake_https(addr):
                events.append(("https", addr))
                return True

            def fake_switch(sid, skey, target_ip, domain="example.com", endpoint=dnspod.DEFAULT_ENDPOINT):
                events.append(("dnspod_switch", target_ip, domain))
                return {
                    "domain": domain,
                    "target_ip": target_ip,
                    "changed": [
                        {"fqdn": "example.com", "from": "192.0.2.18", "to": target_ip, "action": "modified"},
                        {"fqdn": "node.example.com", "from": "192.0.2.18", "to": target_ip, "action": "modified"},
                    ],
                    "previous": {"example.com": "192.0.2.18", "node.example.com": "192.0.2.18"},
                    "records": [
                        {"subdomain": "@", "fqdn": "example.com", "addresses": [target_ip], "a": [], "aaaa": []},
                        {"subdomain": "node", "fqdn": "node.example.com", "addresses": [target_ip], "a": [], "aaaa": []},
                    ],
                }

            auth_list = {
                "domain": "example.com",
                "records": [
                    {"subdomain": "@", "fqdn": "example.com", "addresses": ["192.0.2.19"], "a": [], "aaaa": []},
                    {"subdomain": "node", "fqdn": "node.example.com", "addresses": ["192.0.2.19"], "a": [], "aaaa": []},
                ],
            }

            with patch.object(app, "target_website_https", side_effect=fake_https), \
                    patch.object(app, "ssh_run", return_value={"services_active": True}), \
                    patch.object(dnspod, "switch_a_records", side_effect=fake_switch), \
                    patch.object(dnspod, "list_records", return_value=auth_list), \
                    patch.object(app, "public_addresses", return_value={"192.0.2.18"}), \
                    patch.object(app.subprocess, "run", return_value=Mock(returncode=0, stdout="enabled\n", stderr="")):
                done = app.confirm_website_cutover(source, target)

            # Target health check must run BEFORE modifying DNSPod records
            self.assertEqual(events[0], ("https", "192.0.2.19"))
            self.assertEqual(events[1], ("dnspod_switch", "192.0.2.19", "example.com"))
            self.assertEqual(done["state"], "completed")
            self.assertTrue(done["dns_auto_switched"])
            self.assertTrue(done["dns"]["authoritative_ready"])
            self.assertFalse(done["dns"]["dns_ready"])
            self.assertFalse(done["handover"]["ok"])
            self.assertEqual(done["dns"]["records"][0]["addresses"], [source["host"]])
            with patch.object(app, "ssh_run", return_value={"presence": "installed", "services_active": True}), \
                    patch.object(dnspod, "list_records", return_value=auth_list), \
                    patch.object(app, "public_addresses", return_value={target["host"]}), \
                    patch.object(app, "target_website_https", return_value=True), \
                    patch.object(app, "handover_after_cutover", return_value={"ok": True}) as handover, \
                    patch.object(dnspod, "switch_a_records") as write_dns:
                self.assertEqual(app.enrollment_sites()["pending_handover"], {"source_id": "phx", "target_id": "dg"})
                self.assertTrue(app.confirm_website_cutover(source, target)["handover"]["ok"])
                handover.assert_called_once()
                write_dns.assert_not_called()
            self.assertTrue(done["certbot_enabled"])
            self.assertTrue(any("DNSPod API" in s for s in done["steps"]))

    def test_enrollment_sites_prioritizes_active_dns_site_when_multiple_installed(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            phx = {"id": "phx", "name": "西雅图", "host": "192.0.2.18", "port": 2222, "user": "root", "identity": "/tmp/p", "host_key_alias": "phx-pin"}
            dg = {"id": "dg", "name": "洛杉矶", "host": "192.0.2.19", "port": 22, "user": "root", "identity": "/tmp/d", "host_key_alias": "dg-pin"}
            app.save_hosts({"hosts": [phx, dg]})

            def fake_presence(_host, _req):
                return {"presence": "installed"}

            # 1. Local DNSPod authoritative record points to dg -> dg placed first
            dnspod.save_config(Path(tmp), "AKID1234567890XYZ", "TestSecretKey", domain="example.com")
            with patch.object(app, "ssh_run", side_effect=fake_presence), \
                    patch.object(dnspod, "list_records", return_value={"domain": "example.com", "records": [{"subdomain": "@", "fqdn": "example.com", "addresses": ["192.0.2.19"], "a": [], "aaaa": []}]}):
                res = app.enrollment_sites()
            self.assertEqual(res, {"role": "add", "sites": ["dg", "phx"]})

            # 2. Without DNSPod config, site.json provides domain for DoH public_addresses -> dg placed first
            dnspod.clear_config(Path(tmp))
            app.runtime_env.save_site_config(Path(tmp), domain="example.com")
            with patch.object(app, "ssh_run", side_effect=fake_presence), \
                    patch.object(app, "public_addresses", return_value={"192.0.2.19"}):
                res = app.enrollment_sites()
            self.assertEqual(res, {"role": "add", "sites": ["dg", "phx"]})

            # 3. If both DNS lookups fail, fallback to latest completed migration target -> dg placed first
            app.remote.atomic(app.migration_path(phx, dg), {
                "source_id": "phx", "target_id": "dg", "state": "completed", "cutover_at": 1700000100,
            })
            with patch.object(app, "ssh_run", side_effect=fake_presence), \
                    patch.object(app, "public_addresses", side_effect=OSError("offline")):
                res = app.enrollment_sites()
            self.assertEqual(res, {"role": "add", "sites": ["dg", "phx"]})

    def test_handover_after_cutover_cleans_target_demotes_source_and_transfers_grants(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)):
            phx = {"id": "phx", "name": "西雅图", "host": "192.0.2.18", "port": 2222, "user": "root", "identity": "/tmp/p", "host_key_alias": "phx-pin"}
            dg = {
                "id": "dg", "name": "洛杉矶", "host": "192.0.2.19", "port": 22, "user": "root",
                "identity": "/tmp/d", "host_key_alias": "dg-pin",
                "web_access": {"panel_id": "phx", "target_id": "dg", "public_key": "ssh-ed25519 AAAA_OLD old", "state": "authorized", "expires_at": None},
            }
            third = {
                "id": "jp", "name": "东京", "host": "198.51.100.77", "port": 22, "user": "root",
                "identity": "/tmp/j", "host_key_alias": "jp-pin",
                "web_access": {"panel_id": "phx", "target_id": "jp", "public_key": "ssh-ed25519 AAAA_JP old", "state": "authorized", "expires_at": None},
            }
            app.save_hosts({"hosts": [phx, dg, third]})
            stale_mig = app.migration_path(dg, phx)
            stale_archive = Path(tmp) / "offsite-backup-20261201-010203-aaaaaaaa.tar.gz.enc"
            stale_archive.write_bytes(b"old archive")
            app.remote.atomic(stale_mig, {"source_id": "dg", "target_id": "phx", "state": "completed",
                              "handover": {"ok": True}, "archive": str(stale_archive),
                              "archive_sha256": hashlib.sha256(stale_archive.read_bytes()).hexdigest()})

            ssh_run_calls = []
            def fake_ssh_run(host, req):
                ssh_run_calls.append((host["id"], req.get("action"), req.get("endpoint")))
                act = req.get("action")
                if act == "status":
                    return {"installed": True, "active": True, "node": {"name": host["name"], "port": 443, "sni": "www.microsoft.com"}}
                if act == "configure":
                    return {"active": True, "node": {"endpoint": req["endpoint"]}}
                if act == "website_presence":
                    return {"presence": "absent"}
                raise AssertionError(req)

            def fake_sub_run(cmd, input=None, **kw):
                joined = " ".join(cmd)
                if "192.0.2.19" in joined and input and "staged-website" in input:
                    return Mock(returncode=0, stdout=json.dumps({"removed_count": 3, "kept_panel_backups": ["vps-panel-update-last"]}) + "\n", stderr="")
                if "192.0.2.18" in joined and input and "removed_backups" in input:
                    return Mock(returncode=0, stdout=json.dumps({"cleaned": True, "removed_backups": 5}) + "\n", stderr="")
                return Mock(returncode=0, stdout="{}\n", stderr="")

            grant_calls = []
            removed_keys = []
            import web_access
            def fake_grant(panel, tgt, replace_old_panel=False):
                grant_calls.append((panel["id"], tgt["id"], replace_old_panel))
                return {"authorized": True, "expires_at": None}

            with patch.object(app, "ssh_run", side_effect=fake_ssh_run), \
                    patch.object(app.subprocess, "run", side_effect=fake_sub_run), \
                    patch.object(web_access, "grant", side_effect=fake_grant), \
                    patch.object(web_access, "remove_authorized_key_from_target", side_effect=lambda t, k: removed_keys.append((t["id"], k)) or {"removed": True}):
                handover = app.handover_after_cutover(phx, dg)

            self.assertTrue(handover["ok"], handover)
            self.assertNotIn("restock", handover)
            self.assertEqual(removed_keys, [("dg", "ssh-ed25519 AAAA_OLD old")])
            self.assertNotIn("web_access", app.host_by_id("dg"))
            self.assertIn(("phx", "configure", "192.0.2.18"), ssh_run_calls)
            self.assertEqual(handover["source_demotion"]["website_presence"], "absent")
            self.assertEqual(grant_calls, [("dg", "phx", True), ("dg", "jp", True)])
            self.assertFalse(stale_mig.exists(), "stale completed migration from target must be cleared for future round-trip")
            self.assertFalse(stale_archive.exists())

    def test_remote_configure_and_restore_do_not_shadow_endpoint_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            state_path.write_text(json.dumps({
                "version": 1, "name": "node", "endpoint": "node.example.com", "port": 443,
                "sni": "www.microsoft.com", "private_key": "K", "public_key": "P", "short_id": "abcd1234",
                "users": [],
            }))
            with patch.object(app.remote.os, "geteuid", return_value=0), \
                    patch.object(app.remote, "STATE", state_path), \
                    patch.object(app.remote, "check_tls"), \
                    patch.object(app.remote, "apply", side_effect=lambda s: {"active": True, "node": s}):
                res = app.remote.run({
                    "action": "configure",
                    "name": "node",
                    "endpoint": "192.0.2.18",
                    "port": 443,
                    "sni": "www.microsoft.com",
                })
            self.assertTrue(res["active"])
            self.assertEqual(res["node"]["endpoint"], "192.0.2.18")

    def test_packagers_include_dnspod_and_rehearsal_dedups_stream_module(self):
        import release_manifest
        project_root = Path(__file__).resolve().parents[2]
        self.assertIn("dnspod.py", release_manifest.panel_runtime_files())
        for rel in (
            "outputs/vps-backup/rehearse_restore.py",
            "work/bootstrap_website.py",
            "work/update_panel.py",
        ):
            src = (project_root / rel).read_text(encoding="utf-8")
            self.assertIn("release_manifest.panel_runtime_files", src, f"{rel} not using release_manifest")
        restore_src = (project_root / "outputs/vps-backup/restore_service.py").read_text(encoding="utf-8")
        self.assertIn("modules.glob('*stream*.conf')", restore_src)

    def test_enrollment_sites_retries_transient_ssh_error_once(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)):
            dg = {"id": "dg", "name": "洛杉矶", "host": "192.0.2.19", "port": 22, "user": "root", "identity": "/tmp/d", "host_key_alias": "dg-pin"}
            app.save_hosts({"hosts": [dg]})
            attempts = {"n": 0}

            def flaky_ssh(_host, _req):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise RuntimeError("transient connection reset")
                return {"presence": "installed"}

            with patch.object(app, "ssh_run", side_effect=flaky_ssh), patch.object(app.time, "sleep"):
                res = app.enrollment_sites()
            self.assertEqual(attempts["n"], 2)
            self.assertEqual(res, {"role": "add", "sites": ["dg"]})

    def test_start_website_migration_ignores_prior_completed_report(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            phx = {"id": "phx", "name": "西雅图", "host": "192.0.2.18", "port": 2222, "user": "root", "identity": "/tmp/p", "host_key_alias": "phx-pin"}
            dg = {"id": "dg", "name": "洛杉矶", "host": "192.0.2.19", "port": 22, "user": "root", "identity": "/tmp/d", "host_key_alias": "dg-pin"}
            app.save_hosts({"hosts": [phx, dg]})
            app.runtime_env.save_site_config(Path(tmp), domain="example.com")
            path = app.migration_path(dg, phx)
            app.remote.atomic(path, {
                "source_id": "dg", "target_id": "phx",
                "binding": {"dg": ["192.0.2.19", 22, "dg-pin"], "phx": ["192.0.2.18", 2222, "phx-pin"]},
                "state": "completed", "handover": {"ok": True}, "steps": ["old"],
            })

            with patch.object(app, "ssh_run", side_effect=[{"ok": True}, {"presence": "absent"}, {}]), \
                    patch.object(app, "verified_offsite_backup", side_effect=RuntimeError("stop-at-fresh-backup")) as mock_bkp:
                started = app.start_website_migration(dg, phx)
                deadline = app.time.time() + 3
                while app.time.time() < deadline and str(path) in app.MIGRATION_THREADS:
                    app.time.sleep(0.05)
                mock_bkp.assert_called_once()
            saved = app.migration_report(dg, phx)
            self.assertEqual(saved["state"], "failed")
            self.assertNotIn("/tmp/old-must-not-reuse.enc", json.dumps(saved))

    def test_restore_service_check_empty_reuseaddr_retry_and_listen_rejection(self):
        # Verify kernel behavior: SO_REUSEADDR does not allow binding over an active LISTEN socket.
        with socket.socket(socket.AF_INET) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            with socket.socket(socket.AF_INET) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with self.assertRaises(OSError) as ctx:
                    probe.bind(("127.0.0.1", port))
                self.assertEqual(ctx.exception.errno, errno.EADDRINUSE)

        bind_calls = {"443_attempts": 0}
        sock_opts = []

        class FakeSock:
            def __init__(self, family):
                self.family = family

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def setsockopt(self, level, optname, value):
                sock_opts.append((self.family, level, optname, value))

            def bind(self, addr):
                _host, port = addr
                if self.family == socket.AF_INET and port == 443:
                    bind_calls["443_attempts"] += 1
                    if bind_calls["443_attempts"] == 1:
                        raise OSError(errno.EADDRINUSE, "Address already in use")
                elif self.family == socket.AF_INET6:
                    raise OSError(errno.EAFNOSUPPORT, "Address family not supported")

        with patch.object(restore_service.os, "geteuid", return_value=0), \
                patch.object(restore_service.platform, "freedesktop_os_release", return_value={"PRETTY_NAME": "Debian GNU/Linux 13 (trixie)"}), \
                patch.object(restore_service.Path, "exists", return_value=False), \
                patch.object(restore_service.socket, "socket", side_effect=FakeSock), \
                patch.object(restore_service.time, "sleep"):
            restore_service.check_empty(allow_node_upgrade=True, check_ports=True, wait_seconds=2.0)

        self.assertEqual(bind_calls["443_attempts"], 2)
        self.assertTrue(any(opt == (socket.AF_INET, socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) for opt in sock_opts))
        if hasattr(socket, "SO_REUSEPORT"):
            self.assertFalse(any(opt[2] == socket.SO_REUSEPORT for opt in sock_opts))

    def test_restore_service_restarts_vps_xray_if_check_empty_fails_after_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            saved = work / "snapshot"
            cert_dir = saved / "etc/letsencrypt/live/example.com"
            cert_dir.mkdir(parents=True, exist_ok=True)
            for name in ("cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"):
                (cert_dir / name).write_text("dummy")
            backup_dir = Path(tmp) / "backup"
            backup_dir.mkdir()
            orig_path = restore_service.Path
            tmp_root = orig_path(tmp)
            tmp_resolved = tmp_root.resolve()
            fake_root = tmp_root / "rootfs"
            fake_root.mkdir()

            def _isolated_path(*parts):
                candidate = orig_path(*parts)
                if candidate.is_absolute():
                    if (
                        candidate == tmp_root
                        or tmp_root in candidate.parents
                        or candidate == tmp_resolved
                        or tmp_resolved in candidate.parents
                    ):
                        return candidate
                    rel = str(candidate).lstrip("/")
                    return fake_root / rel if rel else fake_root
                return candidate

            target = {"id": "phx", "host": "192.0.2.18", "port": 2222}

            with patch.object(restore_service, "Path", side_effect=_isolated_path), \
                    patch.object(restore_service, "is_node_only_upgrade", return_value=True), \
                    patch.object(restore_service, "check_empty", side_effect=[None, ValueError("目标端口 443 已占用，拒绝覆盖现有服务")]), \
                    patch.object(restore_service.tempfile, "mkdtemp", return_value=str(backup_dir)), \
                    patch.object(restore_service.shutil, "rmtree"), \
                    patch.object(restore_service, "run") as mock_run, \
                    patch.object(restore_service.subprocess, "run") as mock_sub:
                with self.assertRaises(ValueError):
                    restore_service.restore(work, target, packages=None)

            run_calls = [c.args for c in mock_run.call_args_list]
            self.assertIn(("systemctl", "stop", "vps-xray"), run_calls)
            self.assertIn(("systemctl", "enable", "--now", "vps-xray"), run_calls)
            self.assertTrue(mock_sub.called)

    def test_start_website_migration_reruns_stage_when_prior_stage_rolled_back(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "DATA", Path(tmp)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            phx = {"id": "phx", "name": "西雅图", "host": "192.0.2.18", "port": 2222, "user": "root", "identity": "/tmp/p", "host_key_alias": "phx-pin"}
            dg = {"id": "dg", "name": "洛杉矶", "host": "192.0.2.19", "port": 22, "user": "root", "identity": "/tmp/d", "host_key_alias": "dg-pin"}
            app.save_hosts({"hosts": [phx, dg]})
            app.runtime_env.save_site_config(Path(tmp), domain="example.com")
            archive = Path(tmp) / "offsite.enc"
            archive_bytes = b"verified-archive"
            archive.write_bytes(archive_bytes)
            sha = hashlib.sha256(archive_bytes).hexdigest()
            path = app.migration_path(dg, phx)
            app.remote.atomic(path, {
                "source_id": "dg", "target_id": "phx",
                "binding": {"dg": ["192.0.2.19", 22, "dg-pin"], "phx": ["192.0.2.18", 2222, "phx-pin"]},
                "state": "failed",
                "phase": "restore",
                "archive": str(archive),
                "archive_sha256": sha,
                "isolated": {"ok": True},
                "restore_started": True,
                "steps": ["encrypted backup", "isolation ok"],
            })

            recorded_cmds = []

            def fake_sub(cmd, **_kwargs):
                recorded_cmds.append(cmd)
                res = Mock()
                res.returncode = 0
                res.stdout = json.dumps({"restore": {"ok": True}, "checks": {"ok": True}})
                res.stderr = ""
                return res

            with patch.object(app, "ssh_run", side_effect=[{"ok": True}, {"presence": "absent"}, {}, {}, {}]), \
                    patch.object(app.subprocess, "run", side_effect=fake_sub):
                app.start_website_migration(dg, phx)
                deadline = app.time.time() + 3
                while app.time.time() < deadline and str(path) in app.MIGRATION_THREADS:
                    app.time.sleep(0.05)

            self.assertEqual(len(recorded_cmds), 1)
            self.assertIn("--mode", recorded_cmds[0])
            mode_idx = recorded_cmds[0].index("--mode")
            self.assertEqual(recorded_cmds[0][mode_idx + 1], "stage")
            saved = app.migration_report(dg, phx)
            self.assertEqual(saved["state"], "awaiting_confirmation")

    def test_migration_cleanup_rules_and_no_restock_logic(self):
        mig_src = (Path(__file__).resolve().parent / "migration_ops.py").read_text(encoding="utf-8")
        self.assertNotIn("vps-restock", mig_src)
        self.assertNotIn("bark_url", mig_src)
        self.assertNotIn("migrate_restock_service", mig_src)
        self.assertIn("'/var/www/vps-acme'", mig_src)
        self.assertIn("authorized_keys.before-web-grant-*", mig_src)
        self.assertNotIn("glob('vps-*')", mig_src)
        self.assertNotIn("before-subscription-import-*.json", mig_src)

    def test_web_access_prunes_transient_backups_and_dedups_known_hosts(self):
        wa_src = (Path(__file__).resolve().parent / "web_access.py").read_text(encoding="utf-8")
        self.assertIn("authorized_keys.before-web-grant-*", wa_src)
        self.assertIn("known_hosts.before-web-grant-*", wa_src)
        self.assertIn("hosts.before-web-grant-*.json", wa_src)
        self.assertNotIn("vps-web-access-", wa_src)
        self.assertIn("retirement.remove_grant", wa_src)
        self.assertIn("hosts.before-meta-sync-*.json", wa_src)
        self.assertIn("if pin.strip() not in existing_pins:", wa_src)

    def test_switch_aaaa_record_create_modify_delete_and_guards(self):
        store = []

        def fake_tc3(sid, skey, action, params, endpoint=dnspod.DEFAULT_ENDPOINT, timeout=15):
            if action == "DescribeRecordList":
                return {"RecordList": [dict(r) for r in store]}
            if action == "CreateRecord":
                new_id = 500 + len(store)
                store.append({
                    "RecordId": new_id,
                    "Name": params["SubDomain"],
                    "Type": params["RecordType"],
                    "Value": params["Value"],
                    "Line": params["RecordLine"],
                    "LineId": "0",
                    "TTL": params["TTL"],
                    "Status": "ENABLE",
                })
                return {"RecordId": new_id}
            if action == "ModifyRecord":
                for r in store:
                    if r["RecordId"] == params["RecordId"]:
                        r["Value"] = params["Value"]
                        return {"RecordId": r["RecordId"]}
            if action == "DeleteRecord":
                store[:] = [r for r in store if r["RecordId"] != params["RecordId"]]
                return {}
            raise AssertionError(action)

        with patch.object(dnspod, "tc3_request", side_effect=fake_tc3):
            r1 = dnspod.switch_aaaa_record("sid", "skey", "2606:4700:4700::1111", domain="example.com", subdomain="v6")
            self.assertEqual(r1["changed"][0]["action"], "created")
            self.assertEqual(store[0]["Type"], "AAAA")
            r2 = dnspod.switch_aaaa_record("sid", "skey", "2606:4700:4700::1111", domain="example.com", subdomain="v6")
            self.assertEqual(r2["changed"], [])
            r3 = dnspod.switch_aaaa_record("sid", "skey", "2606:4700:4700::1001", domain="example.com", subdomain="v6")
            self.assertEqual(r3["changed"][0]["action"], "modified")
            r4 = dnspod.switch_aaaa_record("sid", "skey", None, domain="example.com", subdomain="v6")
            self.assertEqual(r4["changed"][0]["action"], "deleted")
            self.assertEqual(store, [])

        with self.assertRaisesRegex(ValueError, "专用子域"):
            dnspod.switch_aaaa_record("sid", "skey", "2606:4700:4700::1111", domain="example.com", subdomain="@")
        with self.assertRaisesRegex(ValueError, "IPv6"):
            dnspod.switch_aaaa_record("sid", "skey", "203.0.113.4", domain="example.com", subdomain="v6")


if __name__ == "__main__":
    unittest.main()
