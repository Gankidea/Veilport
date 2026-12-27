"""Recovery boundaries, resumable migration and SSH credential lifecycle."""
import base64
from contextlib import nullcontext
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import app
import hosted
import web_access
from test_control import SCAN_FINGERPRINT, SCAN_LINE

sys.path.insert(0,str(app.BASE.parent/'vps-backup'))
import backup_offsite
import rehearse_restore
import restore_service
import verify_site


REAL_RUN = subprocess.run


class HandoverSafetyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.old = dict(id="old", host="192.0.2.1", port=22, host_key_alias="old-pin")
        self.new = dict(id="new", host="192.0.2.2", port=22, host_key_alias="new-pin")
        self.archive = self.root / "offsite-backup-20261218-010101-11111111.tar.gz.enc"
        self.archive.write_bytes(b"first snapshot")
        self.row = dict(source_id="old", target_id="new", archive=str(self.archive),
                        archive_sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest())
        for p in (patch.object(app, "DATA", self.root), patch.dict(app.os.environ, VPS_CONTROL_ORIGIN="")):
            p.start()
            self.addCleanup(p.stop)
        app.runtime_env.save_site_config(self.root, domain="example.com")

    def test_rehearsal_rotates_after_success_preserving_shared_snapshot(self):
        path = self.root / "last-website-rehearsal.json"
        second = self.root / "offsite-backup-20261218-010102-22222222.tar.gz.enc"
        second.write_bytes(b"second snapshot")
        app.remote.atomic(path, self.row)
        shared = self.root / "website-migration-active.json"
        app.remote.atomic(shared, dict(self.row, state="running"))
        with patch.object(app, "ssh_run", return_value={"installed": False, "active": False}), \
                patch.object(app, "verified_offsite_backup", return_value={"archive": str(second)}), \
                patch.object(app.subprocess, "run", return_value=Mock(returncode=0, stdout='{"checks":["ok"]}')):
            result = app.website_rehearsal(self.old, self.new)
            self.assertEqual(result["archive_sha256"], hashlib.sha256(second.read_bytes()).hexdigest())
            self.assertEqual(json.loads(path.read_text()), result)
            self.assertTrue(self.archive.exists())
            shared.unlink()
            app.remote.atomic(path, self.row)
            app.website_rehearsal(self.old, self.new)
            self.assertFalse(self.archive.exists())
            self.assertTrue(second.exists())

    def test_failed_rehearsal_discards_only_its_own_unmodified_snapshot(self):
        previous = self.root / "last-website-rehearsal.json"
        app.remote.atomic(previous, self.row)
        for index, case in enumerate(("failed", "timeout", "invalid", "changed", "shared", "old")):
            current = self.root / f"offsite-backup-20261218-010102-{index:08x}.tar.gz.enc"
            if case == "old":
                current.write_bytes(b"old")
            def create(_):
                if not current.exists():
                    current.write_bytes(b"new")
                return {"archive": str(current)}
            def run(*args, **kwargs):
                if case == "timeout":
                    raise subprocess.TimeoutExpired("fixture", 1)
                if case == "changed":
                    current.write_bytes(b"other")
                if case == "shared":
                    app.remote.atomic(self.root / "website-migration-active.json", {"archive": str(current)})
                return Mock(returncode=0 if case == "invalid" else 1, stdout="invalid", stderr="")
            with self.subTest(case=case), patch.object(app, "ssh_run", return_value={"installed": False, "active": False}), \
                    patch.object(app, "verified_offsite_backup", side_effect=create), \
                    patch.object(app.subprocess, "run", side_effect=run):
                with self.assertRaises((RuntimeError, ValueError, subprocess.TimeoutExpired)):
                    app.website_rehearsal(self.old, self.new)
                self.assertEqual(current.exists(), case in ("changed", "shared", "old"))
                self.assertTrue(self.archive.exists())
                self.assertEqual(json.loads(previous.read_text()), self.row)

    def test_demoted_node_must_be_active_and_use_its_own_address(self):
        ctx = Mock(DATA=self.root)
        ctx.ssh_command.return_value = ["ssh"]
        ctx.subprocess.run.return_value = Mock(stdout='{"cleaned": true}')
        for active, endpoint, v6 in ((False, self.old["host"], ""), (True, "node.test", ""),
                                     (True, self.old["host"], "v6.test")):
            ctx.ssh_run.side_effect = [{"installed": True, "node": {}},
                                       {"active": active, "node": {"endpoint": endpoint, "ipv6_endpoint": v6}},
                                       {"presence": "absent"}]
            with self.subTest(active=active, endpoint=endpoint, v6=v6), self.assertRaisesRegex(RuntimeError, "节点"):
                app.migration_ops.demote_source_to_clean_node(ctx, self.old)

    def test_website_residue_prevents_absent_verdict(self):
        with patch.object(app.remote.os, "geteuid", return_value=0, create=True), \
                patch.object(subprocess, "run", return_value=Mock(returncode=0, stdout="not-found")), \
                patch.object(app.remote, "Path", side_effect=lambda name: self.root / name.lstrip("/")):
            inspect = lambda: app.remote.run({"action": "website_presence"})["presence"]
            self.assertEqual(inspect(), "absent")
            data = self.root / "var/lib/vps-web/keys"
            data.mkdir(parents=True)
            self.assertEqual(inspect(), "unknown")

    def test_demotion_and_backup_cleanup_propagate_failures(self):
        ctx = Mock()
        ctx.ssh_command.return_value = ["ssh"]
        ctx.subprocess.run.return_value = Mock(stdout='{"cleaned": true}')
        ctx.ssh_run.side_effect = [{"installed": True, "node": {}},
                                   {"active": True, "node": {"endpoint": self.old["host"]}},
                                   {"presence": "absent"}]
        app.migration_ops.demote_source_to_clean_node(ctx, self.old)
        demote = ctx.subprocess.run.call_args.kwargs["input"]
        app.migration_ops.cleanup_target_after_cutover(ctx, self.old, self.new)
        cleanup = ctx.subprocess.run.call_args.kwargs["input"]
        def run(cmd, **kw):
            if cmd[1] == "disable" and kw.get("check"):
                raise subprocess.CalledProcessError(1, cmd)
            return Mock(stdout="loaded", returncode=0)
        root = self.root / "root"
        root.mkdir()
        mine = root / "vps-before-restore-abcdefgh"
        mine.mkdir()
        (mine / "manifest.json").write_text(json.dumps({"target": self.new}))
        unrelated = root / "vps-before-restore-personal"
        unrelated.mkdir()
        (unrelated / "manifest.json").write_text(json.dumps({"target": self.old}))
        with patch("pathlib.Path", side_effect=lambda name: self.root / name.lstrip("/")), \
                patch("subprocess.run", side_effect=run), patch("shutil.rmtree") as remove:
            with self.assertRaises(subprocess.CalledProcessError):
                exec(demote, {})
            remove.assert_not_called()
            def fail(path, **kw):
                if not kw.get("ignore_errors"):
                    raise PermissionError("busy")
            remove.side_effect = fail
            with self.assertRaises(PermissionError):
                exec(cleanup, {})
            remove.assert_called_once_with(mine)

    def test_old_rehearsal_without_hash_must_decrypt_and_match_source(self):
        path = self.root / "last-website-rehearsal.json"
        self.row.pop("archive_sha256")
        app.remote.atomic(path, self.row)
        second = self.root / "offsite-backup-20261218-010102-22222222.tar.gz.enc"
        second.write_bytes(b"second snapshot")
        tool = Mock()
        tool.decrypt_bytes.return_value = b"decrypted"
        tool.check_source.side_effect = ValueError("wrong source")
        with patch.object(app, "backup_tool", return_value=tool), \
                patch.object(app, "ssh_run", return_value={"installed": False, "active": False}), \
                patch.object(app, "verified_offsite_backup", return_value={"archive": str(second)}), \
                patch.object(app.subprocess, "run", return_value=Mock(returncode=0, stdout='{"checks":[]}')):
            with self.assertRaisesRegex(ValueError, "wrong source"):
                app.website_rehearsal(self.old, self.new)
            self.assertEqual(json.loads(path.read_text()), self.row)
            self.assertTrue(self.archive.exists())
            tool.check_source.assert_called_once_with(b"decrypted", "old")
            tool.check_source.side_effect = None
            app.website_rehearsal(self.old, self.new)
            self.assertFalse(self.archive.exists())

    def test_incomplete_handover_and_shared_archive_survive_rotation(self):
        ctx = Mock(DATA=self.root)
        ctx.transfer_node_grants_after_cutover.return_value = {"errors": [{}], "granted": []}
        prior = self.root / "website-migration-reverse.json"
        pending = self.root / "website-migration-open.json"
        app.remote.atomic(prior, dict(self.row, state="completed", handover={"ok": True}))
        app.remote.atomic(pending, dict(self.row, state="completed", handover={"ok": False}))
        result = app.migration_ops.handover_after_cutover(ctx, self.new, self.old)
        self.assertFalse(result["ok"])
        self.assertTrue(prior.exists() and pending.exists() and self.archive.exists())
        ctx.transfer_node_grants_after_cutover.return_value["errors"] = []
        self.assertTrue(app.migration_ops.handover_after_cutover(ctx, self.new, self.old)["ok"])
        self.assertFalse(prior.exists())
        self.assertTrue(pending.exists() and self.archive.exists())

    def test_target_revoke_failure_keeps_receipt_and_halts_demotion(self):
        self.new["web_access"] = {"panel_id": "old", "target_id": "new", "public_key": "fixture"}
        app.save_hosts({"hosts": [self.old, self.new]})
        with patch.object(app, "ssh_command", return_value=["ssh"]), \
                patch.object(app.subprocess, "run", return_value=Mock(stdout="{}")), \
                patch.object(web_access, "remove_authorized_key_from_target", side_effect=RuntimeError("lost")), \
                patch.object(app, "demote_source_to_clean_node") as demote, \
                patch.object(app, "transfer_node_grants_after_cutover") as transfer:
            result = app.handover_after_cutover(self.old, self.new)
            self.assertFalse(result["ok"])
            self.assertIn("lost", result["target_cleanup"]["error"])
            self.assertEqual(app.host_by_id("new")["web_access"], self.new["web_access"])
            demote.assert_not_called()
            transfer.assert_not_called()

    def test_demotion_failure_stops_grants(self):
        ctx = Mock(DATA=self.root)
        ctx.demote_source_to_clean_node.side_effect = RuntimeError("still active")
        result = app.migration_ops.handover_after_cutover(ctx, self.old, self.new)
        self.assertFalse(result["ok"])
        ctx.transfer_node_grants_after_cutover.assert_not_called()

    def test_completed_snapshot_is_never_overwritten_by_a_restart(self):
        path = app.migration_path(self.old, self.new)
        binding = {h["id"]: [h["host"], h["port"], h["host_key_alias"]] for h in (self.old, self.new)}
        report = dict(self.row, binding=binding, state="completed", handover={"ok": True})
        app.remote.atomic(path, report)
        with self.assertRaisesRegex(ValueError, "避免覆盖"):
            app.start_website_migration(self.old, self.new)
        self.assertEqual(json.loads(path.read_text()), report)
        self.assertTrue(self.archive.exists())

    def test_restored_site_with_rolled_back_grants_retries_only_verify(self):
        path = app.migration_path(self.old, self.new)
        binding = {h["id"]: [h["host"], h["port"], h["host_key_alias"]] for h in (self.old, self.new)}
        report = dict(self.row, binding=binding, state="failed", phase="restore", restore_started=True,
                      isolated={"ok": True}, steps=[])
        app.remote.atomic(path, report)
        with patch.object(app.migration_ops.threading, "Thread", side_effect=lambda **kw: Mock(start=kw["target"])), \
                patch.object(app, "ssh_run", return_value={"presence": "present"}), \
                patch.object(app, "verified_offsite_backup") as backup, \
                patch.object(app.subprocess, "run", return_value=Mock(returncode=0, stdout='{"checks":{}}')) as run:
            app.start_website_migration(self.old, self.new)
        backup.assert_not_called()
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][-4:], ["--archive", str(self.archive), "--mode", "verify"])
        self.assertEqual(app.migration_report(self.old, self.new)["state"], "awaiting_confirmation")

    def test_worker_lock_failure_leaves_interrupted_migration_retryable(self):
        path = app.migration_path(self.old, self.new)
        self.addCleanup(app.MIGRATION_THREADS.discard, str(path))
        with patch.object(app.migration_ops.threading, "Thread", side_effect=lambda **kw: Mock(start=kw["target"])), \
                patch.object(app.retirement, "inventory_lock", side_effect=ValueError("busy")) as lock, \
                patch.object(app, "ssh_run") as ssh, patch("sys.stderr", new_callable=io.StringIO) as errors:
            app.start_website_migration(self.old, self.new)
            lock.assert_called_once_with(app, wait=True)
            ssh.assert_not_called()
            self.assertIn("busy", errors.getvalue())
        self.assertEqual(app.migration_report(self.old, self.new)["state"], "interrupted")

    def test_worker_never_overwrites_a_newer_migration_report(self):
        path = app.migration_path(self.old, self.new)
        def lock(ctx, *, wait):
            app.remote.atomic(path, dict(self.row, state="completed"))
            return nullcontext()
        with patch.object(app.migration_ops.threading, "Thread", side_effect=lambda **kw: Mock(start=kw["target"])), \
                patch.object(app.retirement, "inventory_lock", side_effect=lock), \
                patch.object(app, "ssh_run", side_effect=RuntimeError("should not run")) as ssh, patch("sys.stderr"):
            app.start_website_migration(self.old, self.new)
            ssh.assert_not_called()
        self.assertEqual(json.loads(path.read_text())["state"], "completed")

    def test_missing_website_status_blocks_staging(self):
        with patch.object(app.migration_ops.threading, "Thread", side_effect=lambda **kw: Mock(start=kw["target"])), \
                patch.object(app, "ssh_run", return_value={}), \
                patch.object(app, "verified_offsite_backup", side_effect=RuntimeError("unexpected")) as backup:
            app.start_website_migration(self.old, self.new)
            backup.assert_not_called()
        self.assertIn("状态未确认", app.migration_report(self.old, self.new)["error"])

    def test_previous_panel_receipt_is_retried(self):
        receipt = {"panel_id": "new", "state": "authorized", "previous": {"panel_id": "old"}}
        other = {"id": "other", "web_access": receipt}
        app.save_hosts({"hosts": [self.old, self.new, other]})
        with patch.object(web_access, "clear_previous", return_value={"panel_id": "new"}) as clear, \
                patch.object(web_access, "grant") as grant, patch.object(app.subprocess, "run"):
            result = app.transfer_node_grants_after_cutover(self.old, self.new)
        clear.assert_called_once_with(other, receipt)
        grant.assert_called_once_with(self.new, self.old, replace_old_panel=True)
        self.assertFalse(result["errors"])

    def test_old_retirement_api_requires_completed_handover_and_guards(self):
        key = self.root / "keys/key-old"
        key.parent.mkdir(exist_ok=True)
        key.write_bytes(b"original")
        self.old["identity"] = str(key)
        app.save_hosts({"hosts": [self.old, self.new]})
        report = dict(self.row, state="awaiting_confirmation")
        def inspect(host, req):
            if req["action"] == "website_presence":
                return {"presence": "absent"}
            return {"panel_records": [] if host["id"] == "old" else [dict(self.new, local=True)]}
        with patch.object(app, "retirement_check", return_value={"ready_for_review": True, "managed_key": True}), \
                patch.object(app, "migration_report", return_value=report), \
                patch.object(app, "encrypted_key_copies", return_value={"ok": True, "detail": "ok"}), \
                patch.object(app, "ssh_run", side_effect=inspect), \
                patch.object(app.retirement, "check_retirement") as guards, \
                patch.object(app.subprocess, "run", return_value=Mock(returncode=0)), \
                patch.object(app, "revoke_managed_key") as revoke:
            self.assertFalse(app.retirement_workflow(self.old, self.new)["can_revoke"])
            report.update(state="completed", handover={"ok": False})
            self.assertFalse(app.retirement_workflow(self.old, self.new)["can_revoke"])
            report["handover"]["ok"] = True
            guards.side_effect = ValueError("共享密钥")
            with self.assertRaises(ValueError):
                app.retirement_workflow(self.old, self.new, revoke=True, copies_confirmed=True)
            revoke.assert_not_called()
            guards.side_effect = None
            def replace_key(*args):
                pending = app.host_by_id("old")["retirement"]
                self.assertEqual(pending["identity_sha256"], hashlib.sha256(b"original").hexdigest())
                key.write_bytes(b"changed")
            revoke.side_effect = replace_key
            app.retirement_workflow(self.old, self.new, revoke=True, copies_confirmed=True)
            self.assertEqual(app.host_by_id("old")["retirement"]["identity_sha256"],
                             hashlib.sha256(b"original").hexdigest())
            guards.assert_called_with(app, self.old, self.old)
            revoke.assert_called_once()

    def test_encrypted_key_copies_uses_verified_bundle_formats(self):
        key = self.root / "key-fixture"
        key.write_bytes(b"fixture private")
        app.save_hosts({"hosts": [dict(self.old, identity=str(key))]})
        password = self.root / "backup-passphrase.txt"
        password.write_text("temporary test")
        bundle = self.root / "ssh-keys-current.tar.gz.enc"
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as saved:
            item = tarfile.TarInfo("keys/key-fixture")
            item.size = len(key.read_bytes())
            saved.addfile(item, io.BytesIO(key.read_bytes()))
        for auth in (False, True):
            backup_offsite.save_current(raw.getvalue(), password, bundle, authenticated=auth)
            self.assertTrue(app.encrypted_key_copies()["ok"])
        bundle.write_bytes(bundle.read_bytes()[:-1])
        self.assertFalse(app.encrypted_key_copies()["ok"])


class MigrationTests(unittest.TestCase):
    def test_fingerprint_scan_is_read_only_and_never_uses_password(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.object(app.subprocess,'run',return_value=Mock(stdout=SCAN_LINE)) as run:
            result=app.manage_hosts({'op':'scan_fingerprint','host':'192.0.2.1','port':2222,'password':'not-sent'})
            self.assertEqual(result['fingerprint'],SCAN_FINGERPRINT)
            self.assertFalse(result['previously_trusted'])
            self.assertEqual(run.call_args.args[0],['ssh-keyscan','-T','8','-t','ed25519','-p','2222','192.0.2.1'])
            self.assertNotIn('not-sent',str(run.call_args))
            self.assertEqual(list(Path(directory).iterdir()),[])

    def test_fingerprint_scan_recognizes_saved_pin_and_blocks_changed_pin(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.object(app.subprocess,'run',return_value=Mock(stdout=SCAN_LINE)):
            host={'id':'saved','host':'192.0.2.1','port':22}
            first=app.scan_host_fingerprint(host)
            app.save_hosts({'hosts':[dict(host,host_key_alias=first['host_key_alias'])]})
            self.assertTrue(app.scan_host_fingerprint(host)['previously_trusted'])
            app.save_hosts({'hosts':[dict(host,host_key_alias='different')]})
            with self.assertRaisesRegex(ValueError,'指纹与已保存记录不同'):
                app.scan_host_fingerprint(host)

    def test_first_use_requires_confirmation_before_scan_or_key_generation(self):
        with patch.object(app,'generate_host_key') as generate, patch.object(app.subprocess,'run') as run:
            with self.assertRaisesRegex(ValueError,'确认首次信任'):
                app.prepare_host({'host':'192.0.2.1','password':'not-sent',
                                  'host_key_fingerprint':SCAN_FINGERPRINT,'fingerprint_source':'scan'})
        generate.assert_not_called();run.assert_not_called()

    def test_windows_password_enrollment_rejected_before_network_or_key_generation(self):
        with patch.object(app.platform, 'system', return_value='Windows'), \
                patch.object(app, 'verify_host_fingerprint') as verify, patch.object(app, 'generate_host_key') as generate:
            with self.assertRaisesRegex(ValueError, 'Windows 本地面板请使用已授权'):
                app.prepare_host({'host': '192.0.2.1', 'password': 'test-only'})
        verify.assert_not_called()
        generate.assert_not_called()

    def test_confirmed_first_use_rescans_before_any_password_or_key_generation(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.object(app,'generate_host_key') as generate, \
                patch.object(app.subprocess,'run',return_value=Mock(stdout=SCAN_LINE)) as run:
            with self.assertRaisesRegex(ValueError,'指纹与确认值不一致'):
                app.prepare_host({'host':'192.0.2.1','password':'not-sent',
                                  'host_key_fingerprint':'SHA256:'+'A'*43,
                                  'fingerprint_source':'scan','trust_on_first_use':True})
            self.assertEqual(run.call_count,1)
            self.assertEqual(list(Path(directory).iterdir()),[])
            generate.assert_not_called()

    def test_fingerprint_scan_validates_target_and_rejects_empty_or_ambiguous_results(self):
        with patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':'https://example.com'}), \
                patch.object(app.subprocess,'run') as run:
            for host in ({'host':'127.0.0.1'}, {'host':'-oProxyCommand=bad'},
                         {'host':'192.0.2.18','port':70000}):
                with self.assertRaises(ValueError):app.scan_host_fingerprint(host)
            run.assert_not_called()
        other='192.0.2.1 ssh-ed25519 b3RoZXI=\n'
        with patch.object(app.subprocess,'run') as run:
            for output in ('',SCAN_LINE+other):
                run.return_value=Mock(stdout=output)
                with self.assertRaisesRegex(ValueError,'未取得唯一'):
                    app.scan_host_fingerprint({'host':'192.0.2.1'})

    def test_minimal_password_form_has_server_defaults(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':''}), \
                patch.object(app,'verify_host_fingerprint'), patch.object(app,'ssh_run',return_value={}), \
                patch.object(app.subprocess,'run',wraps=app.subprocess.run) as run:
            actual=REAL_RUN
            run.side_effect=lambda args,**kw: actual(args,**kw) if args[0]=='ssh-keygen' else Mock(returncode=0)
            host=app.prepare_host({'host':'192.0.2.1','password':'temporary','host_key_fingerprint':SCAN_FINGERPRINT})
            self.assertEqual((host['name'],host['user'],host['port']),('VPS 192.0.2.1','root',22))
            self.assertNotIn('password',host)

    def test_hosted_temporary_authorization_has_source_and_expiry(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':'https://example.com'}), \
                patch.object(app,'verify_host_fingerprint'), patch.object(app,'ssh_run',return_value={}):
            app.save_hosts({'hosts':[{'id':'local','host':'192.0.2.18','local':True}]})
            actual=REAL_RUN
            with patch.object(app.subprocess,'run') as run:
                run.side_effect=lambda args,**kw: actual(args,**kw) if args[0]=='ssh-keygen' else Mock(returncode=0)
                host=app.prepare_host({'host':'1.1.1.1','password':'temporary'})
                command=run.call_args.args[0][-1]
                self.assertIn('restrict,from="192.0.2.18",expiry-time="',command)
                self.assertIn('Z" ssh-ed25519',command)
                self.assertTrue(86300<host['key_expires_at']-time.time()<=86400)
                self.assertNotIn('temporary',command)

    def test_interrupted_authorization_keeps_key_and_journal_without_password(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':''}), patch.object(app,'verify_host_fingerprint'):
            actual=REAL_RUN
            def execute(args,**kwargs):
                if args[0]=='ssh-keygen':return actual(args,**kwargs)
                raise subprocess.TimeoutExpired(args,30)
            with patch.object(app.subprocess,'run',side_effect=execute), self.assertRaisesRegex(RuntimeError,'状态未确认'):
                app.prepare_host({'host':'192.0.2.1','password':'never-persist-me'})
            journal=next(Path(directory).glob('enrollment-*.json'))
            self.assertNotIn('never-persist-me',journal.read_text())
            self.assertTrue(Path(json.loads(journal.read_text())['host']['identity']).is_file())

    def test_definite_ssh_authentication_rejections_leave_no_pending_keys(self):
        for methods, message in [('publickey', '未提供密码登录'),
                                 ('publickey,password', '拒绝了密码登录')]:
            with self.subTest(methods=methods), tempfile.TemporaryDirectory() as directory, \
                    patch.object(app, 'DATA', Path(directory)), patch.object(app, 'verify_host_fingerprint'):
                def execute(args, **kwargs):
                    if args[0] == 'ssh-keygen':
                        return REAL_RUN(args, **kwargs)
                    return Mock(returncode=255, stderr=f'root@192.0.2.1: Permission denied ({methods}).\n')
                with patch.object(app.subprocess, 'run', side_effect=execute):
                    for _ in range(2):
                        with self.assertRaisesRegex(ValueError, message):
                            app.manage_hosts({'host': {'host': '192.0.2.1', 'password': 'test-only'}})
                self.assertEqual(list(Path(directory).glob('enrollment-*.json')), [])
                self.assertEqual(list((Path(directory) / 'keys').iterdir()), [])

    def test_ambiguous_interruption_blocks_duplicate_then_uses_registered_key_to_clean(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, 'DATA', Path(directory)):
            pending = app.generate_host_key()
            managed = app.generate_host_key()
            host = dict(pending, host='192.0.2.1', port=22, user='root', name='Test', host_key_alias='pinned')
            journal = Path(directory) / ('enrollment-' + Path(pending['identity']).name + '.json')
            app.remote.atomic(journal, {'host': host, 'state': 'authorization_unknown'})
            with patch.object(app, 'prepare_host') as prepare:
                with self.assertRaisesRegex(ValueError, '已有一次待确认'):
                    app.manage_hosts({'host': {'host': host['host'], 'password': 'test-only'}})
                prepare.assert_not_called()
            saved = dict(host, id='managed', identity=managed['identity'])
            app.save_hosts({'hosts': [saved]})
            self.assertTrue(app.manage_hosts({})['pending_enrollments'][0]['has_verifier'])
            body = {'op': 'revoke_enrollment', 'journal': journal.name}
            with patch.object(app, 'revoke_managed_key', side_effect=RuntimeError('暂时断线')):
                with self.assertRaisesRegex(RuntimeError, '暂时断线'):
                    app.manage_hosts(body)
            self.assertTrue(journal.is_file())
            with patch.object(app, 'revoke_managed_key') as revoke:
                self.assertNotIn('pending_enrollments', app.manage_hosts(body))
                self.assertEqual(revoke.call_args.args[0]['identity'], managed['identity'])
                self.assertEqual(revoke.call_args.args[1], Path(pending['identity']))
            self.assertFalse(journal.exists())
            self.assertFalse(Path(pending['identity']).exists())
            self.assertTrue(Path(managed['identity']).exists())

    def test_mac_saves_enrolled_host_before_optional_website_grant_and_preserves_on_failure(self):
        for succeeds in (True, False):
            with self.subTest(succeeds=succeeds), tempfile.TemporaryDirectory() as directory, \
                    patch.object(app, 'DATA', Path(directory)), patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': ''}):
                website = {'id': 'site', 'host': '192.0.2.1', 'port': 22, 'host_key_alias': 'site-pin'}
                app.save_hosts({'hosts': [website]})
                candidate = {'host': '192.0.2.2', 'password': 'test-only'}
                enrolled = dict(app.generate_host_key(), host=candidate['host'], port=22, host_key_alias='target-pin')
                def grant(panel, host):
                    self.assertEqual(panel['id'], 'site')
                    self.assertEqual(app.host_by_id(host['id'])['identity'], enrolled['identity'])
                    if not succeeds:
                        raise RuntimeError('网站连接中断')
                    return {'authorized': True}
                with patch.object(app, 'prepare_host', return_value=enrolled), \
                        patch.object(app, 'ssh_run', return_value={'presence': 'installed'}), \
                        patch.object(web_access, 'grant', side_effect=grant):
                    result = app.manage_hosts({'host': candidate, 'grant_panel_id': 'site'})
                self.assertEqual(result['grant_result']['authorized'], succeeds)
                self.assertEqual(len(app.load_hosts()['hosts']), 2)
                self.assertNotIn('test-only', (Path(directory) / 'hosts.json').read_text())

    def test_interrupted_enrollment_can_reconnect_without_sending_password_again(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(app,'DATA',Path(directory)):
            key=app.generate_host_key()
            host=dict(identity=key['identity'],host='192.0.2.1',port=22,name='test',user='root')
            path=Path(directory)/('enrollment-'+Path(key['identity']).name+'.json')
            app.remote.atomic(path,{'host':host,'state':'authorization_unknown'})
            self.assertEqual(app.manage_hosts({})['pending_enrollments'][0]['journal'],path.name)
            with patch.object(app,'ssh_run',return_value={}) as run:
                result=app.manage_hosts({'op':'resume_enrollment','journal':path.name})
            self.assertEqual(run.call_args.args[1],{'action':'status'})
            self.assertTrue(result['hosts'][0]['managed_identity'])
            self.assertFalse(path.exists())
            self.assertTrue(Path(key['identity']).exists())

    def test_unknown_revocation_is_saved_and_retry_can_finish(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)):
            key=app.generate_host_key();identity=Path(key['identity'])
            app.save_hosts({'hosts':[{'id':'host','identity':str(identity)}]})
            with patch.object(app,'revoke_managed_key',side_effect=RuntimeError('lost response')):
                with self.assertRaises(RuntimeError):app.manage_hosts({'op':'delete','host_id':'host'})
            self.assertEqual(app.load_hosts()['hosts'][0]['revocation']['state'],'unknown')
            with patch.object(app,'revoke_managed_key') as revoke:
                self.assertEqual(app.manage_hosts({'op':'delete','host_id':'host'})['hosts'],[])
                revoke.assert_called_once()
            self.assertFalse(identity.exists())

    def test_revocation_retry_inspects_services_with_the_independent_key(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, 'DATA', Path(directory)):
            key = app.generate_host_key()
            verifier = app.generate_host_key()
            app.save_hosts({'hosts': [dict(id='host', identity=key['identity'], host_key_alias='fixed',
                                           revocation={'state': 'unknown'})]})
            retry = dict(op='delete', host_id='host', verification_identity=verifier['identity'])
            def inspect(host, request):
                self.assertEqual(host['identity'], verifier['identity'])
                self.assertEqual(host['host_key_alias'], 'fixed')
                self.assertEqual(request['action'], 'website_presence')
                return {'presence': 'installed' if active else 'absent'}
            with patch.object(app, 'ssh_run', side_effect=inspect), patch.object(app, 'revoke_managed_key') as revoke:
                active = True
                with self.assertRaisesRegex(ValueError, '网站服务器'):
                    app.manage_hosts(retry)
                revoke.assert_not_called()
                active = False
                self.assertEqual(app.manage_hosts(retry)['hosts'], [])
                self.assertEqual(revoke.call_args.args[0]['identity'], verifier['identity'])
                self.assertTrue(Path(verifier['identity']).exists())

    def test_restricted_key_revocation_is_idempotent_and_preserves_other_keys(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)):
            key=app.generate_host_key();other=app.generate_host_key()
            home=Path(directory)/'remote';auth=home/'.ssh/authorized_keys';auth.parent.mkdir(parents=True)
            comment=other['public_key']+' mentions '+key['public_key']+'\n'
            auth.write_text(comment+'restrict,from="192.0.2.18",expiry-time="20270101000000Z" '+key['public_key']+'\n')
            actual=REAL_RUN
            def execute(args,**kwargs):
                if args[0]!='ssh':return actual(args,**kwargs)
                script=kwargs.pop('input').replace('Path.home()',f'Path({str(home)!r})')
                return actual([sys.executable,'-'],input=script,**kwargs)
            with patch.object(app.subprocess,'run',side_effect=execute):
                for _ in range(2):app.revoke_managed_key({'identity':key['identity'],'port':22,'host':'192.0.2.1','user':'root'},Path(key['identity']))
            self.assertEqual(auth.read_text(),comment)
            self.assertEqual(len(list((home/'.ssh/vps-control-revocations').glob('*.json'))),1)

    def test_archive_rejects_traversal_links_and_duplicate_certificates(self):
        for name,kind,duplicate in [('etc/letsencrypt/../../escape','file',False),('etc/letsencrypt/live/key','link',False),('etc/letsencrypt/live/key','file',True)]:
            with self.subTest(name=name,kind=kind,duplicate=duplicate):
                raw=io.BytesIO()
                with tarfile.open(fileobj=raw,mode='w:gz') as saved:
                    item=tarfile.TarInfo(name)
                    if kind=='link':item.type=tarfile.SYMTYPE;item.linkname='/etc/shadow'
                    for _ in range(2 if duplicate else 1):saved.addfile(item)
                with patch.object(backup_offsite,'decrypt_bytes',return_value=raw.getvalue()), \
                        patch.object(backup_offsite,'verify_archive',return_value={'ok':True}),self.assertRaises(ValueError):
                    rehearse_restore.build_payload(Path('unused'),b'binary')

    def test_authenticated_disaster_backup_builds_offline_payload_and_detects_tampering(self):
        sys.path.insert(0, str(app.BASE.parent.parent / 'work'))
        import deploy_web

        binary = bytearray(64)
        binary[:6] = b'\x7fELF\x02\x01'
        binary[18:20] = (62).to_bytes(2, 'little')
        runtime = {
            backup_offsite.DISASTER_BINARY: bytes(binary),
            'opt/vps-control/app.py': b'# released app',
            'opt/vps-control/hosted.py': b'# released hosted',
            'opt/vps-control/remote.py': b'# released remote',
            'opt/vps-control/web/index.html': b'<main>released panel</main>',
        }
        metadata = dict.fromkeys(backup_offsite.REQUIRED_BACKUP_MEMBERS, {})
        metadata.update({
            'etc/vps-control/state.json': {'private_key': 'fixture', 'endpoint': 'node.example.com', 'users': [{}]},
            'etc/vps-control/listener.json': {'port': 9443},
            'var/lib/vps-web/admin.json': hosted.password_record('fixture'),
            'var/lib/vps-web/hosts.json': {'hosts': [{'local': True, 'id': 'source'}]},
            'meta/dns-records.json': {'records': [{}, {}]},
            backup_offsite.DISASTER_MANIFEST: {
                'schema': 1, 'architecture': 'x86_64',
                'sha256': {name: hashlib.sha256(data).hexdigest() for name, data in runtime.items()},
            },
        })
        certificates = {}
        for name in ('cert', 'chain', 'fullchain', 'privkey'):
            for folder, suffix in (('live', ''), ('archive', '1')):
                certificates[f'etc/letsencrypt/{folder}/example.com/{name}{suffix}.pem'] = name.encode()
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode='w:gz') as archive:
            for name, content in {**{n: json.dumps(m).encode() for n, m in metadata.items()}, **runtime, **certificates}.items():
                member = tarfile.TarInfo(name)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        self.assertTrue(backup_offsite.verify_archive(raw.getvalue())['disaster_bundle'])
        partial = io.BytesIO()
        with tarfile.open(fileobj=partial, mode='w:gz') as archive:
            inventory = json.dumps({'services': {'vps-route-tuning.service': 'active'}}).encode()
            member = tarfile.TarInfo('meta/vps-inventory.json')
            member.size = len(inventory)
            archive.addfile(member, io.BytesIO(inventory))
        self.assertFalse(backup_offsite.verify_archive(partial.getvalue())['schema_checks']['route_tuning_complete'])

        with tempfile.TemporaryDirectory() as tmp, patch.object(app, 'DATA', Path(tmp)), \
                patch.object(app, 'original_admin_password', return_value='fixture'):
            passfile = app.DATA / 'backup-passphrase.txt'
            passfile.write_text('synthetic-passphrase\n')
            encrypted = app.DATA / 'disaster.enc'
            backup_offsite.encrypt_bytes(raw.getvalue(), passfile, encrypted, authenticated=True)
            with self.assertRaises(FileExistsError):
                backup_offsite.encrypt_bytes(b'different', passfile, encrypted, authenticated=True)
            payload = rehearse_restore.build_payload(encrypted, None)
            with tarfile.open(fileobj=io.BytesIO(payload)) as restored:
                self.assertEqual(restored.extractfile('xray').read(), bytes(binary))
                self.assertEqual(restored.extractfile('source/app.py').read(), runtime['opt/vps-control/app.py'])
                self.assertFalse(any(name.startswith('restock/') for name in restored.getnames()))
                self.assertEqual(restored.extractfile('disaster-architecture').read(), b'x86_64')
            source = {'id': 'source', 'host': '192.0.2.1', 'host_key_alias': 'source-pin'}
            target = {'id': 'target', 'name': '备用机', 'host': '192.0.2.2',
                      'host_key_alias': 'target-pin', 'port': 22, 'user': 'root'}
            transport = Mock()
            transport.run.return_value = Mock(returncode=0, stdout=b'{"state":"awaiting_verification"}\n')
            with patch.object(rehearse_restore, 'source_binary', side_effect=OSError('source offline')) as source_copy, \
                    patch.object(deploy_web, 'subprocess', transport), \
                    patch.object(app, 'ssh_command', return_value=['target-ssh']) as ssh_command, \
                    patch.object(deploy_web, 'verify', return_value={'https': True}):
                result = deploy_web.stage(source, target, encrypted, disaster=True, admin_password='fixture')
            self.assertEqual(result['restore']['state'], 'awaiting_verification')
            self.assertNotIn('restock_staged', result['restore'])
            source_copy.assert_not_called()
            ssh_command.assert_called_once_with(target)
            legacy = app.DATA / 'legacy.enc'
            backup_offsite.encrypt_bytes(raw.getvalue(), passfile, legacy)
            self.assertEqual(backup_offsite.decrypt_bytes(legacy, passfile), raw.getvalue())
            with self.assertRaisesRegex(ValueError, '完整性校验'):
                rehearse_restore.build_payload(legacy, None)
            corrupt = bytearray(encrypted.read_bytes())
            corrupt[-1] ^= 1
            encrypted.write_bytes(corrupt)
            with self.assertRaisesRegex(ValueError, '完整性校验'):
                rehearse_restore.build_payload(encrypted, None)

    def test_disaster_target_checks_architecture_without_restock_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'target'
            root.mkdir(parents=True)
            work = Path(tmp) / 'payload'
            work.mkdir(parents=True)
            (work / 'disaster-architecture').write_text(restore_service.platform.machine())
            restore_service.check_disaster_target(work, root)
            (work / 'disaster-architecture').write_text('mismatch-arch')
            with self.assertRaisesRegex(ValueError, '架构不同'):
                restore_service.check_disaster_target(work, root)
            self.assertFalse(hasattr(restore_service, 'stage_disaster_restock'))
            self.assertFalse(hasattr(restore_service, 'RESTOCK_FILES'))

    def test_disaster_verification_checks_all_four_subscription_exports(self):
        host, user = 'node.example.test', 'fixture-user'
        uri = b'vless://fixture-user@node.example.test:443'
        entry = {'type': 'vless', 'server': host, 'uuid': user}
        bodies = {'vless': uri, 'shadowrocket': base64.b64encode(uri),
                  'mihomo': json.dumps({'proxies': [entry]}).encode(),
                  'singbox': json.dumps({'outbounds': [entry]}).encode()}
        for fmt, body in bodies.items():
            with self.subTest(format=fmt):
                self.assertTrue(verify_site.check_subscription(body, fmt, user, host))
                self.assertFalse(verify_site.check_subscription(body, fmt, user, 'wrong.example.test'))

    def test_dual_stack_subscription_strict_members_and_shadowrocket_fallback(self):
        user = {"id": "fixture-user", "name": "user"}
        node = dict(endpoint="node.example.test", ipv6_endpoint="v6.example.test", name="node",
                    port=8443, sni="tls.example.test", public_key="key", short_id="abc",
                    public_ipv4="8.8.8.8", public_ipv6="2606:4700:4700::1111")
        def valid(body, fmt="shadowrocket", expected=node):
            if fmt == "shadowrocket":
                body = base64.b64encode(body)
            return verify_site.check_subscription(body, fmt, user["id"], expected["endpoint"],
                                                  node=expected, domain="example.test")
        raw = ("\n".join(app.client_export.share_uris(node, user)) + "\n").encode()
        direct = raw.replace(b"node.example.test", b"8.8.8.8").replace(b"v6.example.test", b"[2606:4700:4700::1111]")
        first, second = direct.splitlines()
        for ipv4, ipv6 in ((True, True), (True, False), (False, True), (False, False)):
            lines = [first if ipv4 else raw.splitlines()[0], second if ipv6 else raw.splitlines()[1]]
            self.assertTrue(valid(b"\n".join(lines)))
        self.assertTrue(valid(raw, "vless"))
        self.assertFalse(valid(direct, "vless"))
        for bad in (first, direct + first, second + b"\n" + first, first + b"\n" + first,
                    direct.replace(b"8.8.8.8", b"1.1.1.1"), direct.replace(b"::1111", b"::1112"),
                    direct.replace(b":8443", b":443"), direct.replace(b"tls.example", b"other.example"),
                    first + b"\n" + second.replace(b"fixture-user", b"another"),
                    direct.replace(b"@8.8.8.8", b"@8.8.8.8@8.8.8.8")):
            self.assertFalse(valid(bad))
        self.assertFalse(valid(direct, expected=dict(node, endpoint="custom.example.test")))
        self.assertFalse(valid(direct, expected=dict(node, ipv6_endpoint="custom6.example.test")))
        self.assertFalse(valid(direct, expected=dict(node, public_ipv6="")))
        self.assertFalse(valid(direct, expected=dict(node, public_ipv4="")))
        for fmt, key in (("mihomo", "proxies"), ("singbox", "outbounds")):
            body = getattr(app, fmt + "_profile")(node, user).encode()
            self.assertTrue(valid(body, fmt))
            self.assertFalse(valid(body.replace(b"node.example.test", b"8.8.8.8"), fmt))
            config = json.loads(body)
            config[key][1]["uuid"] = "other"
            self.assertFalse(valid(json.dumps(config).encode(), fmt))
            config[key].pop(1)
            self.assertFalse(valid(json.dumps(config).encode(), fmt))

    def test_site_verifier_consumes_actual_exports_and_rejects_stale_archive_addresses(self):
        user = dict(id="user", name="user", enabled=True, subscription_token="fixture")
        node = dict(endpoint="node.example.test", ipv6_endpoint="v6.example.test", name="node",
                    port=443, sni="tls.example.test", public_key="key", short_id="abc",
                    public_ipv4="8.8.8.8", public_ipv6="2606:4700:4700::1111", users=[user])
        archive = dict(node, public_ipv4="1.1.1.1")
        seen = []
        class OfflineHTTPS:
            def __init__(self, *args, **kwargs):
                pass
            def request(self, method, path, *args):
                self.path = path
            def getresponse(self):
                body = b"{}"
                status = 200
                if self.path == "/panel/api/login":
                    body = b'{"data":{"csrf":"fixture"}}'
                elif self.path == "/panel/":
                    body = b"data-enroll-step guide-start-command"
                elif self.path == "/panel/api/parse-host":
                    status = 403
                elif self.path.startswith("/sub/fixture?format="):
                    fmt = self.path.split("=")[1]
                    seen.append(fmt)
                    body = hosted._format_subscription(node, fmt)[0]
                return Mock(status=status, read=lambda: body, getheaders=lambda: [("Set-Cookie", "sid=test")])
            def close(self):
                pass
        with patch.object(verify_site.http.client, "HTTPSConnection", OfflineHTTPS), \
                patch.dict(app.os.environ, VPS_CONTROL_ORIGIN="https://example.test"):
            result = verify_site.verify_site("8.8.8.8", archive, "pw", "example.test", all_formats=True,
                                           subscriptions=[(user, dict(node))])
            self.assertEqual(result["subscriptions"], 1)
            self.assertEqual(seen, ["vless", "shadowrocket", "mihomo", "singbox"])
            node["public_ipv4"] = archive["public_ipv4"]
            with self.assertRaisesRegex(RuntimeError, "shadowrocket"):
                verify_site.verify_site("8.8.8.8", archive, "pw", "example.test", all_formats=True)

    def test_verify_binds_external_routes_to_each_destination(self):
        with patch.object(sys, "path", [str(app.BASE.parent.parent / "work"), *sys.path]):
            import deploy_web
        target = dict(id="new", host="8.8.8.8")
        ext = dict(id="other", host="1.1.1.1")
        def user(uid, token):
            return dict(id=uid, enabled=True, subscription_token=token)
        local_user, routed_user, external_user = user("a", "local"), user("b", "routed"), user("a", "external")
        local = dict(endpoint="node.example.test", ipv6_endpoint="v6.example.test", port=443,
                     users=[local_user, routed_user])
        external = dict(endpoint="other.example.test", port=8443, users=[external_user, routed_user])
        def route(u, hid, endpoint):
            return dict(source_id="new", host_id=hid, endpoint=endpoint,
                        token_hash=hashlib.sha256(u["subscription_token"].encode()).hexdigest())
        plan = dict(sub_host=dict(host_id="other", endpoint="default.example.test"),
                    routes={"a": route(local_user, "new", local["endpoint"]),
                            "b": route(routed_user, "other", "other.example.test")})
        def ssh(host, req):
            if req["action"] == "backup":
                self.assertEqual(host, ext)
                return external
            if req["action"] == "status":
                return dict(node=dict(local if host == target else external, public_ipv4=host["host"],
                                      public_ipv6="2606:4700:4700::1111" if host == target else ""))
            self.assertEqual(req["action"], "inspect_retirement")
            return dict(services_active=True)
        with patch.object(deploy_web, "snapshot", return_value=(local, "pw", "example.test", local["endpoint"])), \
                patch.object(deploy_web, "verify_site", return_value={}) as check, \
                patch.object(app, "host_by_id", return_value=ext), patch.object(app, "ssh_run", side_effect=ssh), \
                patch.object(app, "probe", return_value={"exit_ip": target["host"]}), \
                patch.object(app, "ssh_command", return_value=["ssh"]), \
                patch.object(subprocess, "run", side_effect=[Mock(stdout="other"), Mock(returncode=0, stdout="enabled\n"*3)]):
            deploy_web.verify(target, None, plan=plan)
            with patch.object(app, "ssh_run", return_value={"node": dict(local, public_ipv4="1.1.1.1")}):
                with self.assertRaisesRegex(ValueError, "选定地址"):
                    deploy_web.verify(target, None, plan=dict(plan, default_external_users=external["users"]))
            check.assert_called_once()
        self.assertTrue(check.call_args.kwargs["all_formats"])
        subscriptions = check.call_args.kwargs["subscriptions"]
        actual = {u["subscription_token"]: (n["endpoint"], n.get("ipv6_endpoint"), n["port"]) for u, n in subscriptions}
        self.assertEqual(len(subscriptions), 3)
        self.assertEqual({u["subscription_token"]: n["public_ipv4"] for u, n in subscriptions},
                         {"local": "8.8.8.8", "routed": "1.1.1.1", "external": "1.1.1.1"})
        self.assertEqual(actual, {"local": ("node.example.test", "v6.example.test", 443),
                                  "routed": ("other.example.test", None, 8443),
                                  "external": ("default.example.test", None, 8443)})

    def test_persistent_restore_refuses_an_existing_service_before_writes(self):
        with patch.object(restore_service.os,'geteuid',return_value=0), \
                patch.object(restore_service.platform,'freedesktop_os_release',return_value={'PRETTY_NAME':'Debian GNU/Linux 13'}), \
                patch.object(restore_service.Path,'exists',return_value=True), \
                patch.object(restore_service.tempfile,'mkdtemp') as write:
            with self.assertRaisesRegex(ValueError,'拒绝覆盖'):restore_service.check_empty()
            write.assert_not_called()

    def test_https_readiness_retries_startup_errors_and_rejects_failure(self):
        with patch.object(restore_service.http.client,'HTTPSConnection') as connect, \
                patch.object(restore_service.time,'sleep'):
            connect.return_value.getresponse.side_effect=[Mock(status=502),Mock(status=200)]
            restore_service.local_https_ready()
            self.assertEqual(connect.return_value.close.call_count,2)
            connect.return_value.getresponse.side_effect=OSError('starting')
            with self.assertRaisesRegex(RuntimeError,'HTTPS 未就绪'):
                restore_service.local_https_ready()
            self.assertEqual(connect.return_value.close.call_count,8)

    def test_first_website_password_can_be_used_by_later_migration(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)):
            app.remote.atomic(Path(directory)/'first-website-new.txt',{'password':'new-admin-password'})
            record=hosted.password_record('new-admin-password')
            self.assertEqual(app.original_admin_password('new',record),'new-admin-password')
            with self.assertRaisesRegex(ValueError,'原管理员密码'):
                app.original_admin_password('other',record)

    def test_first_website_refuses_existing_site_before_running_commands(self):
        script=(app.BASE.parent/'vps-backup/bootstrap_service.py').read_text()
        with patch.object(Path,'exists',return_value=True),patch.object(subprocess,'run') as run:
            with self.assertRaisesRegex(ValueError,'拒绝初始化'):
                exec(compile(script,'bootstrap_service.py','exec'),{})
            run.assert_not_called()

    def test_first_website_accepts_isolated_domain_for_dns_check(self):
        # Parameterized domain must drive the DNS prerequisite, not hardcoded example.com.
        import urllib.request, socket, platform
        script=(app.BASE.parent/'vps-backup/bootstrap_service.py').read_text()
        queried=[]
        class FakeSock:
            def __enter__(self): return self
            def __exit__(self,*a): return False
            def bind(self,*a): pass
        def fake_urlopen(req,timeout=None):
            url=req if isinstance(req,str) else req.full_url
            queried.append(url.split('name=')[1].split('&')[0])
            return io.BytesIO(json.dumps({'Answer':[{'type':1,'data':'192.0.2.9'}]}).encode())
        injected={'TARGET':{'host':'192.0.2.9'},'ARCHIVE':'','PASSWORD':'x','VALIDATE_ONLY':True,
                  'DOMAIN':'test.example.com','NODE_DOMAIN':'node-test.example.com'}
        with patch.object(Path,'exists',return_value=False), \
             patch.object(Path,'is_file',return_value=True), \
             patch.object(Path,'read_text',return_value='{"port":443}'), \
             patch.object(platform,'freedesktop_os_release',return_value={'PRETTY_NAME':'Debian GNU/Linux 13 (trixie)'}), \
             patch.object(socket,'socket',return_value=FakeSock()), \
             patch.object(urllib.request,'urlopen',side_effect=fake_urlopen):
            with self.assertRaises(SystemExit) as caught:
                exec(compile(script,'bootstrap_service.py','exec'),injected)
        self.assertEqual(caught.exception.code,0)
        self.assertEqual(queried,['test.example.com','node-test.example.com'])

    def test_restore_does_not_silently_lose_cross_host_subscription_assignments(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(restore_service,'check_empty'), \
                patch.object(restore_service.tempfile,'mkdtemp') as write:
            work=Path(directory);saved=work/'snapshot/var/lib/vps-web';saved.mkdir(parents=True)
            (saved/'subscription-routes.json').write_text('{"user":{"host_id":"remote"}}')
            with self.assertRaisesRegex(ValueError,'拒绝静默丢弃'):
                restore_service.restore(work,{})
            write.assert_not_called()

    def test_retirement_retry_uses_independent_key_only_from_mac(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':''}), \
                patch.object(app,'retirement_check',return_value={'ready_for_review':False}) as check, \
                patch.object(app,'migration_report',return_value=None), \
                patch.object(app,'encrypted_key_copies',return_value={'ok':False,'detail':'missing'}), \
                patch.object(app,'ssh_run',return_value={}) as ssh:
            identity=Path(directory)/'rescue-key';identity.write_text('test')
            source={'id':'old','host':'192.0.2.1','identity':'original'}
            target={'id':'new','host':'192.0.2.2'}
            app.retirement_workflow(source,target,verification_identity=str(identity))
            self.assertEqual(check.call_args.args[0]['identity'],str(identity.resolve()))
            self.assertEqual(ssh.call_args_list[0].args[0]['identity'],str(identity.resolve()))
            self.assertEqual(source['identity'],'original')
            with patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':'https://example.com'}), \
                    self.assertRaisesRegex(ValueError,'Mac 本地'):
                app.retirement_workflow(source,target,verification_identity=str(identity))

    def test_migration_persists_stages_and_resumes_with_verification_only(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app,'DATA',Path(directory)), \
                patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':''}), \
                patch.object(app,'ssh_run',return_value={'installed':False,'active':False,'presence':'absent'}):
            app.runtime_env.save_site_config(Path(directory), domain='example.com')
            archive=Path(directory)/'backup.enc';archive.write_bytes(b'encrypted')
            subscription=Path(directory)/'subscription-host.json';subscription.write_text('{"host_id":"old"}')
            source={'id':'old','host':'192.0.2.18','port':2222,'host_key_alias':'old-pin'}
            target={'id':'new','host':'1.1.1.1','port':22,'host_key_alias':'new-pin'}
            responses=[Mock(returncode=0,stdout='{"checks":["isolation"]}'),
                       Mock(returncode=0,stdout='{"restore":{"backup":"remote-backup"},"checks":{"exit_ip":"1.1.1.1"}}'),
                       Mock(returncode=0,stdout='{"checks":{"exit_ip":"1.1.1.1"}}')]
            def wait():
                until=time.monotonic()+4
                while str(app.migration_path(source,target)) in app.MIGRATION_THREADS and time.monotonic()<until:time.sleep(.01)
                self.assertNotIn(str(app.migration_path(source,target)),app.MIGRATION_THREADS)
            with patch.object(app,'verified_offsite_backup',return_value={'archive':str(archive),'member_count':37}), \
                    patch.object(app.subprocess,'run',side_effect=responses) as run:
                app.start_website_migration(source,target);wait()
                report=app.migration_report(source,target)
                self.assertEqual(report['state'],'awaiting_confirmation')
                self.assertEqual(report['phase'],'confirm_cutover')
                app.start_website_migration(source,target);wait()
                self.assertEqual([call.args[0][-1] for call in run.call_args_list],['rehearse','stage','verify'])
            self.assertEqual(json.loads(subscription.read_text()),{'host_id':'old'})
            target['host_key_alias']='changed'
            with self.assertRaisesRegex(ValueError,'参数已变更'):app.migration_report(source,target)

    def test_retirement_cannot_revoke_while_dns_still_points_to_source(self):
        source={'id':'old','host':'192.0.2.18','port':2222};target={'id':'new','host':'1.1.1.1','port':22}
        with patch.object(app,'retirement_check',return_value={'ready_for_review':False}), \
                patch.object(app,'migration_report',return_value=None), \
                patch.object(app,'encrypted_key_copies',return_value={'ok':False,'detail':'missing'}), \
                patch.object(app,'ssh_run',return_value={}),patch.object(app,'revoke_managed_key') as revoke:
            with self.assertRaisesRegex(ValueError,'阻塞项'):
                app.retirement_workflow(source,target,revoke=True,copies_confirmed=True)
            revoke.assert_not_called()

    def test_node_only_target_allowed_to_upgrade_and_self_route_accepted(self):
        with patch.object(restore_service.os, 'geteuid', return_value=0), \
                patch.object(restore_service.platform, 'freedesktop_os_release', return_value={'PRETTY_NAME': 'Debian GNU/Linux 13 (trixie)'}):
            def fake_exists(path_self):
                return str(path_self) == '/etc/vps-control/state.json'
            with patch.object(restore_service.Path, 'exists', fake_exists):
                restore_service.check_empty(allow_node_upgrade=True, check_ports=False)
                with self.assertRaisesRegex(ValueError, '拒绝覆盖'):
                    restore_service.check_empty(allow_node_upgrade=False, check_ports=False)

        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)
            cfg=work/'snapshot'/'var'/'lib'/'vps-web'
            cfg.mkdir(parents=True)
            (cfg/'subscription-routes.json').write_text(json.dumps({'u1':{'host_id':'other'}}))
            target={'id':'dg','host':'1.1.1.1','port':22,'user':'root'}

            with patch.object(restore_service,'check_empty'):
                with self.assertRaisesRegex(ValueError,'拒绝静默丢弃'):
                    restore_service.restore(work,target)
                (cfg/'subscription-routes.json').write_text(json.dumps({'u1':{'host_id':'dg'}}))
                with self.assertRaisesRegex(ValueError,'备份缺少完整证书'):
                    restore_service.restore(work,target)

        source={'id':'phx','host':'192.0.2.18','port':2222,'user':'root','host_key_alias':'phx-pin'}
        target={'id':'dg','host':'1.1.1.1','port':22,'user':'root','host_key_alias':'dg-pin'}
        def fake_start_ssh(_host,payload):
            act=payload['action']
            if act=='inspect_migration':
                return {'installed':True,'active':True}
            if act=='website_presence':
                return {'presence':'absent'}
            return {}

        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':''}), \
                patch.object(app,'DATA',Path(tmp)), \
                patch.object(app,'ssh_run',side_effect=fake_start_ssh):
            app.runtime_env.save_site_config(Path(tmp), domain='example.com')
            archive=Path(tmp)/'backup.enc';archive.write_bytes(b'encrypted')
            responses=[Mock(returncode=0,stdout='{"checks":["isolation"]}'),
                       Mock(returncode=0,stdout='{"restore":{"backup":"remote-backup"},"checks":{"exit_ip":"1.1.1.1"}}')]
            with patch.object(app,'verified_offsite_backup',return_value={'archive':str(archive),'member_count':37}), \
                    patch.object(app.subprocess,'run',side_effect=responses):
                app.start_website_migration(source,target)
                until=time.monotonic()+4
                while str(app.migration_path(source,target)) in app.MIGRATION_THREADS and time.monotonic()<until:
                    time.sleep(.01)
                report=app.migration_report(source,target)
            self.assertEqual(report['state'],'awaiting_confirmation')
            self.assertEqual(report['phase'],'confirm_cutover')

    def test_restore_service_main_and_rehearsal_allow_node_only_upgrade(self):
        import restore_on_target
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(restore_service.os, 'geteuid', return_value=0), \
                patch.object(restore_service.platform, 'freedesktop_os_release', return_value={'PRETTY_NAME': 'Debian GNU/Linux 13 (trixie)'}):
            def fake_exists(path_self):
                return str(path_self) == '/etc/vps-control/state.json'
            real_tempdir = tempfile.TemporaryDirectory
            with patch.object(restore_service.Path, 'exists', fake_exists), \
                    patch.object(restore_service, 'check_empty', wraps=restore_service.check_empty) as checked, \
                    patch.object(restore_service.tempfile, 'TemporaryDirectory', side_effect=lambda **kw: real_tempdir(dir=tmp)) as _, \
                    patch.object(restore_service, 'restore') as do_restore:
                raw = io.BytesIO()
                with tarfile.open(fileobj=raw, mode='w') as tf:
                    info = tarfile.TarInfo('target.json')
                    data = b'{"id":"dg","host":"1.1.1.1","port":22,"user":"root"}'
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
                with patch.object(restore_service.sys, 'stdin', Mock(buffer=io.BytesIO(raw.getvalue()))):
                    restore_service.main()
                checked.assert_called_once_with(allow_node_upgrade=True, check_ports=False)
                do_restore.assert_called_once()

            with patch.object(restore_on_target.os, 'geteuid', return_value=0), \
                    patch.object(restore_on_target.Path, 'exists', fake_exists), \
                    patch.object(restore_on_target.subprocess, 'run', side_effect=RuntimeError('stop_after_check')):
                with self.assertRaisesRegex(RuntimeError, 'stop_after_check'):
                    restore_on_target.main()

            def site_exists(path_self):
                return str(path_self) in ('/etc/vps-control/state.json', '/opt/vps-control')
            with patch.object(restore_on_target.os, 'geteuid', return_value=0), \
                    patch.object(restore_on_target.Path, 'exists', site_exists):
                with self.assertRaisesRegex(RuntimeError, '目标机已有网站'):
                    restore_on_target.main()

    def test_self_route_and_old_local_collapse_without_self_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp) / 'snapshot'
            web = saved / 'var/lib/vps-web'
            node = saved / 'etc/vps-control'
            web.mkdir(parents=True); node.mkdir(parents=True)
            (web / 'hosts.json').write_text(json.dumps({
                'hosts': [
                    {'id': 'phx', 'host': '192.0.2.18', 'local': True},
                    {'id': 'dg', 'host': '1.1.1.1'},
                ]
            }))
            (node / 'state.json').write_text(json.dumps({'endpoint': 'node.example.com'}))
            (web / 'subscription-host.json').write_text(json.dumps({'host_id': 'dg', 'endpoint': '1.1.1.1'}))
            (web / 'subscription-routes.json').write_text(json.dumps({
                'u1': {'host_id': 'dg', 'source_id': 'phx', 'endpoint': '1.1.1.1', 'token_hash': 'h1'}
            }))
            target = {'id': 'dg', 'host': '1.1.1.1', 'port': 22, 'user': 'root'}
            plan = restore_service.plan_subscription_migration(saved, target)
            self.assertEqual(plan['external_host_ids'], [])
            self.assertIsNone(plan['sub_host'])
            self.assertEqual(plan['routes'], {})
            self.assertEqual(plan['collapsed_user_ids'], ['u1'])

            (web / 'subscription-routes.json').write_text(json.dumps({
                'u1': {'host_id': 'dg', 'source_id': 'third', 'endpoint': '1.1.1.1', 'token_hash': 'h1'}
            }))
            plan2 = restore_service.plan_subscription_migration(saved, target)
            self.assertEqual(plan2['external_host_ids'], ['third'])

    def test_node_only_upgrade_rollback_restores_original_node_and_cleans_partial_web(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'work'
            saved = work / 'snapshot'
            (saved / 'etc/letsencrypt/live/example.com').mkdir(parents=True)
            for name in ('cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem'):
                (saved / 'etc/letsencrypt/live/example.com' / name).write_text('x')
            (saved / 'var/lib/vps-web').mkdir(parents=True)
            (saved / 'var/lib/vps-web/hosts.json').write_text(json.dumps({'hosts': [{'id': 'phx', 'local': True}]}))
            (saved / 'etc/vps-control').mkdir(parents=True)
            (saved / 'etc/vps-control/state.json').write_text(json.dumps({'endpoint': 'node.example.com', 'version': 'v26.11.9'}))

            backup_dir = Path(tmp) / 'backup'
            (backup_dir / 'etc/vps-control').mkdir(parents=True)
            (backup_dir / 'etc/vps-control/state.json').write_text('orig-state')

            orig_path = restore_service.Path
            tmp_root = orig_path(tmp)
            tmp_resolved = tmp_root.resolve()
            fake_root = tmp_root / 'rootfs'
            (fake_root / 'usr/sbin').mkdir(parents=True)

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
                    rel = str(candidate).lstrip('/')
                    return fake_root / rel if rel else fake_root
                return candidate

            target = {'id': 'dg', 'host': '1.1.1.1', 'port': 22, 'user': 'root'}
            fake_packages = Path(tmp) / 'packages'
            (fake_packages / 'etc/nginx').mkdir(parents=True)
            with patch.object(restore_service, 'Path', side_effect=_isolated_path), \
                    patch.object(restore_service, 'is_node_only_upgrade', return_value=True), \
                    patch.object(restore_service, 'check_empty'), \
                    patch.object(restore_service.tempfile, 'mkdtemp', return_value=str(backup_dir)), \
                    patch.object(restore_service, 'run', side_effect=lambda *a, **kw: None), \
                    patch.object(restore_service.pwd, 'getpwnam', side_effect=RuntimeError('boom_midway')), \
                    patch.object(restore_service.shutil, 'copy2'), \
                    patch.object(restore_service.shutil, 'rmtree') as rmtree, \
                    patch.object(restore_service.shutil, 'copytree') as copytree, \
                    patch.object(restore_service.subprocess, 'run') as sub_run:
                with self.assertRaisesRegex(RuntimeError, 'boom_midway'):
                    restore_service.restore(work, target)
            self.assertFalse((fake_root / 'usr/sbin/policy-rc.d').exists())
            self.assertTrue(any(c.args[0] == ['systemctl', 'disable', '--now', 'vps-web', 'vps-xray', 'nginx'] for c in sub_run.call_args_list))
            self.assertTrue(any(c.args[0] == '/opt/vps-control' for c in rmtree.call_args_list))
            self.assertTrue(any(c.args[0] == '/var/lib/vps-web' for c in rmtree.call_args_list))
            self.assertTrue(any(c.args[1] == '/etc/vps-control' for c in copytree.call_args_list))

    def test_three_vps_cross_host_migration_grants_verifies_and_rolls_back_on_failure(self):
        deploy_path = app.BASE.parent.parent / 'work'
        sys.path.insert(0, str(deploy_path))
        import deploy_web
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            tok1 = 'T' * 43
            tok2 = 'U' * 43
            tok_hash2 = hashlib.sha256(tok2.encode()).hexdigest()

            hosts_data = {
                'hosts': [
                    {'id': 'phx', 'name': 'Site A', 'host': '192.0.2.18', 'port': 2222, 'user': 'root', 'identity': '/tmp/phx', 'host_key_alias': 'phx-pin'},
                    {'id': 'dg', 'name': 'Site B', 'host': '1.1.1.1', 'port': 22, 'user': 'root', 'identity': '/tmp/dg', 'host_key_alias': 'dg-pin'},
                    {'id': 'tokyo', 'name': 'Tokyo', 'host': '203.0.113.88', 'port': 22, 'user': 'root', 'identity': '/tmp/tyo', 'host_key_alias': 'tyo-pin',
                     'web_access': {'panel_id': 'phx', 'target_id': 'tokyo', 'state': 'authorized'}},
                ]
            }

            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode='w:gz') as tf:
                def add_json(name, obj):
                    b = json.dumps(obj).encode()
                    info = tarfile.TarInfo(name)
                    info.size = len(b)
                    tf.addfile(info, io.BytesIO(b))
                add_json('var/lib/vps-web/hosts.json', {'hosts': [{'id': 'phx', 'local': True}]})
                add_json('var/lib/vps-web/admin.json', hosted.password_record('InitPass1234'))
                add_json('var/lib/vps-web/subscription-routes.json', {
                    'uid2': {'host_id': 'tokyo', 'source_id': 'phx', 'endpoint': '203.0.113.88', 'token_hash': tok_hash2}
                })
                add_json('etc/vps-control/state.json', {
                    'endpoint': 'node.example.com', 'version': 'v26.11.9', 'private_key': 'PRIV',
                    'users': [
                        {'id': 'uid1', 'enabled': True, 'subscription_token': tok1},
                        {'id': 'uid2', 'enabled': True, 'subscription_token': tok2},
                    ]
                })
                add_json('etc/vps-control/listener.json', {'port': 9443})
                add_json('etc/vps-control/xray.json', {})
                add_json('meta/dns-records.json', {'records': [{}, {}]})
                add_json('meta/vps-inventory.json', {})
                for req in ('etc/nginx/nginx.conf', 'etc/nginx/conf.d/vps-site.conf', 'etc/nginx/streams-enabled/vps-stream.conf',
                            'etc/systemd/system/vps-web.service', 'etc/systemd/system/vps-xray.service',
                            'usr/local/sbin/vps-control-helper', 'etc/sudoers.d/vps-control-web'):
                    add_json(req, {})

            archive = data_dir / 'test.enc'
            archive.write_bytes(b'enc')
            (data_dir / 'backup-passphrase.txt').write_text('pass\n')
            tokyo_users = [{'id': 'uid2', 'enabled': True, 'subscription_token': tok2}]

            def fake_ssh(host, req):
                if host['id'] == 'tokyo' and req.get('action') == 'backup':
                    return {'users': tokyo_users}
                if host['id'] == 'dg' and req.get('action') == 'inspect_retirement':
                    return {'services_active': True, 'local_subscription': True}
                return {}

            with patch.object(app, 'DATA', data_dir), \
                    patch.object(backup_offsite, 'decrypt_bytes', return_value=raw.getvalue()), \
                    patch.object(app, 'original_admin_password', return_value='InitPass1234'), \
                    patch.object(app, 'ssh_run', side_effect=fake_ssh):
                app.save_hosts(hosts_data)
                plan = deploy_web.inspect_cross_host_plan(archive, hosts_data['hosts'][1])
                self.assertEqual(plan['external_host_ids'], ['tokyo'])
                self.assertEqual(plan['routes']['uid2']['source_id'], 'dg')
                self.assertEqual(plan['routes']['uid2']['host_id'], 'tokyo')

                # Mismatched token must fail fast before any mutation
                tokyo_users[0]['subscription_token'] = 'Z' * 43
                with self.assertRaisesRegex(ValueError, '令牌与原站路由哈希不匹配'):
                    deploy_web.inspect_cross_host_plan(archive, hosts_data['hosts'][1])
                tokyo_users[0]['subscription_token'] = tok2

                # Stage success path: grants independent key to new panel, writes routes, verifies endpoints
                with patch.object(rehearse_restore, 'source_binary', return_value=b'xray-bin'), \
                        patch.object(rehearse_restore, 'build_payload', return_value=b'payload') as bp, \
                        patch.object(deploy_web.subprocess, 'run', return_value=Mock(returncode=0, stdout=json.dumps({'state': 'awaiting_verification'}).encode())), \
                        patch.object(web_access, 'grant_for_migration', return_value={'authorized': True, 'public_key': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest'}) as grant_mig, \
                        patch.object(deploy_web, 'write_remote_subscription_files') as write_routes, \
                        patch.object(deploy_web, 'verify', return_value={'https': True, 'subscriptions': 2, 'exit_ip': '1.1.1.1'}):
                    out = deploy_web.stage(hosts_data['hosts'][0], hosts_data['hosts'][1], archive)
                    self.assertEqual(bp.call_args.kwargs['cross_host_plan'], {'mode': 'stage', 'target_id': 'dg', 'external_host_ids': ['tokyo']})
                    grant_mig.assert_called_once()
                    write_routes.assert_called_once()
                    self.assertEqual(out['restore']['cross_host_grants'], ['tokyo'])
                    # Original Mac web_access pointing to phx must remain untouched!
                    self.assertEqual(app.host_by_id('tokyo')['web_access']['panel_id'], 'phx')

                # Stage failure path: rolls back remote routes and newly granted key
                with patch.object(rehearse_restore, 'source_binary', return_value=b'xray-bin'), \
                        patch.object(rehearse_restore, 'build_payload', return_value=b'payload'), \
                        patch.object(deploy_web.subprocess, 'run', return_value=Mock(returncode=0, stdout=json.dumps({'state': 'awaiting_verification'}).encode())), \
                        patch.object(web_access, 'grant_for_migration', return_value={'authorized': True, 'public_key': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest'}), \
                        patch.object(deploy_web, 'write_remote_subscription_files'), \
                        patch.object(deploy_web, 'verify', side_effect=RuntimeError('sub_verify_failed')), \
                        patch.object(deploy_web, 'clear_remote_subscription_files') as clear_routes, \
                        patch.object(web_access, 'rollback_migration_grant') as rb_grant:
                    with self.assertRaisesRegex(RuntimeError, '已回退新站跨机路由与临时授权'):
                        deploy_web.stage(hosts_data['hosts'][0], hosts_data['hosts'][1], archive)
                    clear_routes.assert_called_once()
                    rb_grant.assert_called_once()

    def test_rehearsal_panel_assertions_match_hosted_index_html(self):
        import re
        import restore_on_target
        import verify_site
        raw_html = (app.BASE / 'web/index.html').read_text(encoding='utf-8')
        hosted_html = re.sub(r'<form id="host-form".*?</form>', '', raw_html, count=1, flags=re.S)
        hosted_bytes = hosted_html.encode('utf-8')
        # Ensure restore_on_target.py isolated() assertion matches hosted HTML
        self.assertIn(b'data-enroll-step', hosted_bytes)
        self.assertNotIn(b'id="host-form"', hosted_bytes)
        self.assertIn(b'guide-start-command', hosted_bytes)
        rehearsal_src = Path(restore_on_target.__file__).read_text(encoding='utf-8')
        self.assertNotIn('id="host-guide"', rehearsal_src)
        self.assertNotIn('data-auth-mode="password"', rehearsal_src)
        # Ensure verify_site.py assertions also align
        verify_src = Path(verify_site.__file__).read_text(encoding='utf-8')
        self.assertIn("b'data-enroll-step'", verify_src)
        self.assertIn("b'guide-start-command'", verify_src)

    def test_handover_stops_before_demotion_when_target_cleanup_fails(self):
        source = {"id": "old", "host": "192.0.2.1"}
        target = {"id": "new", "host": "192.0.2.2"}
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Mock(DATA=Path(tmp))
            ctx.cleanup_target_after_cutover.side_effect = TimeoutError("target timed out")
            report = app.migration_ops.handover_after_cutover(ctx, source, target)
            self.assertFalse(report["ok"])
            self.assertIn("error", report["target_cleanup"])
            self.assertNotIn("restock", report)
            ctx.demote_source_to_clean_node.assert_not_called()
            ctx.transfer_node_grants_after_cutover.assert_not_called()

            ctx = Mock(DATA=Path(tmp))
            ctx.transfer_node_grants_after_cutover.return_value = {"errors": [], "granted": []}
            report = app.migration_ops.handover_after_cutover(ctx, source, target)
            self.assertTrue(report["ok"])
            self.assertNotIn("restock", report)
            ctx.demote_source_to_clean_node.assert_called_once_with(source)

    def test_dual_stack_cutover_checks_service_and_rolls_back_aaaa_before_handover(self):
        import migration_ops as ops
        target = {'host': '1.1.1.1'}
        source = {'host': '192.0.2.18'}
        ip6 = '2606:4700:4700::1111'
        old = '2606:4700:4700::1001'
        info = dict(services_active=True, ipv6_endpoint='v6.example.com', public_ipv6=ip6,
                    route_tuning_active=True, route_tuning_sha256='hash')
        ctx = Mock()
        ctx.subprocess = subprocess
        ctx.ssh_command.return_value = ['ssh']
        ctx.public_addresses.side_effect = lambda name: {ip6 if name.startswith('v6.') else target['host']}
        ctx.migration_report.side_effect = lambda *args: {'state': 'awaiting_confirmation'}
        ctx.ssh_run.side_effect = lambda h, req: info if h == target else dict(info, public_ipv6=old, route_tuning_active=True)
        cfg = {'secret_id': 'sid', 'secret_key': 'key', 'domain': 'example.com'}
        with patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': ''}), \
                patch.object(ops.dnspod, 'load_config', return_value=cfg), \
                patch.object(ops.dnspod, 'switch_aaaa_record', return_value={'previous': [old], 'changed': [1]}) as aaaa, \
                patch.object(ops.dnspod, 'switch_a_records', side_effect=RuntimeError('A failed')) as a, \
                patch.object(subprocess, 'run', return_value=Mock(returncode=0, stdout='enabled')), \
                patch.object(ops.runtime_env, 'atomic_write_json'):
            info['route_tuning_active'] = False
            with self.assertRaisesRegex(RuntimeError, '路由'):
                ops.confirm_website_cutover(ctx, source, target)
            info.update(route_tuning_active=True, public_ipv6='')
            with self.assertRaisesRegex(ValueError, 'IPv6'):
                ops.confirm_website_cutover(ctx, source, target)
            aaaa.assert_not_called()
            a.assert_not_called()
            info['public_ipv6'] = ip6
            with patch.object(subprocess, 'run', return_value=Mock(returncode=1, stdout='', stderr='failed')):
                with self.assertRaisesRegex(RuntimeError, 'certbot'):
                    ops.confirm_website_cutover(ctx, source, target)
            aaaa.assert_not_called()
            a.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, 'A failed'):
                ops.confirm_website_cutover(ctx, source, target)
            self.assertEqual([c.args[2] for c in aaaa.call_args_list], [ip6, old])
            self.assertEqual(aaaa.call_args.kwargs['expected_current'], ip6)
            aaaa.return_value['previous'] = []
            with self.assertRaisesRegex(RuntimeError, 'A failed'):
                ops.confirm_website_cutover(ctx, source, target)
            self.assertIsNone(aaaa.call_args.args[2])
            aaaa.return_value['previous'] = [old]
            ctx.handover_after_cutover.assert_not_called()
            a.side_effect = None
            a.return_value = {'previous': {}, 'records': [
                {'fqdn': name, 'addresses': [target['host']]} for name in ('example.com', 'node.example.com')]}
            ctx.handover_after_cutover.return_value = {'ok': True}
            done = ops.confirm_website_cutover(ctx, source, target)
            self.assertEqual(done['dns_previous']['v6.example.com'], old)
            self.assertEqual(done['dns']['records'][-1]['addresses'], [ip6])
            self.assertTrue(done['route_tuning_active'])

    def test_completed_cutover_retry_does_not_switch_dns_again(self):
        ctx = Mock()
        target = {'host': '192.0.2.1'}
        ip6 = '2606:4700:4700::1111'
        dns = dict(domain='example.com', node_domain='node.example.com', target_ip=target['host'], target_ipv6=ip6)
        ctx.migration_report.return_value = dict(state='completed', handover={'ok': False}, dns=dns, dns_auto_switched=False)
        ctx.ssh_run.return_value = dict(services_active=True, ipv6_endpoint='v6.example.com', public_ipv6=ip6)
        ctx.public_addresses.side_effect = lambda name: {ip6 if name.startswith('v6.') else target['host']}
        ctx.handover_after_cutover.return_value = {'ok': True, 'steps': ['交接完成']}
        with patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': ''}), patch.object(app.runtime_env, 'atomic_write_json'), \
                patch.object(app.runtime_env, 'load_site_config', return_value={'domain': 'example.com', 'origin': 'https://example.com'}), \
                patch.object(app.dnspod, 'load_config', return_value=None), \
                patch.object(app.migration_ops, 'switch_site_dns') as switch:
            ctx.target_website_https.return_value = False
            with self.assertRaises(RuntimeError):
                app.migration_ops.confirm_website_cutover(ctx, {}, target)
            ctx.target_website_https.return_value = True
            ctx.ssh_run.return_value['services_active'] = False
            with self.assertRaises(RuntimeError):
                app.migration_ops.confirm_website_cutover(ctx, {}, target)
            ctx.ssh_run.return_value['services_active'] = True
            with patch.dict(ctx.migration_report.return_value, dns_auto_switched=True), self.assertRaisesRegex(RuntimeError, '权威'):
                app.migration_ops.confirm_website_cutover(ctx, {}, target)
            with patch.dict(ctx.migration_report.return_value, dns={}), self.assertRaisesRegex(RuntimeError, '迁移记录'):
                app.migration_ops.confirm_website_cutover(ctx, {}, target)
            for change in ({'domain': 'other.test'}, {'target_ipv6': None}, {'target_ip': '192.0.2.9'}):
                with patch.dict(dns, change), self.assertRaises(RuntimeError):
                    app.migration_ops.confirm_website_cutover(ctx, {}, target)
            for bad in ('example.com', 'node.example.com', 'v6.example.com'):
                current = ctx.public_addresses.side_effect
                with patch.object(ctx, 'public_addresses', side_effect=lambda name: {'192.0.2.9'} if name == bad else current(name)):
                    report = app.migration_ops.confirm_website_cutover(ctx, {}, target)
                    self.assertFalse(report['handover']['ok'])
            ctx.handover_after_cutover.assert_not_called()
            report = app.migration_ops.confirm_website_cutover(ctx, {}, target)
            self.assertTrue(report['handover']['ok'])
            ctx.ssh_run.assert_called_with(target, {'action': 'inspect_retirement', 'verify_ipv6': True})
            app.migration_ops.confirm_website_cutover(ctx, {}, target)
            ctx.handover_after_cutover.assert_called_once()
            switch.assert_not_called()

    def test_dual_stack_migration_blocks_ipv4_only_target_before_backup(self):
        source = dict(id='old', host='192.0.2.18', host_key_alias='p', port=22)
        target = dict(id='new', host='1.1.1.1', host_key_alias='d', port=22)
        with tempfile.TemporaryDirectory() as tmp, patch.object(app, 'DATA', Path(tmp)), \
                patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': ''}), \
                patch.object(app, 'ssh_run', side_effect=[{'public_ipv6': ''}, {'presence': 'absent'},
                                                          {'ipv6_endpoint': 'v6.example.com'}]), \
                patch.object(app, 'verified_offsite_backup') as backup:
            app.runtime_env.save_site_config(Path(tmp), domain='example.com')
            app.start_website_migration(source, target)
            deadline = time.monotonic() + 3
            while str(app.migration_path(source, target)) in app.MIGRATION_THREADS and time.monotonic() < deadline:
                time.sleep(.01)
            report = app.migration_report(source, target)
            self.assertEqual(report['state'], 'failed')
            self.assertIn('IPv6', report['error'])
            backup.assert_not_called()

    def test_public_ipv6_rejects_unstable_or_ambiguous_addresses(self):
        rows = [{'local': '2606:4700:4700::1111'}, {'local': 'fd00::1'},
                {'local': '2606:4700:4700::1001', 'temporary': True}]
        with patch.object(app.remote.shutil, 'which', return_value='/usr/sbin/ip'), patch.object(subprocess, 'run') as run:
            run.return_value = Mock(returncode=0, stdout=json.dumps([{'addr_info': rows}]))
            self.assertEqual(app.remote.public_ipv6(), rows[0]['local'])
            rows[2].pop('temporary')
            run.return_value.stdout = json.dumps([{'addr_info': rows}])
            self.assertEqual(app.remote.public_ipv6(), '')

    def test_route_tuning_restore_optional_and_never_overwrites_target_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            saved = root / 'snapshot'
            unit = 'etc/systemd/system/vps-route-tuning.service'
            self.assertIn('/' + unit, backup_offsite.REMOTE_FILES)
            self.assertFalse(restore_service.route_tuning_required(saved, root))
            (saved / unit).parent.mkdir(parents=True)
            (saved / unit).write_text('source')
            (saved / 'meta').mkdir()
            (saved / 'meta/vps-inventory.json').write_text(json.dumps(
                {'services': {'vps-route-tuning.service': 'active'}}))
            self.assertTrue(restore_service.route_tuning_required(saved, root))
            (root / unit).parent.mkdir(parents=True)
            (root / unit).write_text('target')
            with self.assertRaisesRegex(ValueError, '路由'):
                restore_service.route_tuning_required(saved, root)
            self.assertEqual((root / unit).read_text(), 'target')

    def test_confirm_website_cutover_checks_dns_and_enables_certbot(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA', Path(tmp)), \
                patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': ''}):
            app.runtime_env.save_site_config(Path(tmp), domain='example.com')
            source = {'id': 'phx', 'host': '192.0.2.18', 'port': 2222, 'user': 'root', 'identity': '/tmp/p', 'host_key_alias': 'phx-pin'}
            target = {'id': 'dg', 'host': '1.1.1.1', 'port': 22, 'user': 'root', 'identity': '/tmp/d', 'host_key_alias': 'dg-pin'}
            app.save_hosts({'hosts': [source, target]})
            path = app.migration_path(source, target)
            app.remote.atomic(path, {
                'source_id': 'phx', 'target_id': 'dg',
                'binding': {'phx': ['192.0.2.18', 2222, 'phx-pin'], 'dg': ['1.1.1.1', 22, 'dg-pin']},
                'state': 'awaiting_confirmation', 'phase': 'confirm_cutover', 'steps': ['隔离通过'],
            })

            # 1. DNS still pointing to old IP -> must reject cutover
            with patch.object(app, 'public_addresses', return_value={'192.0.2.18'}), patch.object(app, 'ssh_run', return_value={}):
                dns = app.check_cutover_dns(target)
                self.assertFalse(dns['dns_ready'])
                with self.assertRaisesRegex(ValueError, '生产 DNS 尚未全部指向新服务器'):
                    app.confirm_website_cutover(source, target)

            # 2. DNS switched to target IP -> enables target certbot, disables source certbot, marks completed
            ssh_calls = []
            def fake_sub_run(cmd, **kw):
                ssh_calls.append(cmd[-1])
                return Mock(returncode=0, stdout='enabled\n', stderr='')

            with patch.object(app, 'public_addresses', return_value={'1.1.1.1'}), \
                    patch.object(app, 'target_website_https', return_value=True), \
                    patch.object(app, 'ssh_run', return_value={'services_active': True}), \
                    patch.object(app.subprocess, 'run', side_effect=fake_sub_run):
                done = app.confirm_website_cutover(source, target)
            self.assertEqual(done['state'], 'completed')
            self.assertEqual(done['phase'], 'completed')
            self.assertTrue(done['certbot_enabled'])
            self.assertTrue(done['source_certbot_disabled'])
            self.assertTrue(any('systemctl enable --now certbot.timer' in c for c in ssh_calls))
            self.assertTrue(any('systemctl disable --now certbot.timer' in c for c in ssh_calls))

    def test_source_binary_uses_gzip_and_local_sha256_cache(self):
        import gzip
        import hashlib
        payload = b'Xray-binary-fixture' * 128
        digest = hashlib.sha256(payload).hexdigest().encode()
        source = {'id': 'phx', 'host': '192.0.2.18', 'port': 2222, 'user': 'root', 'identity': '/tmp/p', 'host_key_alias': 'phx-pin'}
        calls = []

        def fake_run(cmd, **kw):
            remote_cmd = cmd[-1]
            calls.append(remote_cmd)
            if remote_cmd.startswith('sha256sum '):
                return Mock(returncode=0, stdout=digest + b'  /usr/local/bin/xray\n')
            if remote_cmd.startswith('gzip -c '):
                return Mock(returncode=0, stdout=gzip.compress(payload))
            raise AssertionError(f'unexpected remote cmd: {remote_cmd}')

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA', Path(tmp)), \
                patch.object(rehearse_restore.subprocess, 'run', side_effect=fake_run):
            first = rehearse_restore.source_binary(source)
            second = rehearse_restore.source_binary(source)
        self.assertEqual(first, payload)
        self.assertEqual(second, payload)
        # Second call hits local SHA-256 cache without transferring binary again
        self.assertEqual(sum(1 for c in calls if c.startswith('gzip -c ')), 1)
        self.assertEqual(sum(1 for c in calls if c.startswith('sha256sum ')), 2)

    def test_target_website_https_and_verify_site_retry_transient_tls_handshake_timeout(self):
        import verify_site
        attempts = {'https': 0, 'verify': 0}

        class FlakyHTTPSConn:
            def __init__(self, *a, **kw):
                pass
            def request(self, method, path, body=None, headers=None):
                attempts['https'] += 1
                if attempts['https'] == 1:
                    raise TimeoutError('_ssl.c:1063: The handshake operation timed out')
            def getresponse(self):
                return Mock(status=200, read=lambda *a: b'ok')
            def close(self):
                pass

        with patch.object(app.migration_ops.http.client, 'HTTPSConnection', FlakyHTTPSConn), \
                patch.object(app.migration_ops.time, 'sleep'):
            self.assertTrue(app.target_website_https('198.51.100.56'))
        self.assertEqual(attempts['https'], 3)  # 1 fail + 1 retry for '/', 1 ok for '/panel/login'

        class FlakyVerifyConn:
            def __init__(self, *a, **kw):
                self.path = ''
            def request(self, method, path, body=None, headers=None):
                self.path = path
                attempts['verify'] += 1
                if attempts['verify'] == 1:
                    raise TimeoutError('_ssl.c:1063: The handshake operation timed out')
            def getresponse(self):
                if self.path == '/panel/api/login':
                    return Mock(
                        status=200,
                        read=lambda: json.dumps({'data': {'csrf': 'tok'}}).encode(),
                        getheaders=lambda: [('Set-Cookie', 'sid=abc; HttpOnly')],
                    )
                if self.path == '/panel/':
                    return Mock(status=200, read=lambda: b'data-enroll-step guide-start-command', getheaders=lambda: [])
                if self.path == '/panel/api/parse-host':
                    return Mock(status=403, read=lambda: b'{}', getheaders=lambda: [])
                if self.path.startswith('/sub/'):
                    return Mock(status=200, read=lambda: b'vless://u1@node.example.com:443', getheaders=lambda: [])
                return Mock(status=200, read=lambda: b'ok', getheaders=lambda: [])
            def close(self):
                pass

        state = {'endpoint': 'node.example.com', 'users': [{'id': 'u1', 'enabled': True, 'subscription_token': 't1'}]}
        with patch.object(verify_site.http.client, 'HTTPSConnection', FlakyVerifyConn), \
                patch.object(verify_site.time, 'sleep'):
            res = verify_site.verify_site('198.51.100.56', state, 'pw')
        self.assertTrue(res['https'])
        self.assertEqual(res['subscriptions'], 1)

    def test_migration_cutover_includes_infra_subdomains_and_enforces_hardening_parity(self):
        info = {
            'ipv6_endpoint': 'v6.example.com',
            'public_ipv6': '2606:4700:4700::1111',
            'infra_subdomains': ['vault'],
            'infra_active': True,
            'hardening_services': {'nftables': True, 'fail2ban': True, 'gai_conf': True},
        }
        expected = app.migration_ops.cutover_targets(info, 'example.com', 'node.example.com', '198.51.100.20')
        self.assertEqual(expected, {
            'example.com': '198.51.100.20',
            'node.example.com': '198.51.100.20',
            'vault.example.com': '198.51.100.20',
            'v6.example.com': '2606:4700:4700::1111',
        })
        cfg = {'secret_id': 'sid', 'secret_key': 'skey', 'domain': 'example.com', 'endpoint': 'dnspod.tencentcloudapi.com'}
        with patch.object(app.migration_ops.dnspod, 'switch_aaaa_record', return_value={'changed': True, 'previous': ['2606:4700:4700::1001']}), \
                patch.object(app.migration_ops.dnspod, 'switch_a_records', return_value={'previous': {'example.com': '198.51.100.1'}}) as sw_a:
            app.migration_ops.switch_site_dns(cfg, expected, 'example.com')
        self.assertEqual(sw_a.call_args.kwargs['subdomains'], ('@', 'node', 'vault'))

        # verify_migration_network fails closed when target misses infra_active or hardening parity
        source = {'id': 'src', 'host': '198.51.100.1'}
        target = {'id': 'tgt', 'host': '198.51.100.20'}
        ctx = Mock()
        ctx.ssh_run.side_effect = [
            {**info, 'infra_active': False},
            info,
        ]
        with self.assertRaisesRegex(RuntimeError, '/opt/infra'):
            app.migration_ops.verify_migration_network(ctx, source, target, 'example.com')

        ctx.ssh_run.side_effect = [
            {**info, 'hardening_services': {'nftables': False, 'fail2ban': True, 'gai_conf': True}},
            info,
        ]
        with self.assertRaisesRegex(RuntimeError, 'nftables'):
            app.migration_ops.verify_migration_network(ctx, source, target, 'example.com')

    def test_vault_https_and_retirement_check_cover_caddy_and_vault(self):
        import verify_site

        class VaultAwareHTTPS:
            def __init__(self, host, timeout=15):
                self.host = host
                self.path = ''
            def request(self, method, path, body=None, headers=None):
                self.path = path
            def getresponse(self):
                if self.host == 'vault.example.com' and self.path == '/alive':
                    return Mock(status=200, read=lambda *a: b'"2026-12-21T11:26:19Z"', getheaders=lambda: [])
                if self.path == '/panel/api/login':
                    return Mock(status=200, read=lambda *a: json.dumps({'data': {'csrf': 'tok'}}).encode(),
                                getheaders=lambda: [('Set-Cookie', 'sid=abc; HttpOnly')])
                if self.path == '/panel/':
                    return Mock(status=200, read=lambda *a: b'data-enroll-step guide-start-command', getheaders=lambda: [])
                if self.path == '/panel/api/parse-host':
                    return Mock(status=403, read=lambda *a: b'{}', getheaders=lambda: [])
                if self.path.startswith('/sub/'):
                    return Mock(status=200, read=lambda *a: b'vless://u1@node.example.com:443', getheaders=lambda: [])
                return Mock(status=200, read=lambda *a: b'ok', getheaders=lambda: [])
            def close(self):
                pass

        state = {'endpoint': 'node.example.com', 'users': [{'id': 'u1', 'enabled': True, 'subscription_token': 't1'}]}
        with patch.object(verify_site.http.client, 'HTTPSConnection', VaultAwareHTTPS), \
                patch.object(verify_site.time, 'sleep'):
            res = verify_site.verify_site('198.51.100.20', state, 'pw', vault_domain='vault.example.com')
        self.assertTrue(res['vault_alive'])

        with patch.object(app.migration_ops.http.client, 'HTTPSConnection', VaultAwareHTTPS), \
                patch.object(app.migration_ops.time, 'sleep'):
            self.assertTrue(app.target_website_https('198.51.100.20', vault_domain='vault.example.com'))

        # retirement_check must verify vault.example.com DNS, infra_active, and vault HTTPS
        ctx = Mock()
        ctx.DATA = Path("/nonexistent-mock-data")
        ctx.public_addresses.side_effect = lambda name: {'8.8.4.4'}
        ctx.target_website_https.return_value = True
        ctx.managed_key_path.return_value = None
        ctx.subprocess = subprocess
        ctx.ssh_run.side_effect = [
            {
                'services_active': True,
                'local_subscription': True,
                'node_endpoint': 'node.example.com',
                'infra_subdomains': ['vault'],
                'infra_active': False,
            },
            {'installed': True, 'active': True},
        ]
        chk = app.migration_ops.retirement_check(
            ctx,
            {'id': 'src', 'host': '8.8.8.8'},
            {'id': 'tgt', 'host': '8.8.4.4'},
        )
        labels = {c['label']: c['ok'] for c in chk['checks']}
        self.assertTrue(labels['vault.example.com DNS'])
        self.assertFalse(labels['接替机基础设施容器'])
        self.assertTrue(labels['接替机密码库 HTTPS'])
        self.assertFalse(chk['ready_for_review'])

    def test_multi_app_verify_site_and_target_website_https(self):
        class MultiAppHTTPS:
            def __init__(self, host, timeout=15):
                self.host = host
                self.path = '/'

            def request(self, method, path, body=None, headers=None):
                self.path = path

            def getresponse(self):
                if self.host == 'notify.example.com' and self.path == '/v1/health':
                    return Mock(status=200, read=lambda *a: b'{"healthy":true}')
                if self.host == 'stats.example.com' and self.path == '/status':
                    return Mock(status=200, read=lambda *a: b'ok')
                if self.host == 'vault.example.com' and self.path == '/alive':
                    return Mock(status=200, read=lambda *a: b'"2026-12-21T00:00:00Z"')
                return Mock(status=200, read=lambda *a: b'ok')

            def close(self):
                pass

        with patch.object(verify_site.http.client, 'HTTPSConnection', MultiAppHTTPS), \
                patch.object(verify_site.time, 'sleep'):
            self.assertTrue(verify_site.verify_app_alive('198.51.100.20', 'notify.example.com'))
            self.assertTrue(verify_site.verify_app_alive('198.51.100.20', 'stats.example.com'))

        with patch.object(app.migration_ops.http.client, 'HTTPSConnection', MultiAppHTTPS), \
                patch.object(app.migration_ops.time, 'sleep'):
            self.assertTrue(
                app.target_website_https(
                    '198.51.100.20',
                    vault_domain='vault.example.com',
                    app_domains=['notify.example.com', 'stats.example.com'],
                )
            )

        # P1-4: /status rejects 302/303 redirect and ntfy /v1/health rejects healthy=false or non-dict JSON
        class BadAppHTTPS(MultiAppHTTPS):
            mode = 'redirect_status'

            def getresponse(self):
                if self.host == 'stats.example.com' and self.path == '/status' and self.mode == 'redirect_status':
                    return Mock(status=302, read=lambda *a: b'')
                if self.host == 'notify.example.com' and self.path == '/v1/health' and self.mode == 'ntfy_unhealthy':
                    return Mock(status=200, read=lambda *a: b'{"healthy":false}')
                if self.host == 'notify.example.com' and self.path == '/v1/health' and self.mode == 'ntfy_nondict':
                    return Mock(status=200, read=lambda *a: b'true')
                return super().getresponse()

        with patch.object(verify_site.http.client, 'HTTPSConnection', BadAppHTTPS), \
                patch.object(verify_site.time, 'sleep'):
            BadAppHTTPS.mode = 'redirect_status'
            with self.assertRaisesRegex(RuntimeError, 'HTTP 302'):
                verify_site.verify_app_alive('198.51.100.20', 'stats.example.com')

        with patch.object(app.migration_ops.http.client, 'HTTPSConnection', BadAppHTTPS), \
                patch.object(app.migration_ops.time, 'sleep'):
            BadAppHTTPS.mode = 'redirect_status'
            self.assertFalse(
                app.target_website_https('198.51.100.20', app_domains=['stats.example.com'])
            )
            BadAppHTTPS.mode = 'ntfy_unhealthy'
            self.assertFalse(
                app.target_website_https('198.51.100.20', app_domains=['notify.example.com'])
            )
            BadAppHTTPS.mode = 'ntfy_nondict'
            self.assertFalse(
                app.target_website_https('198.51.100.20', app_domains=['notify.example.com'])
            )

    def test_stage3_vaultwarden_optional_deploy_web_and_retirement_check(self):
        """P0-3 closure: Vaultwarden-less pure ntfy stack skips vault_domain in deploy_web.verify and retirement_check; manage_dnspod test/save include site_domain."""
        work_dir = str(Path(__file__).resolve().parents[2] / 'work')
        if work_dir not in sys.path:
            sys.path.insert(0, work_dir)
        import deploy_web

        # 1) deploy_web.verify with infra_subdomains=['notify'] omits vault_domain and passes app_domains=['notify.ops.example.org']
        target = {'id': 't1', 'host': '8.8.8.8', 'port': 22, 'user': 'root', 'identity': '/tmp/k', 'host_key_alias': 't1'}
        fake_state = {
            'endpoint': 'node.ops.example.org', 'port': 443, 'sni': 'www.apple.com',
            'public_key': 'A' * 43, 'short_id': '0123456789abcdef',
            'users': [{'id': '11111111-1111-4111-8111-111111111111', 'name': 'u1', 'enabled': True, 'subscription_token': 'T' * 43}],
        }
        verify_calls = []

        def fake_verify_site(*a, **kw):
            verify_calls.append(kw)
            return {'ok': True}

        inspect_info = {
            'services_active': True,
            'local_subscription': True,
            'infra_subdomains': ['notify'],
            'infra_active': True,
            'public_ipv6': '',
        }
        with patch.object(deploy_web, 'snapshot', return_value=(fake_state, 'pw', 'ops.example.org', 'node.ops.example.org')), \
                patch.object(deploy_web, 'archive_subscription_plan', return_value={'local_id': 't1', 'routes': {}, 'sub_host': None}), \
                patch.object(deploy_web, '_verification_subscriptions', return_value=[]), \
                patch.object(deploy_web, 'verify_site', side_effect=fake_verify_site), \
                patch.object(app, 'ssh_run', return_value=inspect_info), \
                patch.object(app, 'probe', return_value={'exit_ip': '8.8.8.8'}), \
                patch.object(deploy_web.subprocess, 'run', return_value=Mock(returncode=0, stdout='enabled\nenabled\nenabled\n')):
            res = deploy_web.verify(target, Path('/tmp/fake.enc'))
        self.assertTrue(res['ok'])
        self.assertNotIn('vault_domain', verify_calls[0])
        self.assertEqual(verify_calls[0]['app_domains'], ['notify.ops.example.org'])

        # Inactive infra raises neutral /opt/infra error (no hardcoded infra-caddy/infra-vaultwarden)
        inspect_down = dict(inspect_info, infra_active=False)
        with patch.object(deploy_web, 'snapshot', return_value=(fake_state, 'pw', 'ops.example.org', 'node.ops.example.org')), \
                patch.object(deploy_web, 'archive_subscription_plan', return_value={'local_id': 't1', 'routes': {}, 'sub_host': None}), \
                patch.object(deploy_web, '_verification_subscriptions', return_value=[]), \
                patch.object(deploy_web, 'verify_site', return_value={'ok': True}), \
                patch.object(app, 'ssh_run', return_value=inspect_down), \
                patch.object(app, 'probe', return_value={'exit_ip': '8.8.8.8'}):
            with self.assertRaisesRegex(RuntimeError, '/opt/infra') as exc_ctx:
                deploy_web.verify(target, Path('/tmp/fake.enc'))
        self.assertNotIn('infra-caddy/infra-vaultwarden', str(exc_ctx.exception))

        # 2) retirement_check on pure ntfy stack checks notify.ops.example.org without probing vault.ops.example.org
        source = {'id': 'old', 'host': '8.8.4.4'}
        https_calls = []

        def fake_https(host, *, domain=None, vault_domain=None, app_domains=None):
            https_calls.append((host, domain, vault_domain, app_domains))
            return True

        ret_state = {
            'services_active': True,
            'local_subscription': True,
            'node_endpoint': 'node.ops.example.org',
            'infra_subdomains': ['notify'],
            'infra_active': True,
        }
        with patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': 'https://ops.example.org'}), \
                patch.object(app, 'public_addresses', side_effect=lambda name: {'8.8.8.8'}), \
                patch.object(app, 'target_website_https', side_effect=fake_https), \
                patch.object(app, 'ssh_run', return_value=ret_state):
            report = app.retirement_check(source, target)
        self.assertTrue(report['ready_for_review'], report['checks'])
        labels = {item['label']: item['ok'] for item in report['checks']}
        self.assertIn('notify.ops.example.org DNS', labels)
        self.assertNotIn('vault.ops.example.org DNS', labels)
        self.assertIn('接替机托管应用 HTTPS', labels)
        self.assertNotIn('接替机密码库 HTTPS', labels)
        infra_https_call = [c for c in https_calls if c[3] is not None]
        self.assertEqual(len(infra_https_call), 1)
        self.assertIsNone(infra_https_call[0][2])
        self.assertEqual(infra_https_call[0][3], ['notify.ops.example.org'])

        # 3) manage_dnspod test & save return site_domain
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            app.runtime_env.save_site_config(root, domain='ops.example.org')
            with patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN': '', 'VPS_CONTROL_DATA': str(root)}), \
                    patch.object(app, 'DATA', root), \
                    patch.object(app.dnspod, 'list_records', return_value={'records': []}):
                saved = app.manage_dnspod({'op': 'save', 'secret_id': 'sid123', 'secret_key': 'skey456', 'domain': 'ops.example.org'})
                self.assertEqual(saved['status']['site_domain'], 'ops.example.org')
                tested = app.manage_dnspod({'op': 'test'})
                self.assertEqual(tested['status']['site_domain'], 'ops.example.org')


if __name__=='__main__':unittest.main()
