"""Per-host retirement must never consume another machine's state."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import app
import retirement
import subscription_routes
import web_access


class RetirementTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for p in (patch.object(app, 'DATA', self.root), patch.dict(os.environ, VPS_CONTROL_ORIGIN=''),
                  patch.object(app, 'ssh_run', return_value={'presence': 'absent'}),
                  patch.object(app, 'public_addresses', return_value={'192.0.2.2'}),
                  patch.object(app, 'revoke_managed_key')):
            p.start()
            self.addCleanup(p.stop)
        self.key = self.root / 'keys/key-old'
        self.key.parent.mkdir()
        self.key.write_bytes(b'fixture')
        self.key.with_suffix('.pub').write_bytes(b'fixture-public')
        self.old = dict(id='old', host='192.0.2.1', port=22, user='root', host_key_alias='pin',
                        identity=str(self.key), managed_identity=True)
        self.other = dict(id='old2', host='192.0.2.2', port=22, user='root', host_key_alias='pin2')
        self.save()
        self.req = {'op': 'delete', 'host_id': 'old'}

    def save(self):
        app.save_hosts({'hosts': [self.old, self.other]})

    def record(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data))
        return path

    def migration(self, **changes):
        archive = self.root / 'offsite-backup-20261217-123456-aaaaaaaa.tar.gz.enc'
        archive.write_bytes(b'migration')
        row = dict(source_id='old', target_id='old2', state='completed', handover={'ok': True},
                   archive=str(archive), archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest())
        row.update(changes)
        return self.record('website-migration-abc.json', row), archive

    def test_scoped_cleanup_including_history_and_migration(self):
        files = []
        for name in ('measurements.json', 'device-measurements.json'):
            files.append(self.record(name, [{'host_id': 'old'}, {'host_id': 'old2'}]))
        pins = self.root / 'known_hosts'
        pins.write_text('pin ssh-ed25519 old\npin2 ssh-ed25519 keep\n')
        history = self.root / 'probe-history.jsonl'
        history.write_text('{"target_ip":"192.0.2.1"}\n{"target_ip":"192.0.2.2"}\n')
        hosts = self.record('hosts.before-meta-sync-12.json', {'hosts': [self.old, self.other]})
        routes = self.record('subscription-routes.json.before-123', {
            'a': {'host_id': 'old2', 'source_id': 'old'}, 'b': {'host_id': 'old2', 'source_id': 'old2'}})
        gone = [self.record('subscription-host.json.before-123', {'host_id': 'old'}),
                self.record('enrollment-key-old.json', {'host': self.old, 'state': 'revoked'}),
                self.key, self.key.with_suffix('.pub'), *self.migration()]
        tag = hashlib.sha256(b'old').hexdigest()[:16]
        for name in (f'node-{tag}-current.json.enc', f'offsite-{tag}-current.tar.gz.enc'):
            path = self.root / name
            path.write_bytes(b'old')
            gone.append(path)
        keep = self.root / 'node-other-current.json.enc'
        keep.write_bytes(b'other')
        with patch.object(app, 'backup_tool') as backup:
            backup.return_value.decrypt_bytes.return_value = b'{"host_id":"old"}'
            self.assertEqual(app.manage_hosts(self.req)['hosts'], [self.other])
            backup.return_value.check_source.assert_called_once_with(b'{"host_id":"old"}', 'old')
        app.revoke_managed_key.assert_called_once()
        self.assertTrue(all(not p.exists() for p in gone), [p.name for p in gone if p.exists()])
        self.assertEqual(keep.read_bytes(), b'other')
        for path in files:
            self.assertEqual(json.loads(path.read_text()), [{'host_id': 'old2'}])
        self.assertEqual(json.loads(hosts.read_text())['hosts'], [self.other])
        self.assertEqual(list(json.loads(routes.read_text())), ['b'])
        self.assertEqual(pins.read_text(), 'pin2 ssh-ed25519 keep\n')
        self.assertEqual(json.loads(history.read_text()), {'target_ip': '192.0.2.2'})

    def test_no_force_and_no_silent_invalid_subscription(self):
        route = self.record('subscription-routes.json', {'u': {'host_id': 'old2', 'source_id': 'old'}})
        with self.assertRaisesRegex(ValueError, '订阅依赖'):
            app.manage_hosts(dict(self.req, force=True))
        self.assertIn('u', json.loads(route.read_text()))
        route.unlink()
        for bad in ('{', '{}', 'null'):
            (self.root / 'subscription-host.json').write_text(bad)
            with self.assertRaises(ValueError):
                app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()
        self.assertTrue(self.key.exists())

    def test_backup_name_alone_does_not_authorize_deletion(self):
        tag = hashlib.sha256(b'old').hexdigest()[:16]
        with patch.object(app, 'backup_tool') as backup:
            backup.return_value.decrypt_bytes.return_value = b'{"host_id":"old2"}'
            backup.return_value.check_source.side_effect = ValueError('wrong source')
            for name in (f'node-{tag}-current.json.enc', f'offsite-{tag}-current.tar.gz.enc'):
                path = self.root / name
                path.write_bytes(b'other machine')
                with self.assertRaises(ValueError):
                    app.manage_hosts(self.req)
                self.assertEqual(path.read_bytes(), b'other machine')
                path.unlink()
        app.revoke_managed_key.assert_not_called()

    def test_local_inventory_lock_excludes_a_second_writer_only(self):
        with retirement.inventory_lock(app):
            with retirement.inventory_lock(app, write=False):
                self.assertEqual(app.load_hosts()['hosts'][0]['id'], 'old')
            with self.assertRaisesRegex(ValueError, '正在更新'):
                with retirement.inventory_lock(app):
                    self.fail('unexpected second writer')

    def test_inventory_changed_during_presence_check_is_preserved(self):
        def intervene(*args):
            self.other['name'] = 'updated while checking'
            self.save()
            return {'presence': 'absent'}
        app.ssh_run.side_effect = intervene
        with self.assertRaisesRegex(ValueError, '变化'):
            app.manage_hosts(self.req)
        self.assertEqual(app.host_by_id('old2')['name'], self.other['name'])
        app.revoke_managed_key.assert_not_called()

    def test_replaced_key_and_new_pins_survive_interruption(self):
        pins = self.root / 'known_hosts'
        pins.write_text('pin ssh-ed25519 old\n')
        def replace(*args):
            self.key.write_bytes(b'new owner')
            pins.write_text('pin2 ssh-ed25519 keep\n')
        app.revoke_managed_key.side_effect = replace
        with self.assertRaisesRegex(ValueError, '变化'):
            app.manage_hosts(self.req)
        self.assertEqual(self.key.read_bytes(), b'new owner')
        self.assertEqual(pins.read_text(), 'pin2 ssh-ed25519 keep\n')
        with self.assertRaises(ValueError):
            app.manage_hosts(self.req)
        self.assertTrue(self.key.exists())

    def test_pending_only_grant_can_retry_private_key_unlink(self):
        key = self.key.with_name('mac-grant-old')
        pair = app.generate_host_key()
        Path(pair['identity']).rename(key)
        Path(pair['identity']).with_suffix('.pub').rename(key.with_suffix('.pub'))
        pending = self.record('web-grant-pending-old.json', dict(self.old, identity=str(key)))
        app.save_hosts({'hosts': [self.other]})
        expected = dict(self.old, public_key=pair['public_key'])
        original = Path.unlink
        def fail_private(path, *args, **kwargs):
            if path == key:
                raise OSError('busy')
            original(path, *args, **kwargs)
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'):
            retirement.remove_grant(app, expected, apply=False)
            with patch.object(Path, 'unlink', fail_private), self.assertRaises(OSError):
                retirement.remove_grant(app, expected, apply=True)
            self.assertTrue(pending.is_file() and key.is_file())
            retirement.remove_grant(app, expected, apply=True)
        self.assertFalse(pending.exists() or key.exists())

    def test_unfinished_handover_or_unknown_archive_is_protected(self):
        for changes in ({'state': 'running'}, {'state': 'failed'}, {'handover': {'ok': False}},
                        {'archive_sha256': 'bad'}, {'archive': str(self.root.parent / 'outside.enc')}):
            with self.subTest(changes=changes):
                report, archive = self.migration(**changes)
                with self.assertRaises(ValueError):
                    app.manage_hosts(self.req)
                self.assertTrue(archive.is_file() and report.is_file())
        app.revoke_managed_key.assert_not_called()

    def test_other_migration_reference_protects_shared_archive(self):
        report, archive = self.migration()
        other = self.record('website-migration-other.json', dict(json.loads(report.read_text()),
                                                                source_id='third', state='running'))
        app.manage_hosts(self.req)
        self.assertTrue(archive.exists() and other.exists())
        self.assertFalse(report.exists())

    def test_only_a_failed_read_only_preflight_can_be_discarded(self):
        data = dict(state='failed', phase='preflight', source_id='old', target_id='old2',
                    binding={'old': ['192.0.2.1', 22, 'pin'], 'old2': ['192.0.2.2', 22, 'pin2']},
                    steps=[], updated_at=1, error='missing IPv6')
        name = 'website-migration-1234.json'
        for extra in ({'restore_started': True}, {'archive_sha256': 'changed'}, {'phase': 'restore'},
                      {'state': 'running'}, {'steps': ['changed']}, {'public_keys': {}}):
            report = self.record(name, dict(data, **extra))
            with self.assertRaisesRegex(ValueError, '交接'):
                app.manage_hosts(self.req)
            self.assertTrue(report.exists())
        report = self.record(name, data)
        pending = self.record('website-migration-grants-test.json', {'state': 'pending_grants',
                                                                  'binding': {'old': []}})
        with self.assertRaisesRegex(ValueError, '交接'):
            app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()
        pending.unlink()
        app.manage_hosts(self.req)
        self.assertFalse(report.exists())

    def test_saved_enrollment_rechecks_the_existing_connection_and_drops_only_duplicate(self):
        pending = self.record('enrollment-key-old.json', {
            'host': dict(self.old, name='old'), 'state': 'authorization_unknown'})
        item = app.manage_hosts({})['pending_enrollments'][0]
        self.assertEqual(item['registered_id'], 'old')
        request = {'op': 'resume_enrollment', 'journal': pending.name, 'registered_id': 'old'}
        app.ssh_run.side_effect = RuntimeError('offline')
        with self.assertRaises(RuntimeError):
            app.manage_hosts(request)
        self.assertTrue(pending.exists())
        app.ssh_run.side_effect = None
        hosts = app.load_hosts()['hosts']
        self.assertEqual(app.manage_hosts(request)['hosts'], hosts)
        app.ssh_run.assert_called_with(hosts[0], {'action': 'status'})
        app.revoke_managed_key.assert_not_called()
        self.assertFalse(pending.exists())
        self.assertTrue(self.key.exists() and self.key.with_suffix('.pub').exists())

    def test_revoked_duplicate_journal_is_never_resumed_or_used_to_delete_live_key(self):
        pending = self.record('enrollment-key-old.json', {'host': dict(self.old,name='old'), 'state':'revoked'})
        entry = app.manage_hosts({})['pending_enrollments'][0]
        self.assertTrue(entry['registered_id'])
        app.manage_hosts({'op':'revoke_enrollment','journal':pending.name,'registered_id':'old'})
        self.assertTrue(self.key.exists() and self.key.with_suffix('.pub').exists())
        self.assertFalse(pending.exists())
        app.revoke_managed_key.assert_not_called()
        app.ssh_run.assert_not_called()

    def test_resume_rejects_reassigned_key_or_changed_registration(self):
        for extra in ({'host_key_alias': 'new-pin'}, {'user': 'new'}, {'port': 2222},
                      {'host': '192.0.2.3'}, {'identity': str(self.key.with_name('key-other'))}):
            candidate = dict(self.old, name='pending', **extra)
            name = 'enrollment-' + Path(candidate['identity']).name + '.json'
            path = self.record(name, {'host': candidate, 'state': 'authorization_unknown'})
            with self.assertRaises(ValueError):
                app.manage_hosts({'op': 'resume_enrollment', 'journal': name, 'registered_id': 'old'})
            self.assertTrue(path.is_file())
            path.unlink()
        app.ssh_run.assert_not_called()
        self.assertTrue(self.key.is_file())

    def test_partial_site_and_unknown_presence_block_removal(self):
        for presence in ('installed', 'unknown', None):
            app.ssh_run.return_value = {'services_active': False, 'presence': presence}
            with self.assertRaisesRegex(ValueError, '网站'):
                app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()

    def test_shared_key_or_symlink_blocks_before_any_revocation(self):
        self.old['web_access'] = {'panel_id': 'old2'}
        self.other['identity'] = str(self.key)
        self.save()
        with patch.object(web_access, 'revoke') as revoke:
            with self.assertRaises(ValueError):
                app.manage_hosts(self.req)
            self.other.pop('identity')
            self.save()
            (self.root / 'known_hosts').symlink_to(self.key)
            with self.assertRaises(ValueError):
                app.manage_hosts(self.req)
            revoke.assert_not_called()
        app.revoke_managed_key.assert_not_called()
        self.assertTrue(self.key.exists())

    def test_pending_connection_protects_pin_and_external_key(self):
        self.old['identity'] = str(self.root / 'manual')
        self.old.pop('managed_identity')
        Path(self.old['identity']).write_bytes(b'external')
        self.save()
        pending = self.record('enrollment-key-next.json', {'host': dict(self.other, host_key_alias='pin',
                                                                      identity=str(self.key.with_name('key-next'))),
                                                            'state': 'authorization_unknown'})
        pins = self.root / 'known_hosts'
        pins.write_text('pin ssh-ed25519 keep\n')
        app.manage_hosts(self.req)
        self.assertTrue(pending.exists() and pins.exists() and Path(self.old['identity']).exists())
        app.revoke_managed_key.assert_not_called()

    def test_failure_and_resume_after_revocation_preserve_state(self):
        history = self.record('measurements.json', [{'host_id': 'old'}])
        app.revoke_managed_key.side_effect = RuntimeError('disconnected')
        with self.assertRaises(RuntimeError):
            app.manage_hosts(self.req)
        self.assertTrue(history.exists() and self.key.exists())
        self.assertEqual(app.host_by_id('old')['revocation']['state'], 'unknown')
        app.revoke_managed_key.side_effect = None
        original = Path.unlink
        def interrupt(path, *args, **kwargs):
            if path == history:
                raise OSError('full')
            original(path, *args, **kwargs)
        with patch.object(Path, 'unlink', interrupt), self.assertRaises(OSError):
            app.manage_hosts(self.req)
        self.assertEqual(app.host_by_id('old')['revocation']['state'], 'revoked')
        app.ssh_run.reset_mock()
        app.manage_hosts(self.req)
        app.ssh_run.assert_not_called()
        self.assertEqual(app.revoke_managed_key.call_count, 2)
        self.assertFalse(self.key.exists() or history.exists())

    def test_destroyed_confirmation_is_local_only_checks_dns_and_never_contacts_old_machine(self):
        app.runtime_env.save_site_config(self.root, domain="example.com")
        confirmed = dict(self.req, destroyed_host=self.old['host'])
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'), self.assertRaises(ValueError):
            app.manage_hosts(confirmed)
        with self.assertRaises(ValueError):
            app.manage_hosts(dict(self.req, destroyed_host=self.other['host']))
        app.public_addresses.return_value = {self.old['host']}
        with self.assertRaises(ValueError):
            app.manage_hosts(confirmed)
        app.public_addresses.return_value = {self.other['host']}
        self.assertEqual(app.manage_hosts(confirmed)['hosts'], [self.other])
        app.ssh_run.assert_not_called()
        app.revoke_managed_key.assert_not_called()
        self.assertFalse(self.key.exists())

    def test_website_grant_removal_uses_same_history_cleanup(self):
        key = self.key.with_name('mac-grant-old')
        pair = app.generate_host_key()
        Path(pair['identity']).rename(key)
        Path(pair['identity']).with_suffix('.pub').rename(key.with_suffix('.pub'))
        expected = dict(self.old, public_key=pair['public_key'])
        self.old['identity'] = str(key)
        self.other['local'] = True
        self.save()
        pending = self.record('web-grant-pending-old.json', self.old)
        history = self.record('device-measurements.json', [{'host_id': 'old'}])
        pins = self.root / 'known_hosts'
        pins.write_text('pin ssh-ed25519 old\n')
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'):
            retirement.remove_grant(app, expected, apply=False)
            self.assertTrue(key.exists() and pending.exists() and history.exists())
            self.assertFalse(subscription_routes.available(app.host_by_id('old')))
            self.other['name'] = '改名'
            app.save_hosts({'hosts': [app.host_by_id('old'), self.other]})
            retirement.remove_grant(app, expected, apply=True)
            retirement.remove_grant(app, expected, apply=True)
        self.assertEqual(app.load_hosts()['hosts'], [self.other])
        self.assertFalse(any(p.exists() for p in (pending, key, key.with_suffix('.pub'), pins, history)))

    def test_destroyed_host_still_removes_panel_grant_but_never_contacts_target(self):
        self.old['web_access'] = dict(panel_id='old2', target_id='old', public_key='ssh-ed25519 fixture')
        self.save()
        with patch.object(web_access, 'execute', return_value={}) as run, patch.object(app, 'revoke_public_key') as revoke:
            app.manage_hosts(dict(self.req, destroyed_host=self.old['host']))
        self.assertEqual([c.args[0]['id'] for c in run.call_args_list], ['old2', 'old2'])
        for call in run.call_args_list:
            compile(call.args[1], '<website>', 'exec')
            self.assertNotIn(str(self.key), call.args[1])
        revoke.assert_not_called()
        app.revoke_managed_key.assert_not_called()
        app.ssh_run.assert_not_called()

    def test_completed_handover_carries_admin_to_successor_but_blocks_conflict(self):
        self.migration()
        previous = self.record('first-website-old.txt', {'password': 'fixture'})
        current = self.record('first-website-old2.txt', {'password': 'different'})
        with self.assertRaisesRegex(ValueError, '管理员'):
            app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()
        current.unlink()
        app.manage_hosts(self.req)
        self.assertEqual(json.loads(current.read_text()), {'password': 'fixture'})
        self.assertFalse(previous.exists())

    def test_intermediate_retirement_carries_admin_to_final_site(self):
        self.migration()
        hosts = [self.old, self.other, dict(id="third", host="192.0.2.3"), dict(id="current", host="192.0.2.4")]
        app.save_hosts({"hosts": hosts})
        for src, dst in (("old2", "third"), ("third", "current")):
            self.record(f"website-migration-{src}.json",
                        dict(source_id=src, target_id=dst, state="completed", handover={"ok": True}))
        source = self.record("first-website-old.txt", {"password": "original"})
        current = self.root / "first-website-current.txt"
        app.manage_hosts(dict(self.req, host_id="old2"))
        self.assertEqual(current.read_bytes(), source.read_bytes())
        self.assertFalse((self.root / "first-website-third.txt").exists())
        app.manage_hosts(self.req)
        self.assertFalse(source.exists())
        self.assertEqual(json.loads(current.read_text()), {"password": "original"})

    def test_intermediate_retirement_never_overwrites_or_guesses_credentials(self):
        report, archive = self.migration()
        app.save_hosts({"hosts": [self.old, self.other, dict(id="current", host="192.0.2.3")]})
        self.record("website-migration-next.json",
                    dict(source_id="old2", target_id="current", state="completed", handover={"ok": True}))
        source = self.record("first-website-old.txt", {"password": "original"})
        dest = self.record("first-website-current.txt", {"password": "new"})
        with self.assertRaises(ValueError):
            app.manage_hosts(dict(self.req, host_id="old2"))
        self.assertEqual(json.loads(dest.read_text()), {"password": "new"})
        dest.unlink()
        self.record("website-migration-loop.json",
                    dict(source_id="current", target_id="old", state="completed", handover={"ok": True}))
        with self.assertRaises(ValueError):
            app.manage_hosts(dict(self.req, host_id="old2"))
        self.assertTrue(report.exists() and archive.exists() and source.exists())

    def test_admin_transfer_preserves_concurrent_destination_and_retries_without_revocation(self):
        report, archive = self.migration()
        source = self.record("first-website-old.txt", {"password": "original"})
        successor = self.root / "first-website-old2.txt"
        link = os.link
        def simultaneous_write(temp, dest):
            self.record(successor.name, {"password": "new"})
            link(temp, dest)
        with patch.object(os, "link", simultaneous_write), self.assertRaises(FileExistsError):
            app.manage_hosts(self.req)
        self.assertEqual(json.loads(successor.read_text()), {"password": "new"})
        self.assertTrue(report.exists() and archive.exists() and source.exists() and self.key.exists())
        successor.unlink()
        app.manage_hosts(self.req)
        self.assertEqual(json.loads(successor.read_text()), {"password": "original"})
        app.revoke_managed_key.assert_called_once()

    def test_ambiguous_successor_blocks_revocation(self):
        self.migration()
        self.record("first-website-old.txt", {"password": "original"})
        self.record("website-migration-next.json",
                    dict(source_id="old", target_id="third", state="completed", handover={"ok": True}))
        with self.assertRaisesRegex(ValueError, "归属"):
            app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()

    def test_legacy_revocation_without_digest_does_not_delete_or_revoke_current_key(self):
        for field in ("retirement", "revocation"):
            with self.subTest(field=field):
                self.old[field] = {"state": "revoked"}
                self.save()
                with self.assertRaisesRegex(ValueError, "摘要"):
                    app.manage_hosts(self.req)
                self.assertTrue(self.key.exists())
                self.old.pop(field)
        app.revoke_managed_key.assert_not_called()
        app.ssh_run.assert_not_called()

    def test_moved_pending_enrollment_protects_the_canonical_key(self):
        moved = self.root / "former" / "vps-control" / ".local" / "keys" / self.key.name
        journal = self.record("enrollment-key-old.json", {
            "host": dict(self.other, name="pending", identity=str(moved)), "state": "authorization_unknown"})
        with self.assertRaisesRegex(ValueError, "待确认接入"):
            app.manage_hosts(self.req)
        self.assertTrue(self.key.exists() and journal.exists())
        app.revoke_managed_key.assert_not_called()
        app.ssh_run.assert_not_called()

    def test_stale_grant_does_not_erase_a_reissued_key(self):
        key = self.key.with_name('mac-grant-old')
        key.write_bytes(b'new')
        key.with_suffix('.pub').write_bytes(b'ssh-ed25519 newer')
        self.old['identity'] = str(key)
        self.save()
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'), self.assertRaises(ValueError):
            retirement.remove_grant(app, dict(self.old, public_key='ssh-ed25519 previous'), apply=True)
        self.assertTrue(key.exists())

    def test_stale_receipt_never_erases_orphan_private_key_without_pub(self):
        orphan = self.key.with_name('mac-grant-old')
        Path(app.generate_host_key()['identity']).rename(orphan)
        app.save_hosts({'hosts': [self.other]})
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'), self.assertRaises(ValueError):
            retirement.remove_grant(app, dict(self.old, public_key='ssh-ed25519 previous'), apply=False)
        self.assertTrue(orphan.is_file())

    def test_grant_rechecks_private_key_and_pending_endpoint(self):
        key = self.key.with_name('mac-grant-old')
        generated = app.generate_host_key()
        Path(generated['identity']).rename(key)
        self.old['identity'] = str(key)
        self.save()
        expected = dict(self.old, public_key=generated['public_key'])
        path = self.record('web-grant-pending-old.json', dict(self.old, host_key_alias='other'))
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'):
            with self.assertRaises(ValueError):
                retirement.remove_grant(app, expected, apply=False)
            path.unlink()
            retirement.remove_grant(app, expected, apply=False)
            Path(app.generate_host_key()['identity']).replace(key)
            with self.assertRaises(ValueError):
                retirement.remove_grant(app, expected, apply=True)
        self.assertTrue(key.is_file())
        self.assertEqual(app.host_by_id('old')['revocation']['state'], 'pending')

    @unittest.skipIf(os.name == 'nt', 'Linux website lock')
    def test_website_preflight_and_http_share_directory_lock(self):
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN='https://example.test'):
            with retirement.inventory_lock(app):
                with self.assertRaisesRegex(ValueError, '正在更新'):
                    retirement.remove_grant(app, self.old, apply=False)
            with retirement.inventory_lock(app):
                self.assertFalse(self.key.is_symlink())

    def test_retirement_checks_site_and_active_managed_key(self):
        with patch.object(app,'ssh_run',return_value={'presence': 'installed'}), self.assertRaises(ValueError):
            retirement.check_retirement(app, self.old)
        retirement.check_retirement(app, self.old)
        self.assertTrue(self.key.exists())
        self.other['identity'] = self.old['identity']
        self.save()
        with self.assertRaises(ValueError):
            retirement.check_retirement(app, self.old)

    def test_enrollment_read_checks_name_and_owner_before_revoke(self):
        key = app.generate_host_key('192.0.2.8')
        enrolled = dict(self.other, host='192.0.2.8', identity=key['identity'])
        path = self.record('enrollment-key-192-0-2-8.json', {'host': enrolled, 'state':'authorization_unknown'})
        fake = path.with_name('enrollment-key-0000000000000000.json')
        fake.symlink_to(path)
        for _ in range(2):
            with self.assertRaises(ValueError):
                app.manage_hosts({'op':'revoke_enrollment', 'journal':fake.name})
            fake.unlink()
            fake.write_bytes(path.read_bytes())
        fake.unlink()
        app.revoke_managed_key.assert_not_called()
        app.manage_hosts({'op':'revoke_enrollment', 'journal':path.name})
        app.revoke_managed_key.assert_called_once()
        self.assertFalse(path.exists() or Path(key['identity']).exists())

    def test_inventory_and_pending_links_cannot_overwrite_other_files(self):
        inventory = self.root / 'hosts.json'
        victim = self.root / 'external'
        victim.write_bytes(inventory.read_bytes())
        original = victim.read_bytes()
        for path in (inventory, self.root / 'hosts.json.pending'):
            path.unlink(missing_ok=True)
            path.symlink_to(victim)
            with self.assertRaises(ValueError):
                app.manage_hosts(self.req)
            self.assertEqual(victim.read_bytes(), original)
            path.unlink()
            self.save()
        app.revoke_managed_key.assert_not_called()

    def test_external_key_with_managed_basename_is_never_relocated(self):
        external = self.root / 'key-old'
        external.write_bytes(b'personal')
        self.old.pop('managed_identity')
        self.old['identity'] = str(external)
        self.save()
        app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()
        self.assertTrue(self.key.exists() and external.exists())

    def test_previous_grant_blocks_retiring_issuer(self):
        self.other['web_access'] = {'panel_id':'third', 'previous':{'panel_id':'old'}}
        self.save()
        with self.assertRaisesRegex(ValueError, '授权'):
            app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()

    def test_legacy_rotation_failure_leaves_current_route_unchanged(self):
        path = self.record('subscription-host.json', {'host_id': 'old'})
        legacy = self.record('subscription-host.json.before-12', {'host_id': 'older'})
        unlink = Path.unlink
        def fail(item, *args, **kwargs):
            if item == legacy:
                raise PermissionError('busy')
            unlink(item, *args, **kwargs)
        with patch.object(Path, 'unlink', fail), self.assertRaises(PermissionError):
            subscription_routes.save(path, {'host_id': 'old2'})
        self.assertEqual(json.loads(path.read_text()), {'host_id': 'old'})

    def test_missing_site_check_cannot_be_bypassed_by_an_unpinned_inventory_row(self):
        self.old.pop('host_key_alias')
        self.save()
        app.ssh_run.return_value = {'presence': 'unknown'}
        with self.assertRaisesRegex(ValueError, '网站'):
            app.manage_hosts(self.req)
        app.revoke_managed_key.assert_not_called()

    def test_subscription_rollbacks_rotate_only_after_success(self):
        path = self.record('subscription-host.json', {'host_id': 'old'})
        for host_id in ('old2', 'third'):
            subscription_routes.save(path, {'host_id': host_id})
        history = list(self.root.glob('subscription-host.json.before-*'))
        self.assertEqual(len(history), 1)
        self.assertEqual(json.loads(history[0].read_text())['host_id'], 'old2')
