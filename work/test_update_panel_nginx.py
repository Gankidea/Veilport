import ast
import base64
import os
import pwd
import stat
import types
import importlib.util
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location('update_panel', Path(__file__).with_name('update_panel.py'))
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)

DOMAIN = 'example.test'
SITE = '''# custom header
server {
    listen 80;
    server_name example.test;
    location / { return 301 https://example.test$request_uri; }
}
server {
    listen 127.0.0.1:8443 ssl;
    http2 on;
    server_name example.test;
    client_max_body_size 512k;
    # custom setting
    add_header X-Custom "unchanged";
    location = /panel/api/login {
        proxy_pass http://127.0.0.1:8080;
    }
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
'''
TEMPLATE = update.verify_location_template()


class MigrationTests(unittest.TestCase):
    def test_insert_once_and_preserve_bytes(self):
        result = update.migrate_nginx(SITE, DOMAIN, TEMPLATE)
        block = TEMPLATE.replace('example.com', DOMAIN)
        self.assertEqual(result.replace(block, '', 1), SITE)
        self.assertIn('client_max_body_size 100m;', block)
        self.assertIn('client_max_body_size 512k;', result)
        self.assertIn('http2 on;', result)
        self.assertEqual(update.migrate_nginx(result, DOMAIN, TEMPLATE), result)

    def test_intermediate_verify_only_and_exact_upload_limits(self):
        blocks = update._nginx_parse(TEMPLATE.replace('example.com', DOMAIN))
        source = TEMPLATE.replace('example.com', DOMAIN)
        def block_text(node):
            start = source.rfind('\n', 0, node[0][0][1]) + 1
            return source[start:node[2]] + '\n'
        verify, restore, export = map(block_text, blocks)
        intermediate = SITE.replace('    location = /panel/api/login {', verify + '    location = /panel/api/login {')
        migrated = update.migrate_nginx(intermediate, DOMAIN, TEMPLATE)
        self.assertEqual(migrated.replace(restore + export, '', 1), intermediate)
        self.assertEqual(update.migrate_nginx(migrated, DOMAIN, TEMPLATE), migrated)
        intermediate_two = SITE.replace('    location = /panel/api/login {', verify + restore + '    location = /panel/api/login {')
        migrated_two = update.migrate_nginx(intermediate_two, DOMAIN, TEMPLATE)
        self.assertEqual(migrated_two.replace(export, '', 1), intermediate_two)
        for block in (verify, restore):
            self.assertIn('client_max_body_size 100m;', block)
        self.assertNotIn('client_max_body_size 100m;', export)
        self.assertIn('proxy_buffering off;', export)
        self.assertIn('limit_req zone=vps_login', export)
        self.assertNotIn('/panel/api/disaster/restore-capability', migrated)
        self.assertNotIn('/panel/api/disaster/restore-cancel', migrated)
        self.assertIn('client_max_body_size 512k;', migrated)
        self.assertEqual(migrated.count('client_max_body_size 100m;'), 2)
        changed = intermediate.replace('client_max_body_size 100m;', 'client_max_body_size 10m;')
        with self.assertRaises(ValueError):
            update.migrate_nginx(changed, DOMAIN, TEMPLATE)

    def test_unknown_and_ambiguous_rejected(self):
        bad = [SITE.replace('example.test', 'other.test'),
               SITE + SITE[SITE.index('server {', SITE.index('server {') + 1):],
               SITE.replace('location = /panel/api/login', 'location /panel/api/login'),
               SITE.replace('proxy_pass http://127.0.0.1:8080;', 'proxy_pass http://127.0.0.1:9000;', 1),
               SITE.replace('    http2 on;', '    include /tmp/unknown;'),
               SITE.replace('    http2 on;', '    http2 on;\n    location = /panel/api/disaster/verify { client_max_body_size 5g; }'),
               SITE[:-3]]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                update.migrate_nginx(value, DOMAIN, TEMPLATE)

    def test_atomic_backup_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = root / 'site'
            backup = root / 'backup'
            site.write_text(SITE)
            site.chmod(0o640)
            self.assertTrue(update.apply_nginx_migration(site, backup, DOMAIN, TEMPLATE))
            self.assertEqual(backup.read_text(), SITE)
            self.assertEqual(site.stat().st_mode & 0o777, 0o640)
            self.assertFalse(update.apply_nginx_migration(site, backup, DOMAIN, TEMPLATE))
            link = root / 'link'
            link.symlink_to(site)
            with self.assertRaises(ValueError):
                update.apply_nginx_migration(link, backup, DOMAIN, TEMPLATE)

    def test_real_initial_template_ipv4_and_dual_stack(self):
        source = (Path(__file__).resolve().parents[1] / 'outputs/vps-backup/bootstrap_service.py').read_text()
        tree = ast.parse(source)
        http_expr = next(n.value for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'http' for t in n.targets))
        sites = [n.value for n in tree.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and isinstance(n.value.func.value, ast.Name) and n.value.func.value.id == 'site' and n.value.func.attr == 'write_text']
        for dual in (False, True):
            context = {
                'DOMAIN': DOMAIN,
                'listen_v6_80': '    listen [::]:80;\n' if dual else '',
                'listen_https_block': '    listen 127.0.0.1:8443 ssl;\n    http2 on;\n',
            }
            context['http'] = eval(compile(ast.Expression(http_expr), '<template>', 'eval'), context)
            installed = eval(compile(ast.Expression(sites[1].args[0]), '<template>', 'eval'), context)
            block = TEMPLATE.replace('example.com', DOMAIN)
            self.assertEqual(installed.count(block), 1)
            old = installed.replace(block, '')
            self.assertEqual(update.migrate_nginx(old, DOMAIN, TEMPLATE), installed)
            self.assertEqual(update.migrate_nginx(installed, DOMAIN, TEMPLATE), installed)
            self.assertEqual('listen [::]:80;' in installed, dual)

    def test_hardlink_and_atomic_write_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, backup, alias = root / 'site', root / 'backup', root / 'alias'
            site.write_text(SITE)
            os.link(site, alias)
            with self.assertRaises(ValueError):
                update.apply_nginx_migration(site, backup, DOMAIN, TEMPLATE)
            self.assertFalse(backup.exists())
            alias.unlink()
            with mock.patch.object(os, 'replace', side_effect=OSError('synthetic replace error')):
                with self.assertRaisesRegex(OSError, 'synthetic'):
                    update.apply_nginx_migration(site, backup, DOMAIN, TEMPLATE)
            self.assertEqual(site.read_text(), SITE)
            self.assertEqual(backup.read_text(), SITE)
            self.assertFalse(list(root.glob('.vps-panel-*')))

    def test_remote_failure_paths_restore_configuration(self):
        scenarios = ('nginx-test', 'nginx-reload', 'write', 'permission', 'web-restart', 'verify',
                     'rollback-nginx-test', 'rollback-nginx-reload', 'rollback-web-restart',
                     'rollback-verify', 'success', 'repeat')
        for scenario in scenarios:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                panel = root / 'panel'
                panel.mkdir()
                (panel / 'hosted.py').write_text('# synthetic')
                (panel / 'old.py').write_text('old_value = 1\n')
                data = root / 'data'
                data.mkdir()
                (data / 'hosts.json').write_text('{}')
                state = root / 'state'
                state.write_text('{}')
                site = root / 'site'
                initial = update.migrate_nginx(SITE, DOMAIN, TEMPLATE) if scenario == 'repeat' else SITE
                site.write_text(initial)
                site.chmod(0o640)
                old_stat = site.stat()
                backups = root / 'backups'
                backups.mkdir()
                archive = io.BytesIO()
                with tarfile.open(fileobj=archive, mode='w:gz') as tf:
                    for name, content in [('old.py', b'new_value = 2\n'), ('added.py', b'added_value = 3\n')]:
                        info = tarfile.TarInfo(name)
                        info.size = len(content)
                        tf.addfile(info, io.BytesIO(content))
                script = update.REMOTE.replace("P('/opt/vps-control')", f'P({str(panel)!r})')
                script = script.replace("'/var/lib/vps-web'", repr(str(data)))
                script = script.replace("P('/etc/vps-control/state.json')", f'P({str(state)!r})')
                script = script.replace("nginx_site=_detect_site_nginx_conf(DOMAIN)", f'nginx_site=P({str(site)!r})')
                script = script.replace("P('/root')", f'P({str(backups)!r})').replace("dir='/root'", f'dir={str(backups)!r}')
                script = script.replace("root=P(", "verify_panel_and_subscription = test_verify\nroot=P(", 1)
                calls = []
                verifies = []
                writes = []
                def run(args, **kwargs):
                    calls.append(args)
                    name = ('nginx-test' if args[:2] == ['nginx', '-t'] else
                            'nginx-reload' if args[:2] == ['systemctl', 'reload'] else 'web-restart')
                    count = sum(1 for call in calls if call == args)
                    if (name == scenario and count == 1) or (scenario == 'rollback-' + name and count == 2):
                        raise subprocess.CalledProcessError(1, args)
                def verify(*args, **kwargs):
                    verifies.append(kwargs)
                    if scenario in ('verify', 'rollback-nginx-test', 'rollback-nginx-reload', 'rollback-web-restart', 'rollback-verify') and len(verifies) == 1:
                        raise RuntimeError('synthetic verification failure')
                    if scenario == 'rollback-verify' and len(verifies) == 2:
                        raise RuntimeError('synthetic rollback verification failure')
                    return {'ok': True}
                real_write = Path.write_bytes
                def write(path, data):
                    writes.append(path.name)
                    if scenario == 'write' and path.name == 'added.py':
                        raise OSError('synthetic write failure')
                    return real_write(path, data)
                def chown(*args):
                    if scenario == 'permission' and os.fstat(args[0]).st_ino == (data / 'hosts.json').stat().st_ino:
                        raise OSError('synthetic permission failure')
                env = {'PAYLOAD': base64.b64encode(archive.getvalue()).decode(), 'NAMES': ['old.py', 'added.py'],
                       'DOMAIN': DOMAIN, 'VAULT_DOMAIN': None, 'NGINX_TEMPLATE': TEMPLATE, 'test_verify': verify}
                account = types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
                with mock.patch.object(subprocess, 'run', side_effect=run), mock.patch.object(subprocess, 'check_output', return_value=b'1'), mock.patch.object(pwd, 'getpwnam', return_value=account), mock.patch.object(os, 'fchown', side_effect=chown) as ownership, mock.patch.object(Path, 'write_bytes', new=write):
                    if scenario in ('success', 'repeat'):
                        exec(script, env)
                    else:
                        with self.assertRaises((RuntimeError, OSError, subprocess.CalledProcessError)) as caught:
                            exec(script, env)
                        if scenario.startswith('rollback-'):
                            self.assertIn('回滚', str(caught.exception))
                if scenario in ('success', 'repeat'):
                    self.assertEqual((panel / 'old.py').read_text(), 'new_value = 2\n')
                    self.assertEqual((panel / 'added.py').read_text(), 'added_value = 3\n')
                    self.assertEqual(stat.S_IMODE((data / 'hosts.json').stat().st_mode), 0o600)
                    self.assertGreaterEqual(ownership.call_count, 1)
                    self.assertEqual(site.read_text(), update.migrate_nginx(SITE, DOMAIN, TEMPLATE))
                    self.assertEqual(calls.count(['nginx', '-t']), 0 if scenario == 'repeat' else 1)
                else:
                    if scenario == 'permission':
                        self.assertEqual(writes, ['old.py', 'added.py'])
                        self.assertIn('synthetic permission failure', str(caught.exception))
                    self.assertEqual((panel / 'old.py').read_text(), 'old_value = 1\n')
                    self.assertFalse((panel / 'added.py').exists())
                    self.assertEqual(site.read_text(), SITE)
                    restored = site.stat()
                    self.assertEqual((restored.st_uid, restored.st_gid, stat.S_IMODE(restored.st_mode)),
                                     (old_stat.st_uid, old_stat.st_gid, stat.S_IMODE(old_stat.st_mode)))
                    self.assertEqual(len(list(backups.glob('vps-panel-update-*/nginx-site.conf'))), 1)
                    self.assertIn(['systemctl', 'restart', 'vps-web'], calls)

    def test_remote_rollback_to_pre_batch3_legacy_panel_succeeds(self):
        """Upgrading from a pre-Batch-3 panel lacking new endpoints/assets must roll back cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            panel = root / 'panel'
            panel.mkdir()
            (panel / 'web').mkdir()
            (panel / 'hosted.py').write_text('# legacy hosted\n')
            data = root / 'data'
            data.mkdir()
            (data / 'hosts.json').write_text('{}')
            uid = '11111111-1111-4111-8111-111111111111'
            token = 'A' * 43
            state = root / 'state'
            state.write_text(json.dumps({
                'endpoint': 'node.example.test',
                'users': [{'id': uid, 'enabled': True, 'subscription_token': token}],
            }))
            site = root / 'site'
            site.write_text(update.migrate_nginx(SITE, DOMAIN, TEMPLATE))
            backups = root / 'backups'
            backups.mkdir()

            archive = io.BytesIO()
            new_files = [
                ('hosted.py', b'# new hosted\n'),
                ('home_ui.py', b'# new home_ui\n'),
                ('web/ui-prefs.js', b"'use strict';\n"),
            ]
            with tarfile.open(fileobj=archive, mode='w:gz') as tf:
                for name, content in new_files:
                    info = tarfile.TarInfo(name)
                    info.size = len(content)
                    tf.addfile(info, io.BytesIO(content))

            vless_body = f'vless://{uid}@node.example.test:443?security=reality#n\n'.encode()
            legacy_endpoints = {
                '/': (200, b'<html>legacy home</html>'),
                '/panel/login': (200, b'<html>legacy login</html>'),
                '/sub-assets/shadowrocket.conf': (200, b'[Rule]\nFINAL,PROXY\n'),
                f'/sub/{token}?format=vless': (200, vless_body),
                f'/sub/{token}?format=shadowrocket': (200, base64.b64encode(vless_body)),
                f'/sub/{token}?format=mihomo': (200, json.dumps({'proxies': [{'name': 'n', 'uuid': uid}]}).encode()),
                f'/sub/{token}?format=singbox': (200, json.dumps({'outbounds': [{'uuid': uid}]}).encode()),
            }
            def fake_https_get(domain, path, timeout=5, accept='*/*'):
                # Simulate upgrade failure on new endpoint (404), then rollback succeeds on legacy baseline
                return legacy_endpoints.get(path, (404, b'not found'))

            script = update.REMOTE.replace("P('/opt/vps-control')", f'P({str(panel)!r})')
            script = script.replace("'/var/lib/vps-web'", repr(str(data)))
            script = script.replace("P('/etc/vps-control/state.json')", f'P({str(state)!r})')
            script = script.replace("nginx_site=_detect_site_nginx_conf(DOMAIN)", f'nginx_site=P({str(site)!r})')
            script = script.replace("P('/root')", f'P({str(backups)!r})').replace("dir='/root'", f'dir={str(backups)!r}')
            script = script.replace('root=P(', '_local_https_get = test_get\nroot=P(', 1)

            env = {
                'PAYLOAD': base64.b64encode(archive.getvalue()).decode(),
                'NAMES': [n for n, _ in new_files],
                'DOMAIN': DOMAIN,
                'VAULT_DOMAIN': None,
                'NGINX_TEMPLATE': TEMPLATE,
                'test_get': fake_https_get,
            }
            account = types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            printed = []
            with mock.patch.object(subprocess, 'run', return_value=None), \
                    mock.patch.object(subprocess, 'check_output', return_value=b'1'), \
                    mock.patch.object(pwd, 'getpwnam', return_value=account), \
                    mock.patch.object(os, 'fchown', return_value=None), \
                    mock.patch('builtins.print', side_effect=lambda *a, **kw: printed.append(' '.join(map(str, a)))):
                with self.assertRaisesRegex(RuntimeError, '页面复验失败'):
                    exec(script, env)
            # Rollback must have removed newly added files, restored legacy hosted.py, and verified rollback cleanly
            self.assertEqual((panel / 'hosted.py').read_text(), '# legacy hosted\n')
            self.assertFalse((panel / 'home_ui.py').exists())
            self.assertFalse((panel / 'web/ui-prefs.js').exists())
            rollback_events = [json.loads(line) for line in printed if 'rolled_back' in line]
            self.assertEqual(len(rollback_events), 1)
            self.assertTrue(rollback_events[0]['rolled_back'])
            self.assertTrue(rollback_events[0]['rollback_verified'])
            self.assertTrue(rollback_events[0]['verification']['rollback_mode'])

    def test_bootstrap_service_subdomain_does_not_double_replace_example_com(self):
        """P0-2: DOMAIN='ops.example.com' must never produce ops.ops.example.com in port-80 or 8443 blocks."""
        bs_path = Path(__file__).resolve().parents[1] / 'outputs/vps-backup/bootstrap_service.py'
        src = bs_path.read_text(encoding='utf-8')
        # Extract the HTTP & HTTPS config generation slice and execute it against a temp site file
        m_http = src.index("has_ipv6=")
        m_end = src.index("stream_dir=P('/etc/nginx/streams-enabled')")
        snippet = src[m_http:m_end]
        # Skip certbot/systemctl calls inside the extracted slice by stubbing them cleanly
        with tempfile.TemporaryDirectory() as td:
            site_file = Path(td) / 'vps-site.conf'
            env = {
                'P': lambda p: site_file if str(p) == '/etc/nginx/conf.d/vps-site.conf' else (Path(td) / 'fake-missing'),
                'DOMAIN': 'ops.example.com',
                'NODE_DOMAIN': 'node.ops.example.com',
                'run': lambda *a, **kw: '',
                'stage': lambda *a, **kw: None,
                'nginx_supports_http2_directive': lambda: True,
            }
            # Replace hardcoded site assignment before snippet runs
            exec("site = P('/etc/nginx/conf.d/vps-site.conf')\n" + snippet, env)
            rendered = site_file.read_text(encoding='utf-8')
            self.assertNotIn('ops.ops.example.com', rendered)
            self.assertEqual(rendered.count('server_name ops.example.com;'), 2)
            self.assertIn('return 301 https://ops.example.com$request_uri;', rendered)
            self.assertIn('ssl_certificate /etc/letsencrypt/live/ops.example.com/fullchain.pem;', rendered)
            self.assertIn('proxy_set_header Host ops.example.com;', rendered)


if __name__ == '__main__':
    unittest.main()
