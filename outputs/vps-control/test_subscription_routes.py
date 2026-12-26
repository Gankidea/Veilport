import ast
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit
from unittest.mock import patch

import app
import remote
import subscription_routes as subscriptions
import web_access
from test_control import state


class SubscriptionSourcesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name)
        self.patches = [patch.object(app, 'DATA', self.data),
                        patch.dict(app.os.environ, {'VPS_CONTROL_ORIGIN':'https://example.com'})]
        for item in self.patches:
            item.start(); self.addCleanup(item.stop)
        self.old = {'id':'old','host':'192.0.2.1','port':22,'user':'root','name':'old', 'local':True,'host_key_alias':'old-pin'}
        self.new = {'id':'new','host':'192.0.2.2','port':22,'user':'root','name':'new','identity':'MAC-ORIGINAL','host_key_alias':'new-pin'}
        app.save_hosts({'hosts':[self.old,self.new]})
        self.node = state()
        self.node['users'][0]['subscription_token'] = 'a'*43
        self.user = self.node['users'][0]

    def run_request(self, host, request):
        node = copy.deepcopy(self.node)
        if request['action']=='status':
            return {'installed':True,'active':True,'node':node}
        if request['action']=='subscription_config':
            user=next((u for u in node['users'] if u.get('subscription_token')==request['token'] and u['enabled']),None)
            if user is None:
                raise ValueError('disabled or reset')
            node['users'] = [user]
        return node

    def test_personal_assignment_changes_only_that_subscription_and_uses_target_ip(self):
        self.node['users'].append(dict(self.user,id='another',subscription_token='b'*43))
        with patch.object(app,'ssh_run',side_effect=self.run_request), \
                patch.object(app,'probe',return_value={'exit_ip':self.new['host']}) as probe:
            subscriptions.publish(self.new,self.old,self.user['id'])
            self.assertEqual(probe.call_args.args[0]['endpoint'],self.new['host'])
            self.assertFalse((self.data/'subscription-host.json').exists())
            node=subscriptions.resolve('a'*43)
            self.assertEqual(node['endpoint'],self.new['host'])
            self.assertEqual(subscriptions.resolve('b'*43)['endpoint'],self.node['endpoint'])
            self.assertEqual(subscriptions.default_source()['id'],'old')

    def test_reset_at_original_authority_cannot_be_bypassed_by_copied_token(self):
        row={self.user['id']:{'host_id':'new','source_id':'old','endpoint':self.new['host'],
                              'token_hash':hashlib.sha256(b'a'*43).hexdigest()}}
        app.remote.atomic(self.data/'subscription-routes.json',row)
        with patch.object(app,'ssh_run',side_effect=ValueError('disabled')) as run:
            with self.assertRaises(ValueError):subscriptions.resolve('a'*43)
            self.assertEqual(run.call_count,1)
            self.assertEqual(run.call_args.args[0]['id'],'old')

    def test_default_export_uses_published_remote_entry(self):
        self.node['endpoint'] = 'internal.example.org'
        app.remote.atomic(self.data/'subscription-host.json', {'host_id':'new', 'endpoint':self.new['host']})
        with patch.object(app,'ssh_run',side_effect=self.run_request):
            sub = subscriptions.resolve(self.user['subscription_token'])
            export = app.action({'action':'export','host_id':'new','args':{'user_id':self.user['id']}})
            self.assertEqual(urlsplit(export['uri']).hostname, sub['endpoint'])
            self.assertEqual(export['node']['endpoint'], self.new['host'])

    def test_numeric_addresses_follow_the_assigned_node_not_the_website(self):
        self.node.update(endpoint='node.example.com', ipv6_endpoint='v6.example.com',
                         public_ipv4='8.8.8.8', public_ipv6='2606:4700:4700::1111')
        def request(host, req):
            result = self.run_request(host, req)
            if host['id'] == 'new':
                result.get('node', result).update(public_ipv4='1.1.1.1', public_ipv6='2606:4700:4700::1001')
            return result
        for target, v4, v6 in [(self.new, self.new['host'], '2606:4700:4700::1001'),
                               (self.old, '8.8.8.8', self.node['public_ipv6'])]:
            with patch.object(app, 'ssh_run', side_effect=request), \
                    patch.object(app, 'probe', return_value={'exit_ip': target['host']}):
                subscriptions.publish(target, self.old, self.user['id'])
                exported = app.action({'action':'export', 'host_id':'old', 'args':{'user_id':self.user['id']}})
                self.assertEqual(exported['node']['rocket_endpoint'], v4)
                self.assertEqual(exported['node']['rocket_ipv6_endpoint'], v6)

    def test_ipv6_failure_or_wrong_exit_never_publishes_dual_stack(self):
        self.node['ipv6_endpoint'] = 'v6.example.org'
        for bad in (RuntimeError('transport unavailable'), {'exit_ip':'192.0.2.99'}):
            with patch.object(app, 'ssh_run', side_effect=self.run_request), \
                 patch.object(app, 'probe', side_effect=[{'exit_ip':self.new['host']},bad]) as probe:
                with self.assertRaisesRegex(ValueError,'IPv6'):
                    subscriptions.publish(self.new,self.old,self.user['id'])
                self.assertEqual(probe.call_args.args[0]['endpoint'], self.node['ipv6_endpoint'])
                self.assertEqual(subscriptions.routes(), {})

    def test_bad_credentials_or_wrong_exit_never_publish(self):
        bad=copy.deepcopy(self.user);bad['subscription_token']='mismatch'
        with patch.object(app,'ssh_run',side_effect=[{'installed':True,'active':True},self.node,{'users':[bad]}]), \
                patch.object(app,'probe') as probe:
            with self.assertRaisesRegex(ValueError,'凭据或启用状态不一致'):
                subscriptions.publish(self.new,self.old,self.user['id'])
            probe.assert_not_called()
        with patch.object(app,'ssh_run',side_effect=self.run_request), \
                patch.object(app,'probe',return_value={'exit_ip':'192.0.2.99'}):
            with self.assertRaisesRegex(ValueError,'真实出口'):subscriptions.publish(self.new,self.old,self.user['id'])
        self.assertFalse((self.data/'subscription-routes.json').exists())

    def test_missing_person_is_imported_without_replacing_target_node(self):
        with patch.object(app,'ssh_run',side_effect=[{'installed':True,'active':True,'node':self.node},
                                                    self.node,{'users':[]},{},{'users':[self.user]}]) as run, \
                patch.object(app,'probe',return_value={'exit_ip':self.new['host']}):
            subscriptions.publish(self.new,self.old,self.user['id'])
        self.assertEqual(run.call_args_list[-2].args[1],{'action':'import_subscription_user','user':self.user})
        self.assertEqual(subscriptions.routes()[self.user['id']]['host_id'],'new')

    def test_failed_switch_undoes_only_the_new_import_and_keeps_existing_route(self):
        uid = self.user['id']
        route = {'host_id': 'old', 'source_id': 'old', 'endpoint': self.node['endpoint'],
                 'token_hash': hashlib.sha256(b'a' * 43).hexdigest()}
        app.remote.atomic(self.data / 'subscription-routes.json', {uid: route})
        status = {'installed': True, 'active': True, 'node': self.node}
        with patch.object(app, 'ssh_run', side_effect=[status, self.node, {'users': []}, {}, self.node, {}]) as run, \
                patch.object(app, 'probe', return_value={'exit_ip': '192.0.2.99'}):
            with self.assertRaisesRegex(ValueError, '真实出口'):
                subscriptions.publish(self.new, self.old, uid)
        self.assertEqual(run.call_args_list[-1].args, (self.new, {'action': 'rollback_subscription_import', 'user': self.user}))
        self.assertEqual(subscriptions.routes(), {uid: route})

    def test_rejects_stale_source_or_revoked_host_before_accessing_nodes(self):
        with patch.object(app, 'ssh_run') as run:
            with self.assertRaisesRegex(ValueError, '原配置所在主机'):
                subscriptions.publish(self.old, self.new, self.user['id'])
            with self.assertRaisesRegex(ValueError, '网站授权不可用'):
                subscriptions.publish(dict(self.new, revocation={'state': 'pending'}), self.old, self.user['id'])
            run.assert_not_called()

    def test_client_formats_follow_current_route_and_host_rename(self):
        self.new['name'] = '德国法兰克福 100 Mbps'
        app.save_hosts({'hosts': [self.old, self.new]})
        uid = self.user['id']
        with patch.object(app, 'ssh_run', side_effect=self.run_request), \
                patch.object(app, 'probe', side_effect=lambda n: {
                    'exit_ip': self.old['host'] if n['endpoint'] == self.node['endpoint'] else n['endpoint']}):
            subscriptions.publish(self.new, self.old, uid)
            node = subscriptions.resolve('a' * 43)
            config = app.action({'host_id': 'old', 'action': 'export', 'args': {'user_id': uid}})
            self.assertEqual(config['node']['endpoint'], self.new['host'])
            self.assertEqual(unquote(urlsplit(config['uri']).fragment), self.new['name'])
            self.assertEqual(json.loads(config['mihomo'])['proxies'][0]['name'], self.new['name'])
            singbox = json.loads(config['singbox'])
            self.assertEqual(singbox['outbounds'][0]['tag'], self.new['name'])
            self.assertEqual(singbox['route']['final'], self.new['name'])
            self.assertEqual(singbox['dns']['servers'][0]['detour'], self.new['name'])
            self.assertEqual(node['users'][0]['id'], uid)
            with patch.object(app, 'ssh_address', return_value=self.new['host']):
                app.manage_hosts({'op': 'update', 'host_id': 'new', 'name': '德国法兰克福 100 Mbps · 备用'})
            self.assertEqual(subscriptions.resolve('a' * 43)['name'], '德国法兰克福 100 Mbps · 备用')
            subscriptions.publish(self.old, self.old, uid, inherit=True)
            self.assertEqual(subscriptions.resolve('a' * 43)['name'], self.old['name'])

    def test_rollback_removes_only_the_exact_temporary_user(self):
        target = copy.deepcopy(self.node)
        target['users'][0] = dict(self.user, id='7cc55336-1202-4c21-bbab-3476ed3f3dce',
                                  subscription_token='b'*43)
        target['users'].append(copy.deepcopy(self.user))
        path = self.data / 'target.json'
        remote.atomic(path, remote.validate(target))
        base = copy.deepcopy(target['users'][:1])
        request = {'action': 'rollback_subscription_import', 'user': self.user}
        with patch.object(remote, 'STATE', path), patch.object(remote, 'USAGE_FILE', self.data / 'usage.json'), \
                patch.object(remote.os, 'geteuid', return_value=0), patch.object(remote, 'status', return_value={}), \
                patch.object(remote, 'apply', side_effect=lambda s: remote.atomic(path, s)):
            updated = copy.deepcopy(target)
            updated['users'][1]['name'] = '另一次修改'
            remote.atomic(path, updated)
            with self.assertRaisesRegex(ValueError, '目标配置已变化'):
                remote.run(request)
            remote.atomic(path, target)
            remote.run(request)
            remote.run(request)
        self.assertEqual(json.loads(path.read_text())['users'], base)

    def test_import_uses_existing_node_rollback_without_extra_user_snapshot(self):
        path = self.data / 'target.json'
        remote.atomic(path, remote.validate(self.node))
        added = dict(self.user, id='7cc55336-1202-4c21-bbab-3476ed3f3dce', subscription_token='b'*43)
        with patch.object(remote, 'STATE', path), patch.object(remote, 'ROOT', self.data), \
                patch.object(remote.os, 'geteuid', return_value=0), patch.object(remote, 'apply') as apply:
            remote.run({'action': 'import_subscription_user', 'user': added})
        self.assertEqual(len(apply.call_args.args[0]['users']), 2)
        self.assertEqual(list(self.data.glob('before-subscription-import-*.json')), [])

    def test_default_save_error_restores_previous_personal_authority(self):
        uid = self.user['id']
        previous = {uid: {'host_id': 'new', 'source_id': 'old'}}
        app.remote.atomic(self.data/'subscription-routes.json', previous)
        save = subscriptions.save
        def fail_default(path, data):
            if path.name == 'subscription-host.json':
                raise OSError('disk')
            save(path, data)
        with patch.object(app, 'ssh_run', side_effect=self.run_request), \
                patch.object(app, 'probe', return_value={'exit_ip': self.new['host']}), \
                patch.object(subscriptions, 'save', side_effect=fail_default), self.assertRaises(RuntimeError):
            subscriptions.publish(self.new)
        self.assertEqual(subscriptions.routes(), previous)
        self.assertEqual(subscriptions.default_source()['id'], 'old')

    def assign(self, source='old', target='new'):
        row = {'host_id':target, 'source_id':source, 'endpoint':self.new['host'],
               'token_hash':hashlib.sha256(b'a'*43).hexdigest()}
        remote.atomic(self.data/'subscription-routes.json', {self.user['id']:row})
        return row

    def test_unrelated_copy_delete_leaves_assignment_intact(self):
        row = self.assign()
        app.save_hosts({'hosts':[self.old, self.new, dict(self.new,id='third',host='192.0.2.3')]})
        with patch.object(app, 'ssh_run', return_value={}) as run:
            app.action({'host_id':'third','action':'delete_user','args':{'user_id':self.user['id']}})
        self.assertEqual(run.call_count, 1)
        self.assertEqual(subscriptions.routes()[self.user['id']], row)

    def test_explicit_route_never_falls_back_after_partial_reset(self):
        self.assign()
        self.user['subscription_token'] = 'c'*43
        with patch.object(app,'ssh_run',side_effect=self.run_request), self.assertRaises(ValueError):
            subscriptions.resolve('c'*43)

    def test_same_host_assignment_refreshes_hash_after_reset(self):
        self.assign('old','old')
        with patch.object(app,'ssh_run',side_effect=self.run_request), \
                patch.object(subscriptions.secrets,'token_urlsafe',return_value='c'*43):
            app.action({'host_id':'old','action':'subscription_reset','args':{'user_id':self.user['id']}})
        self.assertEqual(subscriptions.routes()[self.user['id']]['token_hash'],hashlib.sha256(b'c'*43).hexdigest())

    def test_last_source_user_prevents_any_target_delete(self):
        self.assign()
        writes = []
        def request(host, req):
            if req['action'] != 'backup':
                writes.append(host['id'])
                if host == self.old:
                    raise ValueError('至少保留一位用户')
            return self.run_request(host,req)
        with patch.object(app,'ssh_run',side_effect=request), self.assertRaises(ValueError):
            app.action({'host_id':'old','action':'delete_user','args':{'user_id':self.user['id']}})
        self.assertEqual(writes, [])

    def test_assigned_user_stop_and_token_reset_reach_the_actual_server(self):
        self.assign()
        with patch.object(app,'ssh_run',side_effect=self.run_request) as run:
            app.action({'host_id':'old','action':'toggle_user','args':{'user_id':self.user['id']}})
        writes=[c.args for c in run.call_args_list if c.args[1]['action']!='backup']
        self.assertEqual([h['id'] for h,_ in writes],['new','old'])
        self.assertTrue(all(r=={'action':'set_user_enabled','user_id':self.user['id'],'enabled':False,
                                'expected_user':self.user} for _,r in writes))
        with patch.object(app,'ssh_run',side_effect=self.run_request) as run, \
                patch.object(subscriptions.secrets,'token_urlsafe',return_value='c'*43):
            result=app.action({'host_id':'old','action':'subscription_reset','args':{'user_id':self.user['id']}})
        self.assertEqual(result['token'],'c'*43)
        writes=[c.args for c in run.call_args_list if c.args[1]['action']!='backup']
        self.assertEqual([h['id'] for h,_ in writes],['new','old'])
        self.assertTrue(all(r['action']=='set_subscription_token' and r['token']=='c'*43 for _,r in writes))
        self.assertEqual(subscriptions.routes()[self.user['id']]['token_hash'],hashlib.sha256(b'c'*43).hexdigest())
        self.user['subscription_token']='c'*43
        with patch.object(app,'ssh_run',side_effect=self.run_request) as run, \
                patch.object(subscriptions.secrets,'token_urlsafe',return_value='d'*43):
            app.action({'host_id':'new','action':'subscription_reset','args':{'user_id':self.user['id']}})
        writes=[c.args for c in run.call_args_list if c.args[1]['action']!='backup']
        self.assertEqual([h['id'] for h,_ in writes],['new','old'])

    def test_follow_default_removes_personal_route_and_protects_dependency_before_delete(self):
        with patch.object(app,'ssh_run',side_effect=self.run_request), \
                patch.object(app,'probe',return_value={'exit_ip':self.new['host']}):
            subscriptions.publish(self.new,self.old,self.user['id'])
        with self.assertRaisesRegex(ValueError,'订阅依赖'):
            app.manage_hosts({'op':'delete','host_id':'new'})
        with patch.object(app,'ssh_run',side_effect=self.run_request), \
                patch.object(app,'probe',return_value={'exit_ip':self.old['host']}):
            result = subscriptions.publish(self.old,self.old,self.user['id'])
            self.assertIsNone(result['route'])
        self.assertEqual(subscriptions.routes(),{})

    def test_delete_retries_after_target_succeeded_and_source_disconnected(self):
        row={self.user['id']:{'host_id':'new','source_id':'old','endpoint':self.new['host'],
                              'token_hash':hashlib.sha256(b'a'*43).hexdigest()}}
        app.remote.atomic(self.data/'subscription-routes.json',row)
        paths={hid:self.data/(hid+'.json') for hid in ('old','new')}
        for path in paths.values():
            node=copy.deepcopy(self.node)
            node['users'].append(dict(self.user,id='7cc55336-1202-4c21-bbab-3476ed3f3dce'))
            path.write_text(json.dumps(node))
        interrupted=False
        def execute(host,request):
            nonlocal interrupted
            if host['id']=='old' and not interrupted:
                interrupted=True
                raise RuntimeError('source disconnected')
            with patch.object(remote,'STATE',paths[host['id']]):
                return remote.run(request)
        def commit(node):
            remote.atomic(remote.STATE,node)
            return {'updated':True}
        with patch.object(app,'ssh_run',side_effect=execute), \
                patch.object(remote.os,'geteuid',return_value=0), \
                patch.object(remote,'USAGE_FILE',self.data/'usage.json'), \
                patch.object(remote,'apply',side_effect=commit) as apply, \
                patch.object(remote,'status',return_value={'active':True}):
            request={'host_id':'old','action':'delete_user','args':{'user_id':self.user['id']}}
            with self.assertRaisesRegex(RuntimeError,'source disconnected'):
                app.action(request)
            # Preflight reads both machines before any write; a failed read changes nothing.
            self.assertIn(self.user['id'],subscriptions.routes())
            self.assertTrue(all(len(json.loads(path.read_text())['users'])==2 for path in paths.values()))
            app.action(request)
            self.assertEqual(subscriptions.routes(),{})
            self.assertEqual(apply.call_count,2)
        self.assertTrue(all(len(json.loads(path.read_text())['users'])==1 for path in paths.values()))

    def test_default_change_keeps_personal_assignments_and_settings_hide_tokens(self):
        with patch.object(app,'ssh_run',side_effect=self.run_request), \
                patch.object(app,'probe',return_value={'exit_ip':self.new['host']}):
            subscriptions.publish(self.new,self.old,self.user['id'])
            subscriptions.publish(self.new)
            result=subscriptions.settings()
        self.assertEqual(result['default_host_id'],'new')
        self.assertEqual(result['routes'][self.user['id']]['host_id'],'new')
        self.assertEqual(result['routes'][self.user['id']]['source_id'],'new')
        self.assertEqual(result['configuration']['node']['users'][0]['id'], self.user['id'])
        self.assertNotIn('token',json.dumps(result))

    def test_mac_delegation_transfers_only_public_key_and_journals_before_authorization(self):
        (self.data/'known_hosts').write_text('new-pin ssh-ed25519 AAAA\n')
        seen=[]
        def execute(host,script):
            ast.parse(script)
            self.assertNotIn('MAC-ORIGINAL',script)
            seen.append(host['id'])
            if len(seen)==2:
                self.assertEqual(app.host_by_id('new')['web_access']['state'],'unknown')
                self.assertIn('restrict,from=',script);self.assertNotIn('expiry-time=',script)  # 永久授权(仍限来源IP)
            return {'public_key':'ssh-ed25519 AAAA','authorized':True}
        with patch.dict(app.os.environ,{'VPS_CONTROL_ORIGIN':''}),patch.object(web_access,'execute',side_effect=execute):
            web_access.grant(self.old,self.new)
        self.assertEqual(seen,['old','new','old'])
        self.assertEqual(app.host_by_id('new')['web_access']['state'],'authorized')

    def test_delegation_revoke_checks_subscriptions_before_revoking_and_keeps_unknown_on_failure(self):
        receipt={'panel_id':'old','target_id':'new','public_key':'ssh-ed25519 AAAA','state':'authorized'}
        self.new['web_access']=receipt
        app.save_hosts({'hosts':[self.old,self.new]})
        with patch.object(web_access,'execute',side_effect=RuntimeError('subscription in use')), \
                patch.object(app,'revoke_public_key') as revoke:
            with self.assertRaises(RuntimeError):web_access.revoke(self.old,self.new)
            revoke.assert_not_called()
        with patch.object(web_access,'execute',return_value={}), \
                patch.object(app,'revoke_public_key',side_effect=RuntimeError('lost response')):
            with self.assertRaises(RuntimeError):web_access.revoke(self.old,self.new)
        self.assertEqual(app.host_by_id('new')['web_access']['state'],'unknown')

    def test_settings_returns_per_host_usage_and_distinguishes_off_or_unavailable(self):
        off_host = {'id':'off','host':'192.0.2.3','port':22,'user':'root','name':'off-node','host_key_alias':'off-pin'}
        down_host = {'id':'down','host':'192.0.2.4','port':22,'user':'root','name':'down-node','host_key_alias':'down-pin'}
        revoked_host = {'id':'rev','host':'192.0.2.5','port':22,'user':'root','name':'rev-node','revocation':{'state':'pending'}}
        app.save_hosts({'hosts':[self.old, off_host, down_host, revoked_host]})

        node_ok = copy.deepcopy(self.node)
        node_ok['monitor_enabled'] = True
        node_ok['users'][0]['usage'] = {'uplink': 100, 'downlink': 200, 'online': 1}
        summary_ok = {'all_time': {'uplink': 100, 'downlink': 200, 'total': 300}, 'online_total': 1, 'series_24h': [], 'series_14d': []}

        node_off = copy.deepcopy(self.node)
        node_off['monitor_enabled'] = False
        node_off['users'][0]['usage'] = {'uplink': 0, 'downlink': 0, 'online': 0}

        def fake_ssh(host, req):
            if req['action'] != 'status':
                raise AssertionError(req)
            if host['id'] == 'old':
                return {'installed': True, 'active': True, 'node': node_ok, 'usage_summary': summary_ok}
            if host['id'] == 'off':
                return {'installed': True, 'active': True, 'node': node_off, 'usage_summary': {'all_time': {'uplink': 0, 'downlink': 0, 'total': 0}, 'online_total': 0, 'series_24h': [], 'series_14d': []}}
            if host['id'] == 'down':
                raise RuntimeError('ssh unreachable')
            raise AssertionError(host['id'])

        with patch.object(app, 'ssh_run', side_effect=fake_ssh):
            result = subscriptions.settings()
        by_id = {row['host_id']: row for row in result['usage_by_host']}
        self.assertEqual(set(by_id), {'old', 'off', 'down', 'rev'})
        self.assertEqual(by_id['old']['state'], 'ok')
        self.assertEqual(by_id['old']['usage_summary']['all_time']['total'], 300)
        self.assertEqual(by_id['off']['state'], 'monitor_off')
        self.assertFalse(by_id['off']['monitor_enabled'])
        self.assertEqual(by_id['down']['state'], 'unavailable')
        self.assertIsNone(by_id['down']['usage_summary'])
        self.assertEqual(by_id['rev']['state'], 'unauthorized')
        self.assertNotIn('token', json.dumps(result))

    def test_cross_host_publish_and_rollback_handle_transient_enforced_suspended(self):
        # P1-7: publish strips source transient enforced_suspended; change_user rollback tolerates transient diff
        uid = self.user['id']
        other = dict(self.user, id='22222222-2222-4222-8222-222222222222', name='other', subscription_token='b' * 43)
        states = {
            'old': copy.deepcopy(self.node),
            'new': copy.deepcopy(self.node),
        }
        states['old']['users'][0]['enforced_suspended'] = True
        states['old']['users'][0]['enforced_reason'] = 'quota'
        states['new']['users'] = [copy.deepcopy(other)]

        def host_ssh(host, req):
            st = states[host['id']]
            act = req['action']
            if act == 'status':
                return {'installed': True, 'active': True, 'node': copy.deepcopy(st)}
            if act == 'backup':
                return copy.deepcopy(st)
            if act == 'import_subscription_user':
                st['users'].append(copy.deepcopy(req['user']))
                return {'installed': True}
            raise AssertionError(req)

        with patch.object(app, 'ssh_run', side_effect=host_ssh), \
                patch.object(app, 'probe', side_effect=lambda n: {'exit_ip': self.new['host']}):
            subscriptions.publish(self.new, self.old, uid)
        imported = next(u for u in states['new']['users'] if u['id'] == uid)
        self.assertNotIn('enforced_suspended', imported)

        # Simulate target having enforced_suspended=True before update_user, which clears it on target,
        # while source fails -> rollback must recognize and cleanly undo target without raising uncertain error.
        imported['enforced_suspended'] = True
        imported['enforced_reason'] = 'quota'
        undo_seen = []

        def flaky_ssh(host, req):
            if req['action'] == 'update_user' and host['id'] == 'old':
                raise RuntimeError('source unreachable')
            if req['action'] == 'update_user' and host['id'] == 'new':
                u = next(x for x in states['new']['users'] if x['id'] == uid)
                if req.get('quota_gb') == 50:
                    u['quota_gb'] = 50
                    u.pop('enforced_suspended', None)
                    u.pop('enforced_reason', None)
                    return {'installed': True}
                undo_seen.append(req)
                u['quota_gb'] = req.get('quota_gb', 0)
                return {'installed': True}
            return host_ssh(host, req)

        with patch.object(app, 'ssh_run', side_effect=flaky_ssh):
            with self.assertRaisesRegex(RuntimeError, 'source unreachable'):
                subscriptions.change_user(self.old, {'action': 'update_user', 'user_id': uid, 'name': self.user['name'], 'quota_gb': 50})
        self.assertEqual(len(undo_seen), 1)
        self.assertEqual(next(u for u in states['new']['users'] if u['id'] == uid).get('quota_gb', 0), 0)

        # P2-4: legacy user lacking max_online_ips rolls back max_online_ips to 0 cleanly when second host fails
        undo_ips = []
        imported.pop('max_online_ips', None)

        def flaky_ips_ssh(host, req):
            if req['action'] == 'update_user' and host['id'] == 'old':
                raise RuntimeError('source unreachable')
            if req['action'] == 'update_user' and host['id'] == 'new':
                u = next(x for x in states['new']['users'] if x['id'] == uid)
                if req.get('max_online_ips') == 3:
                    u['max_online_ips'] = 3
                    return {'installed': True}
                undo_ips.append(req)
                u['max_online_ips'] = req.get('max_online_ips', 0)
                return {'installed': True}
            return host_ssh(host, req)

        with patch.object(app, 'ssh_run', side_effect=flaky_ips_ssh):
            with self.assertRaisesRegex(RuntimeError, 'source unreachable'):
                subscriptions.change_user(self.old, {'action': 'update_user', 'user_id': uid, 'name': self.user['name'], 'max_online_ips': 3})
        self.assertEqual(len(undo_ips), 1)
        self.assertEqual(undo_ips[0].get('max_online_ips'), 0)
        self.assertEqual(next(u for u in states['new']['users'] if u['id'] == uid).get('max_online_ips'), 0)
