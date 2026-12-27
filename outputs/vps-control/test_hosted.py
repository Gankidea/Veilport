"""Remote management authentication, subscription and listener regression checks."""
import base64
import copy
import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import app
import hosted
import remote
from test_control import state


class HostedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data_patch = patch.object(app, "DATA", self.root)
        self.auth_patch = patch.object(hosted, "AUTH", self.root / "admin.json")
        self.data_patch.start()
        self.auth_patch.start()
        hosted.reset_sessions_cache()
        hosted.ATTEMPTS.clear()
        hosted.TOTP_ATTEMPTS.clear()
        hosted.TOTP_PROMPT_ATTEMPTS.clear()
        hosted.TOTP_PROMPT_AUDIT_LAST.clear()
        hosted.SENSITIVE_OP_ATTEMPTS.clear()
        hosted.PASSKEY_LOGIN_CHALLENGES.clear()
        hosted.PASSKEY_REGISTER_CHALLENGES.clear()
        hosted.PASSKEY_LOGIN_ATTEMPTS.clear()
        hosted.PASSKEY_OPTIONS_ATTEMPTS.clear()
        hosted.DISASTER_RESTORE_TICKETS.clear()
        hosted.AUTH.write_text(json.dumps(hosted.password_record("test-password-123")))
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), hosted.HostedHandler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.auth_patch.stop()
        self.data_patch.stop()
        self.temp.cleanup()

    def request(self, path, body=None, **headers):
        defaults = {"Host": "example.com", "X-Forwarded-Proto": "https", "Connection": "close"}
        if body is not None:
            defaults.update({"Origin": hosted.ORIGIN, "Content-Type": "application/json"})
        defaults.update(headers)
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            conn.request("GET" if body is None else "POST", path,
                         None if body is None else json.dumps(body), defaults)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def login(self, password="test-password-123"):
        code, headers, body = self.request("/panel/api/login", {"username": "admin", "password": password})
        self.assertEqual(code, 200)
        self.assertIn("Secure; HttpOnly; SameSite=Strict", headers["Set-Cookie"])
        return {"Cookie": headers["Set-Cookie"].split(";", 1)[0],
                "X-CSRF-Token": json.loads(body)["data"]["csrf"]}

    def test_public_pages_and_anonymous_management(self):
        self.assertEqual(self.request("/")[0], 200)
        self.assertEqual(self.request("/panel/login")[0], 200)
        self.assertEqual(self.request("/panel/")[1]["Location"], "/panel/login")
        self.assertEqual(self.request("/panel/api/session")[0], 401)
        self.assertEqual(self.request("/panel/api/hosts", {})[0], 401)
        self.assertEqual(self.request("/panel/api/login", {}, Host="forged.example")[0], 403)

    def test_cookie_csrf_origin_and_logout(self):
        auth = self.login()
        self.assertEqual(self.request("/panel/api/hosts", {}, Cookie=auth["Cookie"])[0], 401)
        self.assertEqual(self.request("/panel/api/hosts", {}, **dict(auth, Origin="https://other.example"))[0], 403)
        self.assertEqual(self.request("/panel/api/hosts", {}, **auth)[0], 200)
        page = self.request("/panel/", **auth)[2]
        self.assertIn(b'/panel/ui.js', page)
        self.assertIn(b'id="subscription-url"', page)
        self.assertEqual(self.request("/panel/api/logout", {}, **auth)[0], 200)
        self.assertEqual(self.request("/panel/api/hosts", {}, **auth)[0], 401)

    def test_password_change_expires_all_sessions(self):
        auth = self.login()
        other_session = self.login()
        endpoint = "/panel/api/password"
        request = {"old_password": "test-password-123", "new_password": "test000"}
        code, _, body = self.request(endpoint, request, **auth)
        self.assertEqual((code, json.loads(body)["error"]), (400, "新密码至少需要 8 个字符"))
        request["new_password"] = "test0001"
        code, _, body = self.request(endpoint, dict(request, old_password="bad"), **auth)
        self.assertEqual((code, json.loads(body)["error"]), (400, "当前密码不正确"))
        self.assertEqual(self.request(endpoint, request, **auth)[0], 200)
        self.assertEqual(self.request("/panel/api/hosts", {}, **auth)[0], 401)
        self.assertEqual(self.request("/panel/api/hosts", {}, **other_session)[0], 401)
        self.assertEqual(self.request("/panel/api/login", {"username": "admin", "password": request["old_password"]})[0], 401)
        self.assertEqual(self.request("/panel/api/hosts", {}, **self.login(request["new_password"]))[0], 200)

    def test_password_change_reports_write_failure_without_invalidating_sessions(self):
        auth = self.login()
        before = hosted.AUTH.read_bytes()
        body = {"old_password": "test-password-123", "new_password": "test0001"}
        with patch.object(app.remote, "atomic", side_effect=OSError("test-write-failure")):
            code, _, raw = self.request("/panel/api/password", body, **auth)
        self.assertEqual((code, json.loads(raw)["error"]), (500, "暂时无法保存新密码，请稍后重试"))
        self.assertEqual(hosted.AUTH.read_bytes(), before)
        self.assertEqual(self.request("/panel/api/hosts", {}, **auth)[0], 200)

    def test_login_rate_limit_and_session_expiry(self):
        for _ in range(5):
            self.assertEqual(self.request("/panel/api/login", {"username": "admin", "password": "bad"})[0], 401)
        self.assertEqual(self.request("/panel/api/login", {"username": "admin", "password": "test-password-123"})[0], 429)
        hosted.ATTEMPTS.clear()
        auth = self.login()
        for session in hosted.SESSIONS.values():
            session["expires"] = 0
        self.assertEqual(self.request("/panel/api/session", **auth)[0], 401)

    def test_subscriptions_preserve_user_and_reject_disabled_or_reset_token(self):
        with patch.object(remote, "ROOT", self.root), patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote.os, "geteuid", return_value=0):
            remote.atomic(remote.STATE, state())
            first = remote.run({"action": "subscription", "user_id": state()["users"][0]["id"]})["token"]
            current = remote.run({"action": "subscription_config", "token": first})
            self.assertNotIn("private_key", current)
            self.assertNotIn("subscription_token", current["users"][0])
            self.assertEqual(len(current["users"]), 1)
            second = remote.run({"action": "subscription_reset", "user_id": state()["users"][0]["id"]})["token"]
            self.assertNotEqual(first, second)
            with self.assertRaises(ValueError):
                remote.run({"action": "subscription_config", "token": first})
            saved = json.loads(remote.STATE.read_text())
            saved["users"][0]["enabled"] = False
            remote.atomic(remote.STATE, saved)
            with self.assertRaises(ValueError):
                remote.run({"action": "subscription_config", "token": second})

    def test_public_subscription_formats_and_unknown_tokens(self):
        token = "a" * 43
        with patch.object(app, "load_hosts", return_value={"hosts": [{"name": "测试 VPS", "local": True}]}), \
                patch.object(app, "ssh_run", return_value=state()):
            code, _, value = self.request("/sub/" + token)
            self.assertEqual(code, 200)
            self.assertIn(state()["users"][0]["id"].encode(), base64.b64decode(value))
            code, _, value = self.request("/sub/" + token + "?format=mihomo")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(value)["proxies"][0]["uuid"], state()["users"][0]["id"])
        self.assertEqual(self.request("/sub/../../admin.json")[0], 404)
        with patch.object(hosted, "subscription_node", side_effect=ValueError):
            self.assertEqual(self.request("/sub/" + token)[0], 404)

    def test_shadowrocket_uses_current_host_addresses_only_for_managed_entries(self):
        node = dict(state(), endpoint='node.example.com', ipv6_endpoint='v6.example.com',
                    public_ipv4='8.8.8.8', public_ipv6='2606:4700:4700::1111')
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN="https://example.com"), \
             patch.object(hosted, 'subscription_node', return_value=node):
            link = '/sub/' + 'x' * 43
            def entries():
                status, _, body = self.request(link, **{'User-Agent': 'Shadowrocket'})
                self.assertEqual(status, 200)
                return [urllib.parse.urlsplit(s) for s in base64.b64decode(body).decode().splitlines()]
            primary, v6 = entries()
            self.assertEqual([primary.hostname, v6.hostname], [node['public_ipv4'], node['public_ipv6']])
            self.assertIn('@[2606:4700:4700::1111]:443', v6.netloc)
            self.assertEqual((primary.port, primary.username, primary.query), (v6.port, v6.username, v6.query))
            self.assertEqual(urllib.parse.parse_qs(v6.query)['sni'], [node['sni']])
            self.assertEqual([urllib.parse.urlsplit(s).hostname for s in
                              self.request(link+'?format=vless')[2].decode().splitlines()],
                             ['node.example.com', 'v6.example.com'])
            for fmt, key in [('mihomo','proxies'), ('singbox','outbounds')]:
                servers = [p['server'] for p in json.loads(self.request(link+'?format='+fmt)[2])[key]
                           if p.get('type') == 'vless']
                self.assertEqual(servers, ['node.example.com', 'v6.example.com'])
            node.update(public_ipv4='1.1.1.1', public_ipv6='2606:4700:4700::1001')
            self.assertEqual([v.hostname for v in entries()], ['1.1.1.1', '2606:4700:4700::1001'])
            node.update(public_ipv4='198.18.0.2', public_ipv6='::1')
            self.assertEqual([v.hostname for v in entries()], ['node.example.com', 'v6.example.com'])
            node.update(endpoint='edge.example.net', ipv6_endpoint='edge6.example.net',
                        public_ipv4='1.1.1.1', public_ipv6='2606:4700:4700::1001')
            self.assertEqual([v.hostname for v in entries()], ['edge.example.net', 'edge6.example.net'])
            node.update(endpoint='node.example.com', ipv6_endpoint='')
            self.assertEqual([v.hostname for v in entries()], ['1.1.1.1'])

    def test_address_choice_is_scoped_to_each_subscription_response(self):
        node = dict(state(), endpoint='node.example.com', ipv6_endpoint='v6.example.com',
                    public_ipv4='8.8.8.8', public_ipv6='2606:4700:4700::1111')
        link = '/sub/' + 'a' * 43 + '?format='
        expected = [node['public_ipv4'], node['public_ipv6']]
        original = [node['endpoint'], node['ipv6_endpoint']]
        with patch.dict(os.environ, VPS_CONTROL_ORIGIN="https://example.com"), \
                patch.object(hosted, 'subscription_node', return_value=node):
            for fmt, key in [('mihomo', 'proxies'), ('singbox', 'outbounds')]:
                for suffix, hosts in [('&address=ip', expected), ('', original)]:
                    body = self.request(link + fmt + suffix)[2]
                    profiles = [p for p in json.loads(body)[key] if p['type'] == 'vless']
                    self.assertEqual([p['server'] for p in profiles], hosts)
                    for p in profiles:
                        self.assertEqual(p['uuid'], node['users'][0]['id'])
                        self.assertEqual(p.get('servername') or p['tls']['server_name'], node['sni'])
            for suffix, hosts in [('&address=original', original), ('', expected)]:
                body = self.request(link + 'shadowrocket' + suffix)[2]
                self.assertEqual([urllib.parse.urlsplit(s).hostname for s in
                                  base64.b64decode(body).decode().splitlines()], hosts)
            node['public_ipv6'] = ''
            node['endpoint'] = 'custom.example.net'
            body = self.request(link + 'mihomo&address=ip')[2]
            self.assertEqual([p['server'] for p in json.loads(body)['proxies']],
                             ['custom.example.net', 'v6.example.com'])

    def test_runtime_addresses_ignore_stale_state_and_unusable_interfaces(self):
        token = 'a' * 43
        node = dict(state(), endpoint='node.example.com', ipv6_endpoint='v6.example.com',
                    public_ipv4='1.1.1.1', public_ipv6='2606:4700:4700::1001')
        node['users'][0]['subscription_token'] = token
        addresses = [{}, {'local':'invalid'}, {'local':'8.8.8.8'}, {'local':'10.0.0.1'}, {'local':'2606:4700:4700::1111'},
                     {'local':'2606:4700:4700::1001','flags':['temporary']}]
        with patch.object(remote,'STATE',self.root/'state.json'), patch.object(remote,'ROOT',self.root), \
             patch.object(remote.os, 'geteuid',return_value=0), patch.object(remote.shutil, 'which',return_value='ip'), \
             patch.object(remote.subprocess, 'run') as run:
            remote.atomic(remote.STATE, node)
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps([{'addr_info':addresses}])
            req = {'action':'subscription_config','token':token}
            fresh = remote.run(req)
            self.assertEqual((fresh['public_ipv4'],fresh['public_ipv6']), ('8.8.8.8','2606:4700:4700::1111'))
            addresses.append({'local':'2606:4700:4700::1001'})
            run.return_value.stdout = json.dumps([{'addr_info':addresses}])
            fresh = remote.run(req)
            self.assertEqual(fresh['public_ipv4'],'8.8.8.8')
            self.assertFalse(fresh.get('public_ipv6'))
            run.side_effect = remote.subprocess.TimeoutExpired('ip', 2)
            fresh = remote.run(req)
            self.assertFalse(fresh.get('public_ipv4') or fresh.get('public_ipv6'))
            self.assertEqual(fresh['endpoint'], node['endpoint'])

    def test_public_subscription_link_survives_individual_switch_and_return(self):
        website = {"id": "site", "name": "美国西雅图 5000 Mbps", "host": "192.0.2.1", "local": True}
        target = {"id": "other", "name": "德国法兰克福 100 Mbps", "host": "192.0.2.2"}
        app.save_hosts({"hosts": [target, website]})
        original, destination = state(), state()
        user = original["users"][0]
        user["subscription_token"] = "a" * 43
        other_user = dict(user, id="11111111-1111-4111-8111-111111111111", subscription_token="b" * 43)
        original["users"].append(other_user)
        destination["users"] = [dict(user, id="22222222-2222-4222-8222-222222222222", subscription_token="c" * 43)]
        by_host = {"site": original, "other": destination}

        def ssh_run(host, body):
            node = by_host[host["id"]]
            if body["action"] == "status":
                return {"installed": True, "active": True, "node": copy.deepcopy(node)}
            if body["action"] == "import_subscription_user":
                node["users"].append(copy.deepcopy(body["user"]))
                return {}
            if body["action"] == "subscription_config":
                selected = next(u for u in node["users"] if u["subscription_token"] == body["token"])
                return dict(copy.deepcopy(node), users=[copy.deepcopy(selected)])
            self.assertEqual(body["action"], "backup")
            return copy.deepcopy(node)

        def check_profile(token, endpoint, name):
            code, headers, body = self.request("/sub/" + token + "?format=mihomo")
            self.assertEqual(code, 200)
            self.assertEqual(base64.b64decode(headers["Profile-Title"].removeprefix("base64:")).decode(), "example.com")
            self.assertEqual(headers["Content-Disposition"], 'attachment; filename="example.com"')
            node = json.loads(body)["proxies"][0]
            self.assertEqual((node["server"], node["name"]), (endpoint, name))
            return node["uuid"]

        auth = self.login()
        action_url = "/panel/api/action"
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": hosted.ORIGIN}), \
                patch.object(app, "ssh_run", side_effect=ssh_run), \
                patch.object(app, "probe", side_effect=lambda n: {
                    "exit_ip": website["host"] if n["endpoint"] == original["endpoint"] else n["endpoint"]}):
            settings = self.request(action_url, {"host_id": "other", "action": "subscription_sources"}, **auth)
            config = json.loads(settings[2])["data"]["configuration"]
            self.assertEqual(len(config["node"]["users"]), 2)
            self.assertNotIn("subscription_token", json.dumps(config))
            self.assertEqual(check_profile("a" * 43, original["endpoint"], website["name"]), user["id"])
            request = {"host_id": "site", "action": "publish_subscription",
                       "args": {"target_id": "other", "user_id": user["id"]}}
            self.assertEqual(self.request(action_url, request, **auth)[0], 200)
            self.assertEqual(check_profile("a" * 43, target["host"], target["name"]), user["id"])
            self.assertEqual(check_profile("b" * 43, original["endpoint"], website["name"]), other_user["id"])
            request["args"].update(target_id="site", inherit=True)
            self.assertEqual(self.request(action_url, request, **auth)[0], 200)
            self.assertEqual(check_profile("a" * 43, original["endpoint"], website["name"]), user["id"])

    def test_shared_listener_keeps_public_port_in_exports(self):
        with patch.object(remote, "ROOT", self.root):
            self.assertEqual(remote.render(state())["inbounds"][0]["port"], 443)
            remote.atomic(self.root / "listener.json", {"listen": "127.0.0.1", "port": 9443})
            config = remote.render(state())["inbounds"][0]
            self.assertEqual((config["listen"], config["port"]), ("127.0.0.1", 9443))
            self.assertIn(":443?", app.share_uri(state(), state()["users"][0]))
            invalid = state()
            invalid["port"] = 8443
            with self.assertRaises(ValueError):
                remote.render(invalid)

    def test_user_crud_monitoring_and_usage_delta(self):
        s = state()
        s["monitor_enabled"] = True
        s["users"].append({"name": "亲友A", "id": "11111111-1111-4111-8111-111111111111", "enabled": True, "note": "移动5G", "monitor": False})
        rendered = remote.render(remote.validate(s))
        self.assertIn("stats", rendered)
        self.assertEqual(rendered["api"]["listen"], remote.API_ADDR)
        self.assertEqual([(u["level"], u["email"]) for u in rendered["inbounds"][0]["settings"]["users"]],
                         [(0, s["users"][0]["id"]), (1, s["users"][1]["id"])])

        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "CONFIG", self.root / "xray.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote, "apply", side_effect=lambda st: (remote.atomic(remote.STATE, st), st)[1]):
            remote.atomic(remote.STATE, state())
            after_add = remote.run({"action": "add_user", "name": "家人", "note": "iPad", "monitor": True})
            self.assertEqual(len(after_add["users"]), 2)
            self.assertIn("subscription_token", after_add["users"][1])
            uid2 = after_add["users"][1]["id"]
            # Renaming user without monitor change does not restart service
            with patch.object(remote, "apply", side_effect=AssertionError("should not apply")), \
                    patch.object(remote, "status", side_effect=lambda: {"node": json.loads(remote.STATE.read_text())}):
                updated = remote.run({"action": "update_user", "user_id": uid2, "name": "妹妹iPad", "note": "主力"})
            self.assertEqual(updated["node"]["users"][1]["name"], "妹妹iPad")
            self.assertEqual(updated["node"]["users"][1]["note"], "主力")
            # Cannot delete the last enabled user if remaining are disabled
            saved = json.loads(remote.STATE.read_text())
            saved["users"][1]["enabled"] = False
            remote.atomic(remote.STATE, saved)
            with self.assertRaisesRegex(ValueError, "至少保留一位已启用用户"):
                remote.run({"action": "delete_user", "user_id": saved["users"][0]["id"]})
            after_del = remote.run({"action": "delete_user", "user_id": uid2})
            self.assertEqual(len(after_del["users"]), 1)

        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote, "query_user_online", return_value=2), \
                patch.object(remote, "query_xray_stats", side_effect=[
                    {s["users"][0]["id"]: {"uplink": 1000, "downlink": 5000}},
                    {s["users"][0]["id"]: {"uplink": 400, "downlink": 800}},
                    {s["users"][0]["id"]: {"uplink": 400, "downlink": 800}},
                ]):
            u1 = remote.collect_usage(s, persist=True)
            self.assertEqual((u1[s["users"][0]["id"]]["uplink"], u1[s["users"][0]["id"]]["online"]), (1000, 2))
            # Counter reset after Xray restart should accumulate rather than subtract
            u2 = remote.collect_usage(s, persist=True)
            self.assertEqual((u2[s["users"][0]["id"]]["uplink"], u2[s["users"][0]["id"]]["downlink"]), (1400, 5800))
            remote.reset_usage_data(s, s["users"][0]["id"])
            u3 = remote.load_usage()["users"][s["users"][0]["id"]]
            self.assertEqual((u3["uplink"], u3["downlink"]), (0, 0))

    def test_sanitized_logs_redacts_ips_uuids_and_targets(self):
        raw = "2026-11-28T18:00:00+08:00 h xray[1]: from 127.0.0.1:43210 accepted tcp:secret.example.com:443 uuid bc488ec7-2350-459e-abcb-66c95349a021"
        with patch.object(remote, "command", return_value=raw):
            out = remote.sanitized_logs()
        self.assertNotIn("127.0.0.1", out)
        self.assertNotIn("secret.example.com", out)
        self.assertNotIn("bc488ec7-2350-459e-abcb-66c95349a021", out)
        self.assertIn("<IP>", out)
        self.assertIn("<TARGET>", out)
        self.assertIn("<UUID>", out)

    def test_parse_host_endpoint_requires_auth_and_extracts_fields(self):
        self.assertEqual(self.request("/panel/api/parse-host", {"raw": "198.51.100.5"})[0], 401)
        auth = self.login()
        code, _, body = self.request("/panel/api/parse-host", {"raw": "ssh root@198.51.100.5 -p 2222"}, **auth)
        self.assertEqual(code, 403)

    def test_scan_requires_session_csrf_and_serves_automation_guide(self):
        body={'op':'scan_fingerprint','host':'192.0.2.18','port':2222}
        with patch.object(app,'scan_host_fingerprint',return_value={'fingerprint':'SHA256:'+'A'*43}) as scan:
            self.assertEqual(self.request('/panel/api/hosts',body)[0],401)
            scan.assert_not_called()
            auth=self.login()
            self.assertEqual(self.request('/panel/api/hosts',body,Cookie=auth['Cookie'])[0],401)
            scan.assert_not_called()
            code,_,reply=self.request('/panel/api/hosts',body,**auth)
            self.assertEqual(code,403)
            scan.assert_not_called()
        code,headers,page=self.request('/panel/',**auth)
        self.assertEqual(code,200)
        self.assertEqual(headers['Cache-Control'],'no-store')
        self.assertIn(b'data-guide-version="automation-20261201-guided-enroll"',page)
        self.assertNotIn(b'<form id="host-form"',page)
        self.assertIn(b'guide-start-command',page)
        self.assertEqual(page.count(b'data-enroll-step='),4)
        self.assertEqual(page.count(b'data-wizard-step='),3)
        self.assertNotIn(b'id="host-guide"',page)
        self.assertEqual(page.count(b'data-guide-system='),6)
        self.assertIn(b'<section id="guide-key-terminal"',page)
        self.assertIn(b'id="guide-verify-command"',page)
        self.assertIn('通过本地终端验证 SSH 连接'.encode(),page)
        self.assertIn('将网站服务与配置迁移至新服务器'.encode(),page)
        self.assertIn('整站加密离机备份'.encode(),page)
        self.assertNotIn('整站加密离机灾备中心'.encode(),page)
        self.assertIn(b'data-theme-switcher',page)
        self.assertNotIn(b'data-theme-select',page)
        self.assertNotIn('救援入口'.encode(),page)

    def test_key_only_rejection_returns_actionable_code_and_preserves_empty_inventory(self):
        auth = self.login()
        with patch.object(app, 'prepare_host', side_effect=app.SSHPasswordUnavailable('请在本机面板使用已授权的 SSH 密钥')):
            code, _, body = self.request('/panel/api/hosts', {'host': {'host': '192.0.2.18', 'port': 2222}}, **auth)
        self.assertEqual(code, 403)
        for op in ('generate_key', 'resume_enrollment', 'revoke_enrollment'):
            self.assertEqual(self.request('/panel/api/hosts', {'op': op}, **auth)[0], 403)
        self.assertFalse(app.load_hosts()['hosts'])

    def test_sub_portal_html_ua_detection_and_userinfo_header(self):
        token = "b" * 43
        sample_node = state()
        sample_node["users"][0]["usage"] = {"uplink": 1024, "downlink": 2048}
        sample_node["monitor_enabled"] = True
        sample_node["users"][0]["monitor"] = False
        sample_node["users"][0]["quota_gb"] = 100
        sample_node["users"][0]["expires_at"] = 1800000000

        with patch.object(app, "load_hosts", return_value={"hosts": [{"local": True}]}), \
                patch.object(app, "ssh_run", return_value=sample_node):
            # Browser Accept: text/html gets self-service portal HTML
            code, _, body = self.request("/sub/" + token, Accept="text/html,application/xhtml+xml", **{"User-Agent": "Mozilla/5.0"})
            self.assertEqual(code, 200)
            self.assertIn(b"/sub-assets/sub.js", body)
            self.assertIn(b"sub-data", body)
            self.assertIn(b'id="btn-copy-mihomo"', body)
            self.assertIn(b'"monitor_enabled": false', body)
            self.assertNotIn(sample_node["private_key"].encode(), body)

            # Clash / Mihomo UA gets YAML + Subscription-Userinfo header
            code, headers, body = self.request("/sub/" + token, **{"User-Agent": "clash-verge/v1.7.7"})
            self.assertEqual(code, 200)
            self.assertIn("Subscription-Userinfo", headers)
            self.assertIn("upload=1024; download=2048; total=107374182400; expire=1800000000", headers["Subscription-Userinfo"])
            self.assertEqual(json.loads(body)["proxies"][0]["uuid"], sample_node["users"][0]["id"])

            # Static assets for sub portal are served without admin login
            code, _, _ = self.request("/sub-assets/sub.js")
            self.assertEqual(code, 200)

            # Sing-box explicit format and UA auto-detection
            code, _, body = self.request("/sub/" + token + "?format=singbox")
            self.assertEqual(code, 200)
            sb = json.loads(body)
            self.assertEqual(sb["outbounds"][0]["type"], "vless")
            self.assertEqual(sb["outbounds"][0]["uuid"], sample_node["users"][0]["id"])

            code, _, body = self.request("/sub/" + token, **{"User-Agent": "SFA/1.11.0 (sing-box)"})
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["outbounds"][0]["tag"], sample_node["name"])

            code, _, body = self.request("/sub/" + token, **{"User-Agent": "FlClash/v0.8.0 clash-verge"})
            self.assertEqual(code, 200)
            self.assertIn("proxies", json.loads(body))

            code, _, body = self.request("/sub/" + token, **{"User-Agent": "SFI/1.14.0 (sing-box)"})
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["outbounds"][0]["type"], "vless")

            import gzip
            for fmt, key in (("mihomo", "proxies"), ("singbox", "outbounds")):
                code_plain, headers_plain, raw_plain = self.request("/sub/" + token + "?format=" + fmt)
                self.assertEqual(code_plain, 200)
                self.assertNotIn("Content-Encoding", headers_plain)
                code_gz, headers_gz, raw_gz = self.request("/sub/" + token + "?format=" + fmt, **{"Accept-Encoding": "gzip, deflate"})
                self.assertEqual(code_gz, 200)
                self.assertEqual(headers_gz.get("Content-Encoding"), "gzip")
                self.assertEqual(headers_gz.get("Vary"), "Accept-Encoding")
                self.assertLess(len(raw_gz), len(raw_plain) * 0.3)
                self.assertIn(key, json.loads(gzip.decompress(raw_gz).decode("utf-8")))

            # Panel page reflects new config-distribution naming & usage dashboard
            auth = self.login()
            panel_html = self.request("/panel/", **auth)[2].decode("utf-8")
            self.assertIn("配置与分发", panel_html)
            self.assertIn('id="usage-dashboard"', panel_html)
            self.assertIn('id="pick-config-dialog"', panel_html)

    def test_usage_time_series_buckets_and_reset(self):
        s = state()
        s["monitor_enabled"] = True
        uid = s["users"][0]["id"]
        t0 = 1795944000  # fixed timestamp
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote, "query_user_online", return_value=1), \
                patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 500, "downlink": 1500}}), \
                patch.object(remote.time, "time", return_value=t0):
            remote.atomic(remote.STATE, s)
            remote.run({"action": "collect_usage"})
            data = remote.load_usage()
            summary, per_user = remote.build_usage_summary(s, data, {uid: 1}, now_ts=t0)
            self.assertEqual(summary["all_time"]["total"], 2000)
            self.assertEqual(summary["today"]["total"], 2000)
            self.assertEqual(summary["last_24h"]["total"], 2000)
            self.assertEqual(summary["last_7d"]["total"], 2000)
            self.assertEqual(len(summary["series_24h"]), 24)
            self.assertEqual(len(summary["series_14d"]), 14)
            self.assertEqual(summary["series_24h"][-1]["total"], 2000)
            self.assertEqual(per_user[uid]["today_total"], 2000)

            remote.reset_usage_data(s, uid)
            data_after = remote.load_usage()
            summary_after, _ = remote.build_usage_summary(s, data_after, {uid: 0}, now_ts=t0)
            self.assertEqual(summary_after["all_time"]["total"], 0)
            self.assertEqual(summary_after["last_24h"]["total"], 0)

    def test_quota_expiry_validation_and_removed_restock_actions_rejected(self):
        s = state()
        s["users"][0]["quota_gb"] = 50
        s["users"][0]["expires_at"] = 1800000000
        validated = remote.validate(s)
        self.assertEqual(validated["users"][0]["quota_gb"], 50)
        bad = state()
        bad["users"][0]["quota_gb"] = -1
        with self.assertRaises(ValueError):
            remote.validate(bad)

        state_path = self.root / "state.json"
        state_path.write_text(json.dumps(validated), encoding="utf-8")
        with patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote, "STATE", state_path):
            for name in ("restock_status", "restock_test_push", "restock_run_now"):
                self.assertFalse(hasattr(remote, name), f"remote 不应保留 {name}")
                with self.assertRaisesRegex(ValueError, "不支持的操作"):
                    remote.run({"action": name})

    def test_hosted_wizard_buttons_layout_order_and_server_terminology(self):
        auth = self.login()
        code, _, raw = self.request("/panel/", **auth)
        self.assertEqual(code, 200)
        page = raw.decode("utf-8")
        self.assertNotIn('<form id="host-form"', page)
        for token in (
            'id="wizard-to-connect"',
            'id="wizard-hosted-diag"',
            'id="wizard-back-prepare"',
            'id="wizard-to-followup"',
            'id="wizard-back-connect"',
            'id="hosted-enroll-panel"',
            'id="hosted-diag-host"',
            'id="hosted-authorized-list"',
            'data-wizard-jump="prepare"',
            'data-wizard-jump="connect"',
            'data-wizard-jump="followup"',
            'id="usage-host-filter"',
            'id="hosted-migration-guide"',
            'id="migration-local-command"',
        ):
            self.assertIn(token, page)
        self.assertLess(page.index("独立配置列表"), page.index('id="usage-dashboard"'))
        self.assertNotIn("monitor-banner", page)
        self.assertNotIn("toggle-monitoring", page)
        self.assertNotIn("radar-panel", page)
        self.assertNotIn("radar-run-now", page)
        self.assertNotIn("radar-test-push", page)
        self.assertIn('id="usage-goto-hosts"', page)
        self.assertIn("更换服务器", page)
        self.assertNotIn("更换主机", page)
        self.assertNotIn("把配置带到下一台", page)
        self.assertNotIn("顶部所选", page)

        c_home, h_home, home_raw = self.request("/")
        self.assertEqual(c_home, 200)
        self.assertEqual(h_home.get("X-Robots-Tag"), "noindex, nofollow")
        home_html = home_raw.decode("utf-8")
        self.assertIn('rel="icon" type="image/svg+xml" href="data:image/svg+xml,', home_html)
        self.assertIn('href="/home.css"', home_html)
        self.assertIn('src="/home.js"', home_html)
        self.assertIn('src="/home-theme.js"', home_html)
        self.assertIn('name="color-scheme" content="light dark"', home_html)
        self.assertIn('href="/panel/"', home_html)
        for name in ("443 SNI 同口复用", "三端订阅引擎", "加密灾备与演练", "自托管应用栈", "Veilport 控制台"):
            self.assertIn(name, home_html)
        for page_name in ("home.html", "login.html", "index.html", "sub.html"):
            page_text = (app.BASE / "web" / page_name).read_text(encoding="utf-8")
            self.assertIn('rel="icon" type="image/svg+xml" href="data:image/svg+xml,', page_text)
            if page_name != "home.html":
                self.assertIn('data-theme-switcher', page_text)
                self.assertNotIn('data-theme-select', page_text)
        c_robots, h_robots, robots_raw = self.request("/robots.txt")
        self.assertEqual(c_robots, 200)
        self.assertIn("text/plain", h_robots.get("Content-Type", ""))
        self.assertEqual(h_robots.get("X-Robots-Tag"), "noindex, nofollow")
        self.assertEqual(robots_raw.decode("utf-8"), "User-agent: *\nDisallow: /\n")
        c_css, h_css, _ = self.request("/home.css")
        c_js, h_js, _ = self.request("/home.js")
        c_theme, h_theme, theme_raw = self.request("/home-theme.js")
        self.assertEqual(c_css, 200)
        self.assertIn("text/css", h_css.get("Content-Type", ""))
        self.assertEqual(c_js, 200)
        self.assertIn("text/javascript", h_js.get("Content-Type", ""))
        self.assertEqual(c_theme, 200)
        self.assertIn("text/javascript", h_theme.get("Content-Type", ""))
        self.assertLessEqual(len(theme_raw), 500)

    def test_static_gzip_etag_304_head_and_sensitive_no_store_isolation(self):
        import gzip
        import http.client

        def raw_req(method, path, extra_headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
            hdrs = {"Host": "example.com", "X-Forwarded-Proto": "https"}
            if extra_headers:
                hdrs.update(extra_headers)
            conn.request(method, path, None, hdrs)
            resp = conn.getresponse()
            body = resp.read()
            out = resp.status, dict(resp.getheaders()), body
            conn.close()
            return out

        # 1) Plain vs gzip for /home.css, ETag differentiation, and 304 Not Modified
        c_plain, h_plain, b_plain = raw_req("GET", "/home.css")
        c_gz, h_gz, b_gz = raw_req("GET", "/home.css", {"Accept-Encoding": "gzip, deflate"})
        self.assertEqual(c_plain, 200)
        self.assertEqual(c_gz, 200)
        self.assertEqual(h_plain.get("Cache-Control"), "public, max-age=0, must-revalidate")
        self.assertEqual(h_gz.get("Cache-Control"), "public, max-age=0, must-revalidate")
        self.assertEqual(h_gz.get("Content-Encoding"), "gzip")
        self.assertEqual(h_gz.get("Vary"), "Accept-Encoding")
        self.assertEqual(gzip.decompress(b_gz), b_plain)
        self.assertLess(len(b_gz), len(b_plain) * 0.5)
        self.assertNotEqual(h_plain["ETag"], h_gz["ETag"])

        # 304 with exact ETag and weak W/ ETag and list
        c_304_plain, h_304_plain, b_304_plain = raw_req("GET", "/home.css", {"If-None-Match": h_plain["ETag"]})
        self.assertEqual((c_304_plain, b_304_plain), (304, b""))
        self.assertEqual(h_304_plain.get("ETag"), h_plain["ETag"])
        self.assertEqual(h_304_plain.get("X-Robots-Tag"), "noindex, nofollow")

        c_304_gz, _, b_304_gz = raw_req(
            "GET", "/home.css",
            {"Accept-Encoding": "gzip", "If-None-Match": f'"other", W/{h_gz["ETag"]}'},
        )
        self.assertEqual((c_304_gz, b_304_gz), (304, b""))

        # Plain ETag must not match gzip representation
        c_mismatch, _, b_mismatch = raw_req(
            "GET", "/home.css",
            {"Accept-Encoding": "gzip", "If-None-Match": h_plain["ETag"]},
        )
        self.assertEqual(c_mismatch, 200)
        self.assertEqual(b_mismatch, b_gz)

        # 2) HEAD requests return 200/304 with identical headers and empty body
        for pub_path in ("/", "/robots.txt", "/home.css", "/home.js", "/home-theme.js"):
            c_get, h_get, b_get = raw_req("GET", pub_path)
            c_head, h_head, b_head = raw_req("HEAD", pub_path)
            self.assertEqual(c_head, 200, pub_path)
            self.assertEqual(b_head, b"", pub_path)
            self.assertEqual(h_head.get("Content-Length"), str(len(b_get)), pub_path)
            self.assertEqual(h_head.get("ETag"), h_get.get("ETag"), pub_path)
            self.assertEqual(h_head.get("X-Robots-Tag"), "noindex, nofollow", pub_path)
            c_head_304, _, b_head_304 = raw_req("HEAD", pub_path, {"If-None-Match": h_get["ETag"]})
            self.assertEqual((c_head_304, b_head_304), (304, b""), pub_path)

        # 3) Three-tier Cache-Control enforcement:
        #    - Sensitive/dynamic routes strictly remain Cache-Control: no-store
        #    - /panel/*.css|js static assets use private, no-cache, must-revalidate (never public)
        #    - Public homepage assets use public, max-age=0, must-revalidate
        c_login, h_login, _ = raw_req("GET", "/panel/login")
        self.assertEqual(c_login, 200)
        self.assertEqual(h_login.get("Cache-Control"), "no-store")
        c_login_css, h_login_css, _ = raw_req("GET", "/panel/hosted.css")
        self.assertEqual(c_login_css, 200)
        self.assertEqual(h_login_css.get("Cache-Control"), "private, no-cache, must-revalidate")
        c_login_js, h_login_js, _ = raw_req("GET", "/panel/login.js")
        self.assertEqual(c_login_js, 200)
        self.assertEqual(h_login_js.get("Cache-Control"), "private, no-cache, must-revalidate")
        auth = self.login()
        c_panel, h_panel, _ = raw_req("GET", "/panel/", {"Cookie": auth["Cookie"]})
        self.assertEqual(c_panel, 200)
        self.assertEqual(h_panel.get("Cache-Control"), "no-store")
        c_sess, h_sess, _ = raw_req("GET", "/panel/api/session", {"Cookie": auth["Cookie"]})
        self.assertEqual(c_sess, 200)
        self.assertEqual(h_sess.get("Cache-Control"), "no-store")
        # Authenticated static JS under /panel/ gets gzip + ETag + private no-cache (never public)
        c_ui, h_ui, b_ui = raw_req("GET", "/panel/ui.js", {"Cookie": auth["Cookie"], "Accept-Encoding": "gzip"})
        self.assertEqual(c_ui, 200)
        self.assertEqual(h_ui.get("Content-Encoding"), "gzip")
        self.assertEqual(h_ui.get("Cache-Control"), "private, no-cache, must-revalidate")
        self.assertIn("ETag", h_ui)

    def test_read_body_oversized_drain_uses_short_timeout_and_restores_socket_timeout(self):
        class FakeConn:
            def __init__(self):
                self.timeout = 15.0
                self.history = []

            def gettimeout(self):
                return self.timeout

            def settimeout(self, value):
                self.history.append(value)
                self.timeout = value

        class SlowReader:
            def read(self, n):
                raise TimeoutError("slow client")

        handler = object.__new__(hosted.HostedHandler)
        handler.headers = {"Content-Length": "20000"}
        handler.connection = FakeConn()
        handler.rfile = SlowReader()
        with self.assertRaises(ValueError):
            handler.read_body()
        self.assertEqual(handler.connection.history, [hosted.DRAIN_OVERSIZED_TIMEOUT_SEC, 15.0])
        self.assertEqual(handler.connection.timeout, 15.0)

    def test_provision_enables_monitoring_by_default(self):
        src = (app.BASE / "remote.py").read_text(encoding="utf-8")
        self.assertIn('"monitor_enabled": True', src)

    def test_hosted_update_allows_name_only_without_connection_fields(self):
        app.save_hosts({"hosts": [{"id": "h1", "host": "198.51.100.34", "port": 2222, "user": "root", "name": "旧名", "local": True}]})
        auth = self.login()
        code, _, reply = self.request("/panel/api/hosts", {"op": "update", "host_id": "h1", "name": "新名"}, **auth)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(reply)["data"]["hosts"][0]["name"], "新名")
        code2, _, _ = self.request("/panel/api/hosts", {"op": "update", "host_id": "h1", "name": "新名", "host": "203.0.113.4"}, **auth)
        self.assertEqual(code2, 403)
        code3, _, _ = self.request("/panel/api/hosts", {"op": "update", "host_id": "h1", "name": "新名", "expires_date": "2026-12-17"}, **auth)
        self.assertEqual(code3, 403)

    def test_login_rate_limit_evicts_oldest_ip_instead_of_global_lockout(self):
        now = hosted.time.time()
        with hosted.AUTH_LOCK:
            hosted.ATTEMPTS.clear()
            for i in range(512):
                hosted.ATTEMPTS[f"198.51.100.{i % 256}-{i}"] = [now - 600 + i * 0.01]
        try:
            status, _hdrs, body = self.request(
                "/panel/api/login",
                {"username": "admin", "password": "test-password-123"},
                **{"X-Real-IP": "203.0.113.99"},
            )
            self.assertEqual(status, 200, body)
            self.assertLessEqual(len(hosted.ATTEMPTS), 512)
        finally:
            with hosted.AUTH_LOCK:
                hosted.ATTEMPTS.clear()

    def test_sample_all_usage_collects_available_hosts_and_tolerates_failures(self):
        hosts = [
            {"id": "h1", "host": "192.0.2.1", "local": True},
            {"id": "h2", "host": "192.0.2.2"},
            {"id": "h3", "host": "192.0.2.3", "revocation": {"state": "pending"}},
            {"id": "h4", "host": "192.0.2.4"},
        ]
        seen = []
        def fake_run(host, req):
            seen.append((host["id"], req["action"]))
            if host["id"] == "h2":
                raise RuntimeError("timeout")
            return {"collected_at": 123}
        with patch.object(app, "load_hosts", return_value={"hosts": hosts}), \
                patch.object(app, "ssh_run", side_effect=fake_run):
            res = hosted.sample_all_usage()
        self.assertEqual(res, {"h1": True, "h2": False, "h3": False, "h4": True})
        self.assertEqual(sorted(seen), [("h1", "collect_usage"), ("h2", "collect_usage"), ("h4", "collect_usage")])

    def test_hosted_auto_locate_commands_and_dual_purpose_migration_guide(self):
        html = (app.BASE / "web" / "index.html").read_text(encoding="utf-8")
        css = (app.BASE / "web" / "style.css").read_text(encoding="utf-8")
        ui_js = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted((app.BASE / "web").glob("ui*.js"))
        )
        auth = self.login()
        status, _hdrs, raw_body = self.request("/panel/", **auth)
        rendered = raw_body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("outputs/vps-control/app.py", ui_js)
        self.assertIn("migration-local-command", rendered)
        self.assertIn("guide-start-command", rendered)
        self.assertIn("双用途节点可一键直接升级", html)
        self.assertIn("button:disabled { cursor: not-allowed;", css)
        self.assertIn('body[data-busy="true"], body[data-busy="true"] button:disabled { cursor: wait; }', css)
        for dead in ('id="retirement-check"', 'id="retirement-revoke"', 'id="migrate"',
                     'id="migration-preflight"', 'id="website-rehearsal"', 'id="grant-web-access"'):
            self.assertNotIn(dead, html)
        self.assertLess(html.index('id="users-list-panel"'), html.index('id="subscription-target"'))
        self.assertLess(html.index('id="subscription-target"'), html.index('id="usage-dashboard"'))
        self.assertIn('id="guide-key-terminal-wrap"', html)
        self.assertLess(html.index('id="guide-key-terminal-wrap"'), html.index('id="guide-key-terminal"'))
        self.assertIn('id="bootstrap-website-card" hidden', html)
        self.assertIn('id="overview-host-select"', html)
        self.assertIn('id="settings-host-select"', html)
        self.assertIn("当前网站服务器（自动识别）", html)
        self.assertIn("websiteServerHost", ui_js)
        self.assertIn("migrationSourceHost", ui_js)
        self.assertIn("查看运行状态", ui_js)
        self.assertIn("setTimeout(() => notice('')", ui_js)
        self.assertIn(".notice-close", css)
        self.assertIn(".host-context-bar", css)
        self.assertIn(".context-host-select", css)
        self.assertIn("orderedHosts", ui_js)
        guide_block = rendered[rendered.index('id="hosted-migration-guide"'):rendered.index('id="hosted-migration-guide"') + 1200]
        self.assertIn("更换服务器", guide_block)
        self.assertIn("data-guide-system", guide_block)


    def test_shadowrocket_rules_asset_endpoint_is_public_and_credential_free(self):
        origin_patch = patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"})
        origin_patch.start()
        self.addCleanup(origin_patch.stop)
        # 1) Offline fallback when upstream is unreachable returns builtin rules cleanly
        with patch.object(app.client_export, "sync_shadowrocket_rules", side_effect=OSError("offline")):
            status, headers, raw = self.request("/sub-assets/shadowrocket.conf")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Rules-Source"), "builtin-minimal")
        self.assertEqual(headers.get("X-Rules-Status"), "fallback")
        self.assertNotIn("X-Rules-Last-Success", headers)
        body = raw.decode("utf-8")
        self.assertNotIn("rd.example.com", body)
        self.assertNotIn("tun-excluded-routes", body)
        self.assertIn("DOMAIN,example.com,DIRECT", body)
        self.assertIn("DOMAIN,node.example.com,DIRECT", body)
        self.assertIn("FINAL,PROXY", body)
        self.assertNotIn("vless://", body)
        self.assertNotIn("PRIVATE KEY", body)

        # 2) Upstream Johnshall sync injects site DIRECT rules, handles 304, rejects bad HTML, and serves gzip
        fake_upstream = "\n".join([
            "# Best Shadowrocket Rules (Johnshall)",
            "# build time: UTC 2026-12-03 00:00:00",
            "[General]",
            "ipv6 = false",
            "bypass-system = true",
            "dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query",
            "[Rule]",
            *[f"DOMAIN-SUFFIX,ad{i}.example.com,Reject" for i in range(200)],
            "IP-CIDR,203.0.113.232/32,Reject",
            "GEOIP,CN,DIRECT",
            "FINAL,PROXY",
            "[MITM]",
            "hostname = *.google.cn",
        ]) + "\n"

        import gzip
        import io

        class FakeResp:
            def __init__(self, payload, hdrs):
                self._buf = io.BytesIO(payload)
                self.headers = hdrs
            def read(self, n=-1):
                return self._buf.read(n)
            def __enter__(self): return self
            def __exit__(self, *a): return False

        with patch.object(app.client_export.urllib.request, "urlopen",
                          return_value=FakeResp(fake_upstream.encode("utf-8"), {"ETag": '"v1"'})):
            meta = app.client_export.sync_shadowrocket_rules(app.DATA)
        self.assertTrue(meta["changed"])
        self.assertEqual(meta["build_time"], "UTC 2026-12-03 00:00:00")

        # 304 Not Modified preserves cached rules
        with patch.object(app.client_export.time, "time", return_value=meta["updated_at"] + 10), \
                patch.object(app.client_export.urllib.request, "urlopen",
                             side_effect=app.client_export.urllib.error.HTTPError("https://example", 304, "Not Modified", {}, None)) as urlopen:
            meta304 = app.client_export.sync_shadowrocket_rules(app.DATA)
        self.assertFalse(meta304["changed"])
        self.assertEqual(urlopen.call_args.args[0].get_header("If-none-match"), '"v1"')
        self.assertGreater(meta304["checked_at"], meta304["updated_at"])
        self.assertEqual(app.client_export.shadowrocket_rules_status(app.DATA)["status"], "current")

        # Bad HTML error page is rejected without clobbering valid cache
        with patch.object(app.client_export.urllib.request, "urlopen",
                          return_value=FakeResp(b"<!doctype html><html><body>502</body></html>", {})):
            with self.assertRaises(ValueError):
                app.client_export.sync_shadowrocket_rules(app.DATA)

        # Live endpoint serves synced upstream + injected DIRECT rules + gzip compression
        import gzip
        status2, headers2, raw2 = self.request("/sub-assets/shadowrocket.conf", **{"Accept-Encoding": "gzip"})
        self.assertEqual(status2, 200)
        self.assertEqual(headers2.get("X-Rules-Source"), "johnshall-sr_top500_whitelist_ad")
        self.assertEqual(headers2.get("X-Rules-Build-Time"), "UTC 2026-12-03 00:00:00")
        self.assertEqual(headers2.get("X-Rules-Status"), "stale")
        self.assertEqual(headers2.get("X-Rules-Last-Success"), str(meta304["checked_at"]))
        self.assertEqual(headers2.get("Content-Encoding"), "gzip")
        decoded = gzip.decompress(raw2).decode("utf-8")
        self.assertNotIn("rd.example.com", decoded)
        self.assertNotIn("tun-excluded-routes", decoded)
        self.assertIn("\nipv6 = true\n", decoded)
        self.assertIn("\nprefer-ipv6 = false\n", decoded)
        self.assertNotIn("\nipv6 = false\n", decoded)
        self.assertIn("\ndns-server = https://1.1.1.1/dns-query#proxy\n", decoded)
        self.assertNotIn("dns.alidns.com", decoded)
        self.assertNotIn("doh.pub", decoded)
        self.assertIn("IP-CIDR,203.0.113.232/32,Reject,no-resolve", decoded)
        self.assertIn("GEOIP,CN,DIRECT,no-resolve", decoded)
        self.assertIn("DOMAIN,example.com,DIRECT", decoded)
        self.assertIn("DOMAIN,node.example.com,DIRECT", decoded)
        self.assertIn("DOMAIN,v6.example.com,DIRECT", decoded)
        self.assertIn("DOMAIN-SUFFIX,ad199.example.com,Reject", decoded)
        self.assertLess(decoded.index("DOMAIN,example.com,DIRECT"), decoded.index("DOMAIN-SUFFIX,ad0.example.com,Reject"))

        # Cached read succeeds even without reading disk twice, then invalidated cleanly when cache file is tampered
        with patch.object(app.client_export, "inject_site_direct_rules", wraps=app.client_export.inject_site_direct_rules) as inject_spy:
            payload1, _ = app.client_export.get_shadowrocket_rules_payload(app.DATA, allow_fetch=False)
            payload2, _ = app.client_export.get_shadowrocket_rules_payload(app.DATA, allow_fetch=False)
        self.assertEqual(payload1, payload2)
        self.assertEqual(inject_spy.call_count, 0)

        cache = app.DATA / app.client_export.SR_RULES_CACHE_NAME
        cache.write_text("<html>broken cache</html>", encoding="utf-8")
        unexpected_304 = app.client_export.urllib.error.HTTPError("https://example", 304, "Not Modified", {}, None)
        with patch.object(app.client_export.urllib.request, "urlopen", side_effect=unexpected_304) as urlopen:
            status, headers, raw = self.request("/sub-assets/shadowrocket.conf")
        self.assertEqual(status, 200)
        self.assertIsNone(urlopen.call_args.args[0].get_header("If-none-match"))
        self.assertEqual(headers.get("X-Rules-Status"), "fallback")
        self.assertIn(b"FINAL,PROXY", raw)

    def test_hosted_prefs_subscription_ui_and_routing_rules(self):
        auth = self.login()
        # 1) Save custom subscription_ui (with XSS attempt) and verify /sub/<token> escapes '<'
        status, _, raw = self.request(
            "/panel/api/prefs",
            {
                "op": "save_subscription_ui",
                "subscription_ui": {
                    "brand_title": "TestBrand",
                    "invite_note": "Note",
                    "sub_note": "</script><script>alert(1)</script>",
                    "support_note": "Help desk",
                    "show_clash": False,
                    "show_shadowrocket": True,
                    "show_singbox": False,
                    "show_raw_uri": True,
                    "show_qrcode": False,
                },
            },
            **auth,
        )
        self.assertEqual(status, 200, raw.decode("utf-8", "replace"))
        self.assertEqual(json.loads(raw)["data"]["subscription_ui"]["brand_title"], "TestBrand")

        # 2) Save routing_prefs: anonymous /sub-assets/shadowrocket.conf must NEVER leak custom direct_domains,
        # while token-authenticated /sub/<token>?format=sr-rules includes them and rejects invalid tokens.
        status_r, _, raw_r = self.request(
            "/panel/api/prefs",
            {
                "op": "save_routing_prefs",
                "routing_prefs": {
                    "direct_domains": ["intranet.example.cn", "*.corp.example.org", "cloudflare.com"],
                    "block_ads": True,
                },
            },
            **auth,
        )
        self.assertEqual(status_r, 200, raw_r.decode("utf-8", "replace"))

        sr_status, _, sr_raw = self.request("/sub-assets/shadowrocket.conf")
        self.assertEqual(sr_status, 200)
        sr_text = sr_raw.decode("utf-8")
        self.assertNotIn("intranet.example.cn", sr_text)
        self.assertNotIn("corp.example.org", sr_text)
        self.assertNotIn("# Managed custom direct whitelist", sr_text)
        self.assertNotIn("# Managed offline ad-block rules", sr_text)

        bad_sr_status, _, _ = self.request(f"/sub/{'Z' * 43}?format=sr-rules")
        self.assertEqual(bad_sr_status, 404)

        tok = "A" * 43
        fake_node = {
            "name": "主节点", "endpoint": "node.example.com", "port": 443,
            "sni": "www.apple.com", "public_key": "K" * 43, "short_id": "0123456789abcdef",
            "public_ipv4": "198.51.100.10", "monitor_enabled": True,
            "users": [{"id": "11111111-1111-4111-8111-111111111111", "name": "alice", "enabled": True, "usage": {}}],
        }
        with patch.object(hosted, "subscription_node", return_value=fake_node):
            tok_sr_status, _, tok_sr_raw = self.request(f"/sub/{tok}?format=sr-rules")
            self.assertEqual(tok_sr_status, 200)
            tok_sr_text = tok_sr_raw.decode("utf-8")
            self.assertIn("DOMAIN,intranet.example.cn,DIRECT", tok_sr_text)
            self.assertIn("DOMAIN-SUFFIX,corp.example.org,DIRECT", tok_sr_text)
            self.assertIn("DOMAIN-SUFFIX,doubleclick.net,REJECT", tok_sr_text)
            # Custom direct whitelist must precede builtin cloudflare.com PROXY rule
            self.assertLess(
                tok_sr_text.index("DOMAIN,cloudflare.com,DIRECT"),
                tok_sr_text.index("DOMAIN-SUFFIX,cloudflare.com,PROXY"),
            )

            portal_status, _, portal_raw = self.request(f"/sub/{tok}", Accept="text/html", **{"User-Agent": "Mozilla/5.0"})
            self.assertEqual(portal_status, 200)
            portal_html = portal_raw.decode("utf-8")
            self.assertNotIn("</script><script>alert(1)", portal_html)
            self.assertIn("\\u003c/script>", portal_html)
            self.assertIn('"brand_title": "TestBrand"', portal_html)
            self.assertIn('"show_clash": false', portal_html)
            # Minimal exposure: invite_note is panel-internal and must NOT be embedded in /sub/<token> HTML
            self.assertNotIn('"invite_note"', portal_html)
            self.assertIn(f"/sub/{tok}?format=sr-rules", portal_html)

            mh_status, _, mh_raw = self.request(f"/sub/{tok}?format=mihomo")
            self.assertEqual(mh_status, 200)
            mh = json.loads(mh_raw.decode("utf-8"))
            self.assertIn("DOMAIN,intranet.example.cn,DIRECT", mh["rules"])
            self.assertIn("DOMAIN-SUFFIX,doubleclick.net,REJECT", mh["rules"])
            self.assertIn("+.corp.example.org", mh["dns"]["fake-ip-filter"])
            self.assertNotIn("*.corp.example.org", mh["dns"]["fake-ip-filter"])

            sb_status, _, sb_raw = self.request(f"/sub/{tok}?format=singbox")
            self.assertEqual(sb_status, 200)
            sb = json.loads(sb_raw.decode("utf-8"))
            self.assertTrue(any(r.get("outbound") == "direct" and "intranet.example.cn" in (r.get("domain") or []) for r in sb["route"]["rules"]))
            self.assertTrue(any(r.get("action") == "reject" and "doubleclick.net" in (r.get("domain_suffix") or []) for r in sb["route"]["rules"]))

    def test_hosted_home_ui_alert_config_isolation_and_lock_decoupling(self):
        auth = self.login()

        # 1) Default empty home_ui preserves byte-identical home.html with zero extra script tags
        raw_disk_home = (app.BASE / "web" / "home.html").read_bytes()
        st0, _, body0 = self.request("/")
        self.assertEqual(st0, 200)
        self.assertEqual(body0, raw_disk_home)
        self.assertNotIn(b"home-ui-data", body0)

        # Public JSON endpoint returns only public presentation fields (never alert/billing secrets)
        pub_st, _, pub_raw = self.request("/api/public/home-ui")
        self.assertEqual(pub_st, 200)
        pub_data = json.loads(pub_raw)["data"]
        self.assertNotIn("auth_token", pub_data)
        self.assertNotIn("billing_plans", pub_data)
        self.assertTrue(pub_data["show_panel_entry"])

        # 2) Save customized home_ui (with XSS attempt) & reject unsafe URLs / banned terms
        st_bad_js, _, _ = self.request(
            "/panel/api/home-ui",
            {"op": "save", "home_ui": {"custom_links": [{"label": "Evil", "url": "javascript:alert(1)", "note": ""}]}},
            **auth,
        )
        self.assertEqual(st_bad_js, 400)
        st_bad_http, _, _ = self.request(
            "/panel/api/home-ui",
            {"op": "save", "home_ui": {"custom_links": [{"label": "Plain", "url": "http://example.com", "note": ""}]}},
            **auth,
        )
        self.assertEqual(st_bad_http, 400)
        st_bad_term, _, _ = self.request(
            "/panel/api/home-ui",
            {"op": "save", "home_ui": {"bio": "Monitor vps-restock alerts"}},
            **auth,
        )
        self.assertEqual(st_bad_term, 400)
        st_bad_rd, _, _ = self.request(
            "/panel/api/home-ui",
            {"op": "save", "home_ui": {"custom_links": [{"label": "RD", "url": "https://rd.example.com", "note": ""}]}},
            **auth,
        )
        self.assertEqual(st_bad_rd, 400)

        st_save_home, _, raw_home = self.request(
            "/panel/api/home-ui",
            {
                "op": "save",
                "home_ui": {
                    "brand_name": "StudioZ",
                    "hero_title": "Veilport Lab",
                    "hero_subtitle": "</script><script>alert(1)</script>",
                    "bio": "Safe bio",
                    "footer_note": "Custom footer",
                    "show_panel_entry": False,
                    "show_vault_entry": True,
                    "show_notify_entry": True,
                    "show_stats_entry": False,
                    "custom_links": [{"label": "Docs", "url": "https://docs.example.com", "note": "Public docs"}],
                },
            },
            **auth,
        )
        self.assertEqual(st_save_home, 200, raw_home.decode("utf-8", "replace"))
        self.assertEqual((app.DATA / "home-ui.json").stat().st_mode & 0o777, 0o600)

        st1, _, body1 = self.request("/")
        self.assertEqual(st1, 200)
        self.assertIn(b'id="home-ui-data"', body1)
        self.assertNotIn(b"</script><script>alert(1)", body1)
        self.assertIn(b"\\u003c/script>", body1)

        # Reset returns to byte-identical home.html
        st_rst, _, _ = self.request("/panel/api/home-ui", {"op": "reset"}, **auth)
        self.assertEqual(st_rst, 200)
        st2, _, body2 = self.request("/")
        self.assertEqual(st2, 200)
        self.assertEqual(body2, raw_disk_home)

        # 3) Alert config: SSRF protection, secret isolation, masking, keep/clear token, offline dry-run
        for bad_url in (
            "http://notify.example.com",
            "https://localhost",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.5",
            "https://notify.local",
        ):
            st_u, _, _ = self.request(
                "/panel/api/alerts",
                {"op": "save", "alert_config": {"enabled": True, "server_url": bad_url, "topic": "vps-alert"}},
                **auth,
            )
            self.assertEqual(st_u, 400, f"SSRF URL should be rejected: {bad_url}")

        secret_token = "tk_supersecret_9876"
        st_a, _, raw_a = self.request(
            "/panel/api/alerts",
            {
                "op": "save",
                "alert_config": {
                    "enabled": True,
                    "server_url": "https://notify.example.com",
                    "topic": "vps_prod-01",
                    "auth_token": secret_token,
                    "priority": 4,
                    "cooldown_minutes": 15,
                    "on_node_down": True,
                    "on_cert_expiry": True,
                    "on_quota_warn": False,
                    "on_backup_fail": True,
                },
            },
            **auth,
        )
        self.assertEqual(st_a, 200, raw_a.decode("utf-8", "replace"))
        self.assertNotIn(secret_token.encode(), raw_a)
        alert_data = json.loads(raw_a)["data"]
        self.assertTrue(alert_data["token_configured"])
        self.assertEqual(alert_data["token_hint"], "****9876")
        self.assertEqual((app.DATA / "alert-config.json").stat().st_mode & 0o777, 0o600)

        # Blank auth_token keeps existing token; /api/prefs & /api/public/home-ui never contain token
        st_keep, _, raw_keep = self.request(
            "/panel/api/alerts",
            {"op": "save", "alert_config": {"priority": 5, "auth_token": ""}},
            **auth,
        )
        self.assertEqual(st_keep, 200)
        self.assertEqual(json.loads(raw_keep)["data"]["token_hint"], "****9876")
        self.assertNotIn(secret_token.encode(), raw_keep)

        _, _, prefs_raw = self.request("/panel/api/prefs", {"op": "get"}, **auth)
        self.assertNotIn(secret_token.encode(), prefs_raw)
        self.assertNotIn(b"alert_config", prefs_raw)

        # Offline simulation never hits network and returns strictly redacted headers
        with patch("urllib.request.urlopen", side_effect=AssertionError("offline dry-run must never open network")):
            st_sim, _, raw_sim = self.request(
                "/panel/api/alerts",
                {"op": "simulate", "scenario": "node_down"},
                **auth,
            )
        self.assertEqual(st_sim, 200, raw_sim.decode("utf-8", "replace"))
        self.assertNotIn(secret_token.encode(), raw_sim)
        sim_data = json.loads(raw_sim)["data"]
        self.assertTrue(sim_data["dry_run"])
        self.assertFalse(sim_data["sent_to_network"])
        self.assertEqual(sim_data["headers"]["Authorization"], "Bearer ****9876")

        # Short token (< 8 chars) masks to **** without tail leakage
        st_short, _, raw_short = self.request(
            "/panel/api/alerts",
            {"op": "save", "alert_config": {"auth_token": "abc123"}},
            **auth,
        )
        self.assertEqual(st_short, 200)
        self.assertEqual(json.loads(raw_short)["data"]["token_hint"], "****")

        # Explicit clear_token removes stored secret
        st_clr, _, raw_clr = self.request(
            "/panel/api/alerts",
            {"op": "save", "alert_config": {"clear_token": True}},
            **auth,
        )
        self.assertEqual(st_clr, 200)
        self.assertFalse(json.loads(raw_clr)["data"]["token_configured"])
        self.assertEqual(json.loads(raw_clr)["data"]["token_hint"], "")

        # 4) Lock decoupling: holding long-running app.LOCK must NOT block fast local config writes (no 409)
        app.LOCK.acquire()
        try:
            st_p, _, _ = self.request(
                "/panel/api/prefs",
                {"op": "save_sni_candidates", "sni_candidates": ["www.microsoft.com", "www.apple.com"]},
                **auth,
            )
            self.assertEqual(st_p, 200)
            st_h, _, _ = self.request(
                "/panel/api/home-ui",
                {"op": "save", "home_ui": {"brand_name": "FastWrite"}},
                **auth,
            )
            self.assertEqual(st_h, 200)
            st_al, _, _ = self.request(
                "/panel/api/alerts",
                {"op": "simulate", "scenario": "backup_fail"},
                **auth,
            )
            self.assertEqual(st_al, 200)
            # Meanwhile a long-locked action still returns 409 as expected
            st_long, _, _ = self.request(
                "/panel/api/action",
                {"host_id": "missing", "action": "restart"},
                **auth,
            )
            self.assertEqual(st_long, 409)
        finally:
            app.LOCK.release()


@unittest.skipUnless(os.name == "posix", "Linux remote scripts use flock")
class WebAccessTests(unittest.TestCase):
    def setUp(self):
        import web_access
        self.wa = web_access
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.panel = dict(id="site", host="192.0.2.1", host_key_alias="site-pin")
        self.target = dict(id="node", host="192.0.2.2", name="节点", port=22, user="root", host_key_alias="node-pin")
        self.record = dict(self.target, identity="/var/lib/vps-web/keys/mac-grant-node", managed_identity=True,
                           key_source=self.panel["host"], key_expires_at=None)
        self.hosts = self.root / "hosts.json"
        self.hosts.write_text(json.dumps({"hosts": []}))
        self.pending = self.root / "web-grant-pending-node.json"
        self.data = self.root / "local"
        self.data.mkdir()
        (self.data / "known_hosts").write_text("node-pin ssh-ed25519 AAAA\n")
        data_patch = patch.object(app, "DATA", self.data)
        data_patch.start()
        self.addCleanup(data_patch.stop)
        app.save_hosts({"hosts": [self.target]})

    def run_remote(self, panel, script):
        import subprocess
        import sys
        # Redirect every remote path. Never run ssh-keygen, runuser or the connection probe.
        script = script.replace("/var/lib/vps-web", str(self.root)).replace("/root/.ssh", str(self.root / "ssh"))
        script = script.replace("/opt/vps-control", str(self.root / "panel"))
        setup = ("import os,pwd,subprocess,types\n"
                 "pwd.getpwnam=lambda n:types.SimpleNamespace(pw_uid=os.getuid(),pw_gid=os.getgid())\n"
                 "def simulate(args, **kw):\n"
                 "    if 'ssh-keygen' in args:\n"
                 "        from pathlib import Path\n"
                 "        key=Path(args[args.index('-f')+1])\n"
                 "        assert key.parent.parent==Path(" + repr(str(self.root)) + ")\n"
                 "        key.write_text('private fixture')\n"
                 "        key.with_suffix('.pub').write_text('ssh-ed25519 NEW')\n"
                 "subprocess.run=simulate\n")
        result = subprocess.run([sys.executable, "-B", "-c", setup + script], text=True, capture_output=True, timeout=5)
        if result.returncode:
            raise RuntimeError(result.stderr)
        return json.loads(result.stdout)

    def test_sync_metadata_and_reject_stale_identity(self):
        row = dict(self.record, name="旧名", expires_date="2026-12-31")
        self.hosts.write_text(json.dumps({"hosts": [row]}))
        with patch.object(self.wa, "execute", side_effect=self.run_remote):
            self.assertTrue(self.wa.sync_host_metadata(self.panel, self.target)["changed"])
            self.assertFalse(self.wa.sync_host_metadata(self.panel, self.target)["changed"])
            for change in (dict(host="192.0.2.4"), dict(host_key_alias="wrong"), dict(port=23)):
                with self.assertRaises(RuntimeError):
                    self.wa.sync_host_metadata(self.panel, dict(self.target, **change))
            self.pending.write_text(json.dumps(self.record))
            with self.assertRaises(RuntimeError):
                self.wa.sync_host_metadata(self.panel, self.target)
        self.assertEqual(json.loads(self.hosts.read_text())["hosts"], [self.record])
        backup, = self.root.glob("hosts.before-meta-sync-*.json")
        self.assertEqual(json.loads(backup.read_text())["hosts"], [row])
        for path in (backup, self.hosts):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_grant_and_sync_respect_directory_lock(self):
        import fcntl
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with patch.object(self.wa, "execute", side_effect=self.run_remote):
            for operation in (self.wa.grant, self.wa.sync_host_metadata):
                with self.assertRaisesRegex(RuntimeError, "网站正在更新"):
                    operation(self.panel, self.target)
        self.assertFalse(self.pending.exists())

    def test_grant_conflicts_pending_and_revalidation(self):
        keys = self.root / "keys"
        keys.mkdir()
        (keys / "mac-grant-node").write_text("fixture")
        (keys / "mac-grant-node.pub").write_text("ssh-ed25519 AAAA")
        def execute(panel, script):
            if panel is self.target:
                self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
                self.hosts.write_text(json.dumps({"hosts": [dict(self.record, revocation={"state": "pending"})]}))
            return self.run_remote(panel, script)
        with patch.object(self.wa, "execute", side_effect=execute):
            for change in (dict(id="other"), dict(host="192.0.2.4"), dict(host_key_alias="wrong"),
                           dict(id="other", host="192.0.2.4"), dict(revocation={"state":"unknown"})):
                self.hosts.write_text(json.dumps({"hosts": [dict(self.record, **change)]}))
                with self.assertRaises(RuntimeError):
                    self.wa.grant(self.panel, self.target)
                self.assertFalse(self.pending.exists())
            self.hosts.write_text(json.dumps({"hosts": []}))
            self.pending.write_text(json.dumps(dict(self.record, host="192.0.2.4")))
            with self.assertRaises(RuntimeError):
                self.wa.grant(self.panel, self.target)
            self.assertEqual(json.loads(self.pending.read_text())["host"], "192.0.2.4")
            self.pending.unlink()
            with self.assertRaises(RuntimeError):
                self.wa.grant(self.panel, self.target)
            self.assertTrue(self.pending.exists())
        self.hosts.write_text(json.dumps({"hosts": []}))
        with patch.object(self.wa, "execute", side_effect=self.run_remote):
            self.wa.grant(self.panel, self.target)
        self.assertFalse(self.pending.exists())
        self.assertEqual((self.root / "known_hosts").stat().st_mode & 0o777, 0o600)
        self.assertFalse(list(self.root.glob("*.before-web-grant-*")))

    def test_previous_grant_survives_retries_until_revoked(self):
        old = dict(panel_id="former", target_id="node", state="authorized", public_key="ssh-ed25519 BBBB")
        self.target["web_access"] = old
        app.save_hosts({"hosts":[self.target]})
        with patch.object(self.wa, "execute", return_value={"public_key":"ssh-ed25519 AAAA"}), \
                patch.object(self.wa, "remove_authorized_key_from_target", side_effect=RuntimeError("offline")):
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "旧授权"):
                    self.wa.grant(self.panel, app.host_by_id("node"), replace_old_panel=True)
                self.assertEqual(app.host_by_id("node")["web_access"]["previous"], old)
            with self.assertRaisesRegex(RuntimeError, "旧授权"):
                self.wa.revoke(self.panel, app.host_by_id("node"))
        with patch.object(self.wa, "remove_authorized_key_from_target") as remove:
            clean = self.wa.clear_previous(self.target, app.host_by_id("node")["web_access"])
            self.assertNotIn("previous", clean)
            self.assertEqual(app.host_by_id("node")["web_access"], clean)
            remove.assert_called_once_with(self.target, old["public_key"])

    def test_incomplete_replacement_keeps_previous_until_new_probe_passes(self):
        old = dict(panel_id="former", target_id="node", state="authorized", public_key="ssh-ed25519 BBBB")
        self.target["web_access"] = old
        app.save_hosts({"hosts":[self.target]})
        with patch.object(self.wa, "remove_authorized_key_from_target") as remove:
            for _ in range(2):
                sequence = [{"public_key": "ssh-ed25519 AAAA"}, {}, RuntimeError("probe failed")]
                with patch.object(self.wa, "execute", side_effect=sequence), self.assertRaisesRegex(RuntimeError, "probe"):
                    self.wa.grant(self.panel, app.host_by_id("node"), replace_old_panel=True)
                self.assertEqual(app.host_by_id("node")["web_access"]["previous"], old)
                remove.assert_not_called()

    def test_missing_retirement_module_preserves_local_receipt(self):
        self.target["web_access"] = dict(panel_id="site", target_id="node", public_key="ssh-ed25519 AAAA")
        app.save_hosts({"hosts":[self.target]})
        with patch.object(self.wa, "execute", side_effect=self.run_remote), patch.object(app, "revoke_public_key") as revoke:
            with self.assertRaisesRegex(RuntimeError, "升级网站"):
                self.wa.revoke(self.panel, self.target)
            revoke.assert_not_called()
        self.assertEqual(app.host_by_id("node")["web_access"], self.target["web_access"])

    def migration_fixture(self):
        import subprocess
        import sys
        from unittest.mock import Mock
        with patch("sys.path", [str(app.BASE.parents[1] / "work"), *sys.path]):
            import deploy_web
        self.source = dict(id="old", host="192.0.2.3", host_key_alias="old-pin", port=22)
        self.panel["port"] = 22
        self.target["web_access"] = dict(panel_id="old", target_id="node", public_key="ssh-ed25519 OLD")
        app.save_hosts({"hosts": [self.source, self.panel, self.target]})
        self.archive = self.data / "fixture"
        self.archive.write_bytes(b"fixture")
        self.plan = dict(external_host_ids=["node"], external_hosts={"node": self.target},
                         sub_host={"host_id": "node"}, routes={})
        self.deploy = deploy_web
        self.transport = Mock(SubprocessError=subprocess.SubprocessError)
        self.marker = dict(state="awaiting_verification", target=self.panel, external_host_ids=["node"],
                           backup="/root/vps-before-restore-fixture")
        self.transport.run.return_value = Mock(returncode=0, stdout=json.dumps(self.marker).encode())
        for item in (patch.object(deploy_web, "subprocess", self.transport),
                     patch.object(deploy_web, "snapshot", return_value=({}, "", "example.test", "node.example.test")),
                     patch.object(deploy_web, "inspect_cross_host_plan", return_value=self.plan),
                     patch.object(deploy_web, "archive_subscription_plan", return_value=self.plan),
                     patch.object(deploy_web.rehearsal, "source_binary", return_value=b"fixture"),
                     patch.object(deploy_web.rehearsal, "build_payload", return_value=b"payload"),
                     patch.object(app, "ssh_command", return_value=["ssh"])):
            item.start()
            self.addCleanup(item.stop)

    def test_interrupted_migration_can_retry_unconfirmed_grant_without_touching_original(self):
        import retirement
        self.migration_fixture()
        calls = []
        def execute(host, script):
            calls.append(host["id"])
            if len(calls) == 1:
                return {"public_key": "ssh-ed25519 NEW"}
            pending, = self.data.glob("website-migration-grants-*.json")
            self.assertEqual(pending.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(pending.read_text())["public_keys"], {"node":"ssh-ed25519 NEW"})
            if len(calls) == 3:
                raise RuntimeError("probe failed")
            return {}
        with patch.object(self.wa, "execute", side_effect=execute), \
                patch.object(app, "revoke_public_key", side_effect=RuntimeError("offline")) as revoke:
            with self.assertRaisesRegex(RuntimeError, "回退未完成.*offline"):
                self.deploy.stage(self.source, self.panel, self.archive)
            revoke.assert_called_once_with(self.target, "ssh-ed25519 NEW")
        with self.assertRaisesRegex(ValueError, "交接"):
            retirement.migration_files(app, lambda row: "node" in row["binding"])
        with patch.object(self.wa, "_remove_grant") as remove, patch.object(app, "revoke_public_key") as revoke:
            with self.assertRaises(ValueError):
                self.deploy.retry_grant_rollback(self.source, dict(self.panel, host="192.0.2.9"), self.archive)
            remove.assert_not_called()
            self.deploy.retry_grant_rollback(self.source, self.panel, self.archive)
            revoke.assert_called_once_with(self.target, "ssh-ed25519 NEW")
            self.assertEqual(remove.call_count, 2)
        self.assertFalse(list(self.data.glob("website-migration-grants-*.json")))
        self.assertEqual(app.host_by_id("node")["web_access"], self.target["web_access"])

    def test_lost_first_grant_reply_can_only_remove_its_own_unpublished_key(self):
        self.migration_fixture()
        journal = self.deploy.grant_journal(self.panel)
        key = self.root / "keys/mac-grant-node"
        def lose_first_reply(host, script):
            self.assertEqual(host, self.panel)
            if not self.pending.exists():
                self.run_remote(host, script)
                raise RuntimeError("lost first reply")
            raise RuntimeError("panel offline")
        with patch.object(self.wa, "execute", side_effect=lose_first_reply), \
                patch.object(app, "revoke_public_key") as revoke:
            with self.assertRaisesRegex(RuntimeError, "回退未完成.*panel offline"):
                self.deploy.stage(self.source, self.panel, self.archive)
            revoke.assert_not_called()
        pending = json.loads(self.pending.read_text())
        record = json.loads(journal.read_text())
        self.assertEqual(record["creating"]["request"], pending["migration_request"])
        self.assertEqual(record["creating"]["host_id"], "node")
        self.assertEqual(record["public_keys"], {})
        self.assertNotIn("private fixture", journal.read_text())
        with patch.object(self.wa, "execute", side_effect=self.run_remote), \
                patch.object(app, "revoke_public_key") as revoke:
            def retry():
                return self.deploy.retry_grant_rollback(self.source, self.panel, self.archive)
            self.pending.write_text(json.dumps(dict(pending, migration_request="different")))
            with self.assertRaises(RuntimeError):
                retry()
            self.pending.write_text(json.dumps(pending))
            key.write_text("replacement")
            with self.assertRaises(RuntimeError):
                retry()
            self.assertEqual(key.read_text(), "replacement")
            key.write_text("private fixture")
            self.hosts.write_text(json.dumps({"hosts":[self.record]}))
            with self.assertRaises(RuntimeError):
                retry()
            self.hosts.write_text(json.dumps({"hosts":[]}))
            shared = self.root / "enrollment-key-other.json"
            shared.write_text(json.dumps({"host": {"id": "other", "identity": str(key)}}))
            with self.assertRaisesRegex(RuntimeError, "冲突"):
                retry()
            shared.unlink()
            self.pending.write_text(json.dumps({k:v for k,v in pending.items() if k != "migration_files"}))
            with self.assertRaisesRegex(RuntimeError, "归属"):
                retry()
            self.pending.write_text(json.dumps(pending))
            self.assertTrue(journal.exists() and self.pending.exists() and key.exists())
            self.assertTrue(retry()["rolled_back"])
            self.assertFalse(any(f.exists() for f in (journal, self.pending, key, key.with_suffix(".pub"))))
            revoke.assert_not_called()

    def test_migration_records_request_before_key_generation_and_clears_tag_on_commit(self):
        self.migration_fixture()
        journal = self.deploy.grant_journal(self.panel)
        def execute(host, script):
            record = json.loads(journal.read_text())
            if not self.pending.exists():
                self.assertEqual(record["creating"]["host_id"], "node")
            else:
                self.assertNotIn("creating", record)
                self.assertEqual(record["public_keys"], {"node": "ssh-ed25519 NEW"})
            return self.run_remote(host, script)
        with patch.object(self.wa, "execute", side_effect=execute), \
                patch.object(self.deploy, "write_remote_subscription_files"), \
                patch.object(self.deploy, "verify", return_value={"https":True}):
            self.deploy.stage(self.source, self.panel, self.archive)
        host, = json.loads(self.hosts.read_text())["hosts"]
        self.assertNotIn("migration_request", host)
        self.assertNotIn("migration_files", host)
        self.assertFalse(journal.exists() or self.pending.exists())

    def test_route_cleanup_error_preserves_retry_record(self):
        from unittest.mock import Mock
        self.migration_fixture()
        self.transport.run.side_effect = [self.transport.run.return_value, Mock(returncode=0),
                                          Mock(returncode=1, stderr="changed")]
        with patch.object(self.wa, "execute", side_effect=[{"public_key": "ssh-ed25519 NEW"}, {}, {}]), \
                patch.object(self.deploy, "verify", side_effect=RuntimeError("verification")), \
                patch.object(self.wa, "rollback_migration_grant") as revoke:
            with self.assertRaisesRegex(RuntimeError, "回退未完成.*changed"):
                self.deploy.stage(self.source, self.panel, self.archive)
            revoke.assert_not_called()
            self.transport.run.side_effect = [Mock(returncode=0)]
            self.deploy.retry_grant_rollback(self.source, self.panel, self.archive)
            revoke.assert_called_once_with(self.panel, self.target, "ssh-ed25519 NEW")
        self.assertFalse(list(self.data.glob("website-migration-grants-*.json")))

    def test_migration_cannot_revoke_original_key(self):
        self.migration_fixture()
        with patch.object(self.wa, "execute", side_effect=[{"public_key":"ssh-ed25519 OLD comment"},
                                                           {"cancelled":True}]) as execute, \
                patch.object(self.wa, "rollback_migration_grant") as revoke:
            with self.assertRaisesRegex(RuntimeError, "原授权"):
                self.deploy.stage(self.source, self.panel, self.archive)
            self.assertEqual([call.args[0] for call in execute.call_args_list], [self.panel, self.panel])
            revoke.assert_not_called()

    def test_verify_rebuilds_only_a_rolled_back_stage_then_returns_to_read_only(self):
        self.migration_fixture()
        with patch.object(self.wa, "execute", side_effect=[{"public_key":"ssh-ed25519 NEW"}, {}, {}]), \
                patch.object(self.deploy, "verify", side_effect=RuntimeError("probe failed")), \
                patch.object(self.wa, "rollback_migration_grant"):
            with self.assertRaisesRegex(RuntimeError, "已回退"):
                self.deploy.stage(self.source, self.panel, self.archive)
        marker = self.root / "stage.json"
        marker.write_text(json.dumps(self.marker))
        self.hosts.write_text(json.dumps({"hosts":[dict(self.panel, local=True)]}))
        def execute(host, script):
            if "/etc/vps-control/staged-website.json" in script:
                return self.run_remote(host, script.replace("/etc/vps-control/staged-website.json", str(marker)))
            return {"public_key":"ssh-ed25519 NEW"}
        with patch.object(self.wa, "execute", side_effect=execute) as run, \
                patch.object(self.deploy, "write_remote_subscription_files") as write, \
                patch.object(self.deploy, "verify", return_value={"https":True}), \
                patch.object(app, "public_addresses", return_value={self.source["host"]}) as dns:
            def recheck():
                return self.deploy.verify_or_resume(self.source, self.panel, self.archive)
            self.archive.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                recheck()
            self.archive.write_bytes(b"fixture")
            with patch.object(app, "migration_report", return_value={"state":"completed"}), self.assertRaises(ValueError):
                recheck()
            dns.return_value = {self.panel["host"]}
            with self.assertRaises(ValueError):
                recheck()
            dns.return_value = {self.source["host"]}
            run.assert_not_called()
            for stage in (None, dict(self.marker, backup="different"),
                          dict(self.marker, target=dict(self.panel, host="192.0.2.9"))):
                marker.unlink(missing_ok=True)
                if stage:
                    marker.write_text(json.dumps(stage))
                with self.assertRaises(RuntimeError):
                    recheck()
            marker.write_text(json.dumps(self.marker))
            default = self.root / "subscription-host.json"
            default.write_text('{"host_id":"other"}')
            with self.assertRaises(RuntimeError):
                recheck()
            self.assertTrue(default.exists())
            default.unlink()
            write.assert_not_called()
            self.assertEqual(recheck(), {"https":True})
            write.assert_called_once_with(self.panel, self.plan["sub_host"], self.plan["routes"])
            self.assertFalse(list(self.data.glob("website-migration-*.json")))
            marker.unlink()
            run.reset_mock()
            dns.reset_mock()
            self.assertEqual(recheck(), {"https":True})
            run.assert_not_called()
            dns.assert_not_called()
            self.assertEqual(write.call_count, 1)

    def test_migration_route_cleanup_checks_marker_and_both_routes_before_removal(self):
        self.migration_fixture()
        marker = self.root / "staging.json"
        def execute(*args, **kwargs):
            script = kwargs["input"].replace("/etc/vps-control/staged-website.json", str(marker))
            self.run_remote(self.panel, script)
            return self.transport.run.return_value
        self.transport.run.side_effect = execute
        route = self.root / "subscription-routes.json"
        default = self.root / "subscription-host.json"
        self.plan["routes"] = {"user": {"host_id":"node"}}
        marker.write_text(json.dumps({"state": "awaiting_verification", "target": self.panel}))
        self.deploy.write_remote_subscription_files(self.panel, self.plan["sub_host"], self.plan["routes"])
        self.assertEqual(json.loads(default.read_text()), self.plan["sub_host"])
        route.write_text('{"other":{}}')
        with self.assertRaisesRegex(RuntimeError, "目标路由已变化"):
            self.deploy.clear_remote_subscription_files(self.panel, self.plan)
        self.assertTrue(default.exists())
        route.write_text(json.dumps(self.plan["routes"]))
        marker.unlink()
        with self.assertRaisesRegex(RuntimeError, "目标已结束预部署"):
            self.deploy.clear_remote_subscription_files(self.panel, self.plan)
        self.assertTrue(default.exists() and route.exists())
        marker.write_text(json.dumps({"state": "awaiting_verification", "target": self.panel}))
        self.deploy.clear_remote_subscription_files(self.panel, self.plan)
        self.assertFalse(default.exists() or route.exists())

    def test_upgrade_fixes_only_regular_panel_files(self):
        import runpy
        import sys
        source = Path(__file__).resolve().parents[2] / "work/update_panel.py"
        with patch("sys.path", list(sys.path)):
            module = runpy.run_path(str(source))
        compile(module["REMOTE"], "remote_update", "exec")
        repair = module["REPAIR_PERMISSIONS"]
        external = self.root / "other"
        external.write_text("unrelated")
        external.chmod(0o644)
        (self.root / "hosts.before-meta-sync-123.json").symlink_to(external)
        (self.root / "hosts.before-web-grant-123.json").hardlink_to(external)
        self.pending.write_text("{}")
        self.pending.chmod(0o644)
        self.run_remote(self.panel, repair + "\nprint('{}')")
        self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
        self.assertEqual(external.stat().st_mode & 0o777, 0o644)

    def test_status_readonly_and_subscription_resolve_ttl_cache_and_invalidation(self):
        import subscription_routes

        app.invalidate_host_caches()
        host = {"id": "site-cache", "name": "主节点", "host": "198.51.100.88", "port": 22, "user": "root", "local": True}
        app.save_hosts({"hosts": [host]})
        tok = "c" * 43
        uid = "55555555-5555-4555-8555-555555555555"
        calls = []

        def fake_ssh(h, req):
            calls.append((h["id"], req["action"]))
            if req["action"] in ("status_readonly", "status"):
                return {"installed": True, "active": True, "seq": len(calls), "node": {"endpoint": "node.example.com", "users": []}}
            if req["action"] == "subscription_config":
                return {
                    "name": "主节点", "endpoint": "node.example.com", "port": 443,
                    "sni": "www.microsoft.com", "public_key": "A" * 43, "short_id": "0123456789abcdef",
                    "seq": len(calls),
                    "users": [{"id": uid, "name": "Alice", "enabled": True, "note": "", "usage": {}}],
                }
            return {"installed": True, "active": True, "hot_reloaded": True}

        with patch.object(app, "ssh_run", side_effect=fake_ssh), \
                patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            # 1) status_readonly hits 10s TTL cache on repeated reads
            r1 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            r2 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            self.assertEqual(r1["seq"], r2["seq"])
            self.assertEqual(calls.count(("site-cache", "status_readonly")), 1)

            # 2) force=True bypasses and refreshes cache
            r3 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {"force": True}})
            self.assertNotEqual(r3["seq"], r1["seq"])
            self.assertEqual(calls.count(("site-cache", "status_readonly")), 2)

            # 3) subscription_routes.resolve hits 15s TTL cache
            sub1 = subscription_routes.resolve(tok)
            sub2 = subscription_routes.resolve(tok)
            self.assertEqual(sub1["seq"], sub2["seq"])
            self.assertEqual(calls.count(("site-cache", "subscription_config")), 1)

            # 4) Any write action (e.g. set_automation_policy / update_user / manage_prefs) immediately invalidates both caches
            app.action({"host_id": "site-cache", "action": "set_automation_policy", "args": {"auto_enforce_limits": True}})
            r4 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            sub3 = subscription_routes.resolve(tok)
            self.assertNotEqual(r4["seq"], r3["seq"])
            self.assertNotEqual(sub3["seq"], sub1["seq"])

            # 5) manage_prefs write also invalidates caches
            app.manage_prefs({"op": "save_sni_candidates", "sni_candidates": ["www.apple.com"]})
            r5 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            self.assertNotEqual(r5["seq"], r4["seq"])

            # 6) Manual status refresh clears status_readonly cache so subsequent readonly is fresh
            app.action({"host_id": "site-cache", "action": "status", "args": {}})
            r6 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            self.assertNotEqual(r6["seq"], r5["seq"])

            # 7) P0-4: restore_node_backup, migrate, grant/revoke_web_access, enrollment_dismiss, disaster_restore invalidate caches
            with patch.object(app, "project_node_backup", return_value={"restored": True}):
                app.action({"host_id": "site-cache", "action": "restore_node_backup", "args": {}})
            r7 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            sub4 = subscription_routes.resolve(tok)
            self.assertNotEqual(r7["seq"], r6["seq"])
            self.assertNotEqual(sub4["seq"], sub3["seq"])

            app.manage_hosts({"op": "enrollment_dismiss", "host_id": "site-cache"})
            # Even when host had no enrollment flag, cache invalidation on other write paths must clear stale state
            host_with_enroll = dict(host, enrollment={"active": True, "role": "first"})
            app.save_hosts({"hosts": [host_with_enroll]})
            app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            app.manage_hosts({"op": "enrollment_dismiss", "host_id": "site-cache"})
            r8 = app.action({"host_id": "site-cache", "action": "status_readonly", "args": {}})
            self.assertNotEqual(r8["seq"], r7["seq"])

            # 8) P1-4: TTLCache generation fence blocks concurrent stale fill after mid-flight invalidation
            gen_before = app._STATUS_READONLY_CACHE.generation()
            app.invalidate_host_caches("site-cache")
            wrote_stale = app._STATUS_READONLY_CACHE.set(
                ("status_readonly", "site-cache", str(app.DATA)),
                {"installed": True, "seq": 9999},
                expected_gen=gen_before,
            )
            self.assertFalse(wrote_stale)
            self.assertIsNone(app._STATUS_READONLY_CACHE.get(("status_readonly", "site-cache", str(app.DATA))))

            # 9) P2-2: render_sub_portal exposes enforced_suspended & enforced_reason
            suspended_node = {
                "name": "主节点", "endpoint": "node.example.com", "port": 443,
                "sni": "www.microsoft.com", "public_key": "A" * 43, "short_id": "0123456789abcdef",
                "monitor_enabled": True,
                "users": [{
                    "id": uid, "name": "Alice", "enabled": True, "note": "", "usage": {},
                    "quota_gb": 10, "expires_at": None,
                    "enforced_suspended": True, "enforced_reason": "quota",
                }],
            }
            portal_html = hosted.render_sub_portal(suspended_node, tok).decode("utf-8")
            self.assertIn('"enforced_suspended": true', portal_html)
            self.assertIn('"enforced_reason": "quota"', portal_html)


class Phase2HostedSecurityTests(unittest.TestCase):
    setUp = HostedTests.setUp
    tearDown = HostedTests.tearDown
    request = HostedTests.request
    login = HostedTests.login

    def test_totp_2fa_setup_enable_login_replay_rate_limit_and_disable(self):
        import totp_auth
        import audit_log

        # 1) Backward compatibility: 2FA disabled -> password-only login works
        auth = self.login()
        code, _, raw = self.request("/panel/api/totp/status", **auth)
        self.assertEqual(code, 200)
        st = json.loads(raw)["data"]
        self.assertFalse(st["enabled"])
        self.assertNotIn("secret", st)

        # 2) Setup requires valid current password; pending state does not break login
        bad_pw_code, _, _ = self.request("/panel/api/totp/setup", {"password": "wrong"}, **auth)
        self.assertEqual(bad_pw_code, 400)
        ok_setup, _, setup_raw = self.request("/panel/api/totp/setup", {"password": "test-password-123"}, **auth)
        self.assertEqual(ok_setup, 200)
        setup_data = json.loads(setup_raw)["data"]
        secret = setup_data["secret"]
        self.assertTrue(setup_data["otpauth_uri"].startswith("otpauth://totp/"))

        # 3) Confirm enable with valid 6-digit code -> returns 8 one-time recovery codes
        fixed_now = 1700000300
        step0 = fixed_now // 30
        code0 = totp_auth.totp_code(secret, step=step0)
        with patch.object(totp_auth.time, "time", return_value=fixed_now):
            bad_en, _, _ = self.request("/panel/api/totp/enable", {"password": "test-password-123", "code": "000000"}, **auth)
            self.assertEqual(bad_en, 400)
            ok_en, _, en_raw = self.request("/panel/api/totp/enable", {"password": "test-password-123", "code": code0}, **auth)
        self.assertEqual(ok_en, 200)
        en_data = json.loads(en_raw)["data"]
        self.assertTrue(en_data["enabled"])
        self.assertEqual(len(en_data["recovery_codes"]), 8)

        # Status endpoint never exposes secret or recovery codes
        _, _, st2_raw = self.request("/panel/api/totp/status", **auth)
        st2 = json.loads(st2_raw)["data"]
        self.assertTrue(st2["enabled"])
        self.assertEqual(st2["remaining_recovery_codes"], 8)
        self.assertNotIn(secret, st2_raw.decode("utf-8"))

        # 4) Login with password only returns 401 totp_required=True without burning password attempts
        c_req, _, b_req = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.50"},
        )
        self.assertEqual(c_req, 401)
        self.assertTrue(json.loads(b_req).get("totp_required"))

        # 5) Same-step TOTP replay rejected; next step succeeds
        with patch.object(totp_auth.time, "time", return_value=fixed_now):
            c_rep, _, _ = self.request(
                "/panel/api/login",
                {"username": "admin", "password": "test-password-123", "totp_code": code0},
                **{"X-Real-IP": "198.51.100.51"},
            )
            self.assertEqual(c_rep, 401)
            code1 = totp_auth.totp_code(secret, step=step0 + 1)
            c_ok, _, _ = self.request(
                "/panel/api/login",
                {"username": "admin", "password": "test-password-123", "totp_code": code1},
                **{"X-Real-IP": "198.51.100.51"},
            )
            self.assertEqual(c_ok, 200)

        # 6) Recovery code login succeeds once, then rejected on reuse
        rec_code = en_data["recovery_codes"][0]
        c_rec1, _, _ = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "totp_code": rec_code},
            **{"X-Real-IP": "198.51.100.52"},
        )
        self.assertEqual(c_rec1, 200)
        c_rec2, _, _ = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "totp_code": rec_code},
            **{"X-Real-IP": "198.51.100.52"},
        )
        self.assertEqual(c_rec2, 401)

        # 7) Dedicated 6-digit TOTP anti-brute-force rate limit (5 fails -> 429) & offline alert bus
        app.alert_config.save_alert_config(app.DATA, {
            "enabled": True, "server_url": "https://notify.example.com", "topic": "sec-test",
            "on_login_fail": True, "cooldown_minutes": 10,
        })
        for _ in range(5):
            c_bad, _, _ = self.request(
                "/panel/api/login",
                {"username": "admin", "password": "test-password-123", "totp_code": "111111"},
                **{"X-Real-IP": "198.51.100.99"},
            )
            self.assertEqual(c_bad, 401)
        c_429, _, _ = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "totp_code": "111111"},
            **{"X-Real-IP": "198.51.100.99"},
        )
        self.assertEqual(c_429, 429)

        # 8) Disable 2FA using remaining recovery code -> password-only login works again
        c_dis, _, _ = self.request(
            "/panel/api/totp/disable",
            {"password": "test-password-123", "code": en_data["recovery_codes"][1]},
            **auth,
        )
        self.assertEqual(c_dis, 200)
        self.assertEqual(
            self.request("/panel/api/login", {"username": "admin", "password": "test-password-123"}, **{"X-Real-IP": "198.51.100.53"})[0],
            200,
        )

        # 9) Audit log recorded events without leaking secrets
        hosted.wait_pending_alerts()
        events = audit_log.query_events(app.DATA, limit=100)
        ev_names = {e["event"] for e in events}
        self.assertTrue({"totp.setup", "totp.enable", "totp.disable", "login.ok", "login.fail", "alert.dispatch"} <= ev_names)
        serialized = json.dumps(events)
        self.assertNotIn("test-password-123", serialized)
        self.assertNotIn(secret, serialized)
        self.assertNotIn(rec_code, serialized)

    def test_phase2_blind_review_hardening_fail_closed_toctou_rate_limits_and_session_eviction(self):
        import totp_auth
        import audit_log

        # 1) P1-3: Enabling and disabling TOTP automatically revokes all OTHER active sessions + their restore tickets
        auth_a = self.login()
        c_b, h_b, b_b = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.70"},
        )
        self.assertEqual(c_b, 200)
        auth_b = {"Cookie": h_b["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_b)["data"]["csrf"]}
        hosted.DISASTER_RESTORE_TICKETS[auth_b["X-CSRF-Token"]] = {"ticket": "t", "expires": 9999999999}

        _, _, setup_raw = self.request("/panel/api/totp/setup", {"password": "test-password-123"}, **auth_a)
        secret = json.loads(setup_raw)["data"]["secret"]
        fixed_now = 1700001200
        step0 = fixed_now // 30
        with patch.object(totp_auth.time, "time", return_value=fixed_now):
            c_en, _, en_raw = self.request(
                "/panel/api/totp/enable",
                {"password": "test-password-123", "code": totp_auth.totp_code(secret, step=step0)},
                **auth_a,
            )
        self.assertEqual(c_en, 200)
        rec_codes = json.loads(en_raw)["data"]["recovery_codes"]
        self.assertEqual(self.request("/panel/api/sessions", **auth_b)[0], 401)
        self.assertNotIn(auth_b["X-CSRF-Token"], hosted.DISASTER_RESTORE_TICKETS)
        self.assertEqual(self.request("/panel/api/sessions", **auth_a)[0], 200)

        # 2) P1-2: Empty totp_code prompt rate limit (10 -> 429) & coalesced audit logging (<= 1 prompt entry in 60s)
        for i in range(10):
            c_p, _, b_p = self.request(
                "/panel/api/login", {"username": "admin", "password": "test-password-123"},
                **{"X-Real-IP": "198.51.100.77"},
            )
            self.assertEqual(c_p, 401, f"prompt {i}")
            self.assertTrue(json.loads(b_p).get("totp_required"))
        c_p_429, _, _ = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.77"},
        )
        self.assertEqual(c_p_429, 429)
        prompt_events = [e for e in audit_log.query_events(app.DATA, event_prefix="login.totp_required") if e["ip"] == "198.51.100.77"]
        self.assertEqual(len(prompt_events), 1)

        # 3) P1-2: Authenticated sensitive endpoints (/totp/* & /password) enforce 5-failure rate limit -> 429
        for _ in range(5):
            c_bad, _, _ = self.request(
                "/panel/api/totp/disable", {"password": "wrong-password", "code": "000000"},
                **dict(auth_a, **{"X-Real-IP": "198.51.100.88"}),
            )
            self.assertEqual(c_bad, 400)
        c_sens_429, _, _ = self.request(
            "/panel/api/password", {"old_password": "test-password-123", "new_password": "NewPassword123"},
            **dict(auth_a, **{"X-Real-IP": "198.51.100.88"}),
        )
        self.assertEqual(c_sens_429, 429)
        hosted.SENSITIVE_OP_ATTEMPTS.clear()

        # Login another session C via recovery code, then disable 2FA from A -> C must be revoked too
        c_c, h_c, b_c = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "totp_code": rec_codes[0]},
            **{"X-Real-IP": "198.51.100.71"},
        )
        self.assertEqual(c_c, 200)
        auth_c = {"Cookie": h_c["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_c)["data"]["csrf"]}
        c_dis, _, _ = self.request(
            "/panel/api/totp/disable", {"password": "test-password-123", "code": rec_codes[1]}, **auth_a
        )
        self.assertEqual(c_dis, 200)
        self.assertEqual(self.request("/panel/api/sessions", **auth_c)[0], 401)

        # 4) P0-1: Corrupt totp.json fails closed with HTTP 503 on both login and totp/status (never falls back to password-only!)
        (app.DATA / "totp.json").write_text("{CORRUPT_TOTP_JSON", encoding="utf-8")
        c_503_login, _, _ = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.72"},
        )
        self.assertEqual(c_503_login, 503)
        c_503_status, _, _ = self.request("/panel/api/totp/status", **auth_a)
        self.assertEqual(c_503_status, 503)
        (app.DATA / "totp.json").unlink()

        # 5) P1-1: sessions/revoke TOCTOU guard (if caller session vanished between authorized() and AUTH_LOCK, must return 401 and keep others!)
        c_keep, h_keep, b_keep = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.73"},
        )
        self.assertEqual(c_keep, 200)
        auth_keep = {"Cookie": h_keep["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_keep)["data"]["csrf"]}
        fake_stale_session = {"id": "stale123", "csrf": auth_a["X-CSRF-Token"], "expires": 9999999999}
        with patch.object(hosted.HostedHandler, "authorized", return_value=fake_stale_session):
            c_toctou, _, _ = self.request("/panel/api/sessions/revoke", {"others_only": True}, **auth_a)
        self.assertEqual(c_toctou, 401)
        self.assertEqual(self.request("/panel/api/sessions", **auth_keep)[0], 200)

        # 6) P2-6: Evicting beyond 8 sessions evicts lowest last_seen and cleans its DISASTER_RESTORE_TICKETS
        hosted.SESSIONS.clear()
        hosted.DISASTER_RESTORE_TICKETS.clear()
        for i in range(8):
            csrf_i = f"csrf-{i}"
            hosted.SESSIONS[f"k{i}"] = {
                "id": f"sid{i}", "csrf": csrf_i,
                "created_at": 1000 + i,
                "last_seen": 5000 if i == 0 else (2000 + i),  # k0 is oldest created, k1 has lowest last_seen!
                "expires": 9999999999, "ip": "198.51.100.1", "ua_summary": "Chrome",
            }
            hosted.DISASTER_RESTORE_TICKETS[csrf_i] = {"ticket": f"t{i}", "expires": 9999999999}
        c_9, _, _ = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.74"},
        )
        self.assertEqual(c_9, 200)
        self.assertIn("k0", hosted.SESSIONS)
        self.assertNotIn("k1", hosted.SESSIONS)
        self.assertNotIn("csrf-1", hosted.DISASTER_RESTORE_TICKETS)

    def test_active_sessions_management_and_audit_endpoint(self):
        c1, h1, b1 = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.11", "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/130.0"},
        )
        self.assertEqual(c1, 200)
        auth1 = {"Cookie": h1["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b1)["data"]["csrf"]}

        c2, h2, b2 = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.12", "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Safari/604.1"},
        )
        self.assertEqual(c2, 200)
        auth2 = {"Cookie": h2["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b2)["data"]["csrf"]}

        c3, h3, b3 = self.request(
            "/panel/api/login", {"username": "admin", "password": "test-password-123"},
            **{"X-Real-IP": "198.51.100.13", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0"},
        )
        self.assertEqual(c3, 200)
        auth3 = {"Cookie": h3["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b3)["data"]["csrf"]}

        code, _, raw = self.request("/panel/api/sessions", **auth1)
        self.assertEqual(code, 200)
        sessions = json.loads(raw)["data"]["sessions"]
        self.assertEqual(len(sessions), 3)
        # Never leak cookie tokens or CSRF tokens
        raw_text = raw.decode("utf-8")
        self.assertNotIn(auth1["X-CSRF-Token"], raw_text)
        self.assertNotIn(auth1["Cookie"].split("=", 1)[1], raw_text)
        cur = next(s for s in sessions if s["current"])
        self.assertEqual(cur["ip"], "198.51.100.11")
        self.assertIn("Chrome", cur["ua_summary"])

        # Cannot revoke current session via sessions/revoke
        c_self, _, _ = self.request("/panel/api/sessions/revoke", {"session_id": cur["id"]}, **auth1)
        self.assertEqual(c_self, 400)

        # Revoke session 2 specifically -> auth2 becomes 401 immediately
        sess2 = next(s for s in sessions if s["ip"] == "198.51.100.12")
        c_rev2, _, _ = self.request("/panel/api/sessions/revoke", {"session_id": sess2["id"]}, **auth1)
        self.assertEqual(c_rev2, 200)
        self.assertEqual(self.request("/panel/api/sessions", **auth2)[0], 401)
        self.assertEqual(self.request("/panel/api/sessions", **auth3)[0], 200)

        # Revoke all others from auth1 -> auth3 becomes 401, auth1 remains active
        c_others, _, b_others = self.request("/panel/api/sessions/revoke", {"others_only": True}, **auth1)
        self.assertEqual(c_others, 200)
        self.assertEqual(json.loads(b_others)["data"]["revoked_count"], 1)
        self.assertEqual(self.request("/panel/api/sessions", **auth3)[0], 401)
        self.assertEqual(self.request("/panel/api/sessions", **auth1)[0], 200)

        # Query audit endpoint with event prefix filter
        c_aud, _, b_aud = self.request("/panel/api/audit?limit=20&event=session", **auth1)
        self.assertEqual(c_aud, 200)
        aud_events = json.loads(b_aud)["data"]["events"]
        self.assertGreaterEqual(len(aud_events), 2)
        self.assertTrue(all(ev["event"].startswith("session") for ev in aud_events))

    def test_phase3_ops_actions_cache_audit_and_redaction(self):
        c_in, h_in, b_in = self.request("/panel/api/login", {"username": "admin", "password": "test-password-123"})
        self.assertEqual(c_in, 200)
        auth = {"Cookie": h_in["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_in)["data"]["csrf"]}
        host = {"id": "p3-host", "name": "Phase3Node", "host": "198.51.100.88", "port": 22, "user": "root"}
        app.save_hosts({"hosts": [host]})
        app._STATUS_READONLY_CACHE.clear()
        wg_secret = base64.b64encode(bytes(range(10, 42))).decode("ascii")
        ssh_calls = []

        def fake_ssh(h, req):
            ssh_calls.append(req)
            act = req["action"]
            if act == "status_readonly":
                return {"installed": True, "active": True, "node": {"version": "v26.1.1"}}
            if act == "xray_version_info":
                return {"current_version": "v26.1.1", "has_backup": True, "backup_version": "v26.0.0", "latest_version": "v26.2.0", "update_available": True}
            if act == "upgrade_xray":
                if req.get("version") == "v26.9.9":
                    return {"upgraded": False, "rolled_back": True, "current_version": "v26.1.1", "error": "启动失败并已自动回滚"}
                return {"upgraded": True, "rolled_back": False, "previous_version": "v26.1.1", "current_version": "v26.2.0", "has_backup": True, "backup_version": "v26.1.1"}
            if act == "rollback_xray":
                return {"rolled_back": True, "previous_version": "v26.2.0", "current_version": "v26.1.1"}
            if act == "set_outbound_routing":
                san = remote.sanitize_outbound_routing(remote.validate_outbound_routing(req["outbound_routing"]))
                return {"installed": True, "active": True, "node": {"version": "v26.1.1", "outbound_routing": san}}
            if act == "logs":
                return {"logs": "[Error] sample", "total_lines": 50, "matched_lines": 1, "lines": req.get("lines", 50), "level": req.get("level", "all"), "keyword": req.get("keyword", "")}
            return {}

        with patch.object(app, "ssh_run", side_effect=fake_ssh):
            # P0-1: HTTP /panel/api/action must reject action="backup" with 400 and never invoke ssh_run
            c_bak, _, b_bak = self.request("/panel/api/action", {"host_id": "p3-host", "action": "backup"}, **auth)
            self.assertEqual(c_bak, 400, b_bak)
            self.assertIn("不支持的操作", b_bak.decode("utf-8"))
            self.assertFalse(any(r["action"] == "backup" for r in ssh_calls))
            self.assertNotIn(wg_secret, b_bak.decode("utf-8"))

            # Populate readonly cache
            c_ro, _, _ = self.request("/panel/api/action", {"host_id": "p3-host", "action": "status_readonly"}, **auth)
            self.assertEqual(c_ro, 200)
            # 1) xray_version_info is read-only -> does not invalidate cache or create audit entry
            c_v, _, b_v = self.request("/panel/api/action", {"host_id": "p3-host", "action": "xray_version_info", "args": {"check_latest": True}}, **auth)
            self.assertEqual(c_v, 200)
            self.assertTrue(json.loads(b_v)["data"]["update_available"])
            c_ro2, _, _ = self.request("/panel/api/action", {"host_id": "p3-host", "action": "status_readonly"}, **auth)
            self.assertEqual(c_ro2, 200)
            self.assertEqual(sum(1 for r in ssh_calls if r["action"] == "status_readonly"), 1)

            # 2) upgrade_xray (success + rolled-back failure) invalidates cache and audits accurately
            c_up, _, b_up = self.request("/panel/api/action", {"host_id": "p3-host", "action": "upgrade_xray", "args": {"version": "v26.2.0"}}, **auth)
            self.assertEqual(c_up, 200)
            self.assertTrue(json.loads(b_up)["data"]["upgraded"])
            c_ro3, _, _ = self.request("/panel/api/action", {"host_id": "p3-host", "action": "status_readonly"}, **auth)
            self.assertEqual(c_ro3, 200)
            self.assertEqual(sum(1 for r in ssh_calls if r["action"] == "status_readonly"), 2)

            c_up_fail, _, b_up_fail = self.request("/panel/api/action", {"host_id": "p3-host", "action": "upgrade_xray", "args": {"version": "v26.9.9"}}, **auth)
            self.assertEqual(c_up_fail, 200)
            self.assertFalse(json.loads(b_up_fail)["data"]["upgraded"])

            # 3) rollback_xray invalidates cache and writes xray.rollback audit
            c_rb, _, b_rb = self.request("/panel/api/action", {"host_id": "p3-host", "action": "rollback_xray"}, **auth)
            self.assertEqual(c_rb, 200)
            self.assertTrue(json.loads(b_rb)["data"]["rolled_back"])

            # 4) set_outbound_routing with WARP secret: never leaks secret in API response or audit.jsonl
            c_rt, _, b_rt = self.request("/panel/api/action", {
                "host_id": "p3-host",
                "action": "set_outbound_routing",
                "args": {
                    "outbound_routing": {
                        "ipv4_domains": ["openai.com"],
                        "warp": {
                            "enabled": True,
                            "endpoint": "engage.cloudflareclient.com:2408",
                            "private_key": wg_secret,
                            "addresses": ["172.16.0.2/32"],
                            "domains": ["netflix.com"],
                        },
                    },
                },
            }, **auth)
            self.assertEqual(c_rt, 200)
            self.assertNotIn(wg_secret, b_rt.decode("utf-8"))
            rt_data = json.loads(b_rt)["data"]["node"]["outbound_routing"]
            self.assertTrue(rt_data["warp"]["private_key_configured"])
            self.assertNotIn("private_key", rt_data["warp"])

            # 5) logs with filter params
            c_lg, _, b_lg = self.request("/panel/api/action", {
                "host_id": "p3-host", "action": "logs",
                "args": {"lines": 100, "level": "error", "keyword": "sample"},
            }, **auth)
            self.assertEqual(c_lg, 200)
            self.assertEqual(json.loads(b_lg)["data"]["matched_lines"], 1)

        # Verify audit log contents & zero secret leak
        audit_raw = app.audit_log.audit_log_path(self.root).read_text(encoding="utf-8")
        self.assertNotIn(wg_secret, audit_raw)
        c_aud_x, _, b_aud_x = self.request("/panel/api/audit?limit=30&event=xray", **auth)
        self.assertEqual(c_aud_x, 200)
        x_events = json.loads(b_aud_x)["data"]["events"]
        self.assertEqual([e["event"] for e in x_events], ["xray.rollback", "xray.upgrade", "xray.upgrade"])
        self.assertEqual([e["ok"] for e in x_events], [True, False, True])
        c_aud_n, _, b_aud_n = self.request("/panel/api/audit?limit=30&event=node.outbound_routing", **auth)
        self.assertEqual(c_aud_n, 200)
        self.assertEqual(len(json.loads(b_aud_n)["data"]["events"]), 1)

    def test_home_custom_html_override_csp_symlink_and_size_guards(self):
        default_home = (app.BASE / "web" / "home.html").read_bytes()
        custom_path = self.root / "home.custom.html"

        # 1) Normal custom HTML overrides default home.html while preserving GoatCounter CSP & home-ui-data
        custom_html = b"<!doctype html><html><head><title>Custom</title></head><body><h1>Custom Portfolio</h1></body></html>"
        custom_path.write_bytes(custom_html)
        custom_path.chmod(0o600)
        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": "https://stats.example.com"}):
            raw, hdrs = hosted.render_home_html()
        self.assertIn(b"<h1>Custom Portfolio</h1>", raw)
        self.assertNotIn(b"Veilport", raw)
        self.assertIn(b'data-goatcounter="https://stats.example.com/count"', raw)
        self.assertIn("script-src 'self' https://stats.example.com", hdrs["Content-Security-Policy"])

        # Also works over live HTTP GET /
        code, resp_hdrs, body = self.request("/")
        self.assertEqual(code, 200)
        self.assertIn(b"<h1>Custom Portfolio</h1>", body)

        # 2) home-ui.json customization still embeds home-ui-data into custom HTML
        app.home_ui.save_home_ui(self.root, {"brand_name": "CustomBrand"})
        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": ""}):
            raw_ui, _ = hosted.render_home_html()
        self.assertIn(b'id="home-ui-data"', raw_ui)
        self.assertIn(b"CustomBrand", raw_ui)
        (self.root / "home-ui.json").unlink()

        # 3) Oversized (> 512 KiB) home.custom.html falls back safely to default home.html
        custom_path.write_bytes(b"<!doctype html><html><body>" + (b"x" * (512 * 1024 + 1)) + b"</body></html>")
        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": ""}):
            raw_big, hdrs_big = hosted.render_home_html()
        self.assertEqual(raw_big, default_home)
        self.assertEqual(hdrs_big, {})

        # 4) Symlink home.custom.html is rejected and falls back safely to default home.html
        custom_path.unlink()
        outside = self.root / "outside.html"
        outside.write_bytes(b"<html><body>SYMLINK_TARGET</body></html>")
        custom_path.symlink_to(outside)
        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": ""}):
            raw_sym, hdrs_sym = hosted.render_home_html()
        self.assertEqual(raw_sym, default_home)
        self.assertEqual(hdrs_sym, {})

    def test_remember_device_30d_persistence_restart_security_and_lifecycle(self):
        import stat
        import time as _time
        import session_store
        import totp_auth

        sessions_file = self.root / "sessions.json"

        # 1) Non-boolean remember values return HTTP 400
        for bad_val in ("true", 1, 0, [], {}):
            c_bad, _, b_bad = self.request(
                "/panel/api/login",
                {"username": "admin", "password": "test-password-123", "remember": bad_val},
            )
            self.assertEqual(c_bad, 400, (bad_val, b_bad))
        self.assertFalse(sessions_file.exists())

        # 2) Default / remember=False: Max-Age=43200, no sessions.json created, lost after restart
        c_tmp, h_tmp, b_tmp = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": False},
            **{"X-Real-IP": "198.51.100.21", "User-Agent": "Mozilla/5.0 Chrome/130.0"},
        )
        self.assertEqual(c_tmp, 200)
        self.assertIn("Max-Age=43200", h_tmp["Set-Cookie"])
        self.assertFalse(sessions_file.exists())
        auth_tmp = {"Cookie": h_tmp["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_tmp)["data"]["csrf"]}
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_tmp)[0], 401)

        # 3) remember=True: Max-Age=2592000, mode 0600, SHA-256 hash only (never raw cookie token)
        c_rem, h_rem, b_rem = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
            **{"X-Real-IP": "198.51.100.22", "User-Agent": "Mozilla/5.0 (Macintosh) Safari/605.1"},
        )
        self.assertEqual(c_rem, 200)
        self.assertIn("Max-Age=2592000", h_rem["Set-Cookie"])
        self.assertIn("HttpOnly", h_rem["Set-Cookie"])
        self.assertIn("Secure", h_rem["Set-Cookie"])
        self.assertIn("SameSite=Strict", h_rem["Set-Cookie"])
        cookie_pair = h_rem["Set-Cookie"].split(";", 1)[0]
        raw_token = cookie_pair.split("=", 1)[1]
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        auth_rem = {"Cookie": cookie_pair, "X-CSRF-Token": json.loads(b_rem)["data"]["csrf"]}

        self.assertTrue(sessions_file.is_file())
        self.assertEqual(stat.S_IMODE(sessions_file.stat().st_mode), 0o600)
        disk_raw = sessions_file.read_text(encoding="utf-8")
        self.assertNotIn(raw_token, disk_raw)
        self.assertIn(token_hash, disk_raw)
        disk_doc = json.loads(disk_raw)
        self.assertEqual(disk_doc["schema"], 1)
        self.assertEqual(len(disk_doc["sessions"]), 1)
        self.assertTrue(disk_doc["sessions"][0]["remembered"])

        # Audit log notes remembered mode without leaking cookie token
        c_aud, _, b_aud = self.request("/panel/api/audit?limit=5&event=login", **auth_rem)
        self.assertEqual(c_aud, 200)
        latest_login = json.loads(b_aud)["data"]["events"][0]
        self.assertIn("记住本机", latest_login["detail"])
        self.assertNotIn(raw_token, latest_login["detail"])

        # 4) Simulated process restart (reset cache & hydration state): cookie still valid & sessions API returns remembered + expires_at
        hosted.reset_sessions_cache()
        c_sess, _, b_sess = self.request("/panel/api/sessions", **auth_rem)
        self.assertEqual(c_sess, 200)
        sess_rows = json.loads(b_sess)["data"]["sessions"]
        self.assertEqual(len(sess_rows), 1)
        self.assertTrue(sess_rows[0]["remembered"])
        self.assertGreater(sess_rows[0]["expires_at"], int(_time.time()) + 29 * 86400)

        # 5) High-risk operations in remembered session STILL enforce current admin password
        c_pw_bad, _, _ = self.request(
            "/panel/api/password",
            {"old_password": "wrong-password", "new_password": "NewPassword999"},
            **auth_rem,
        )
        self.assertEqual(c_pw_bad, 400)
        c_totp_bad, _, _ = self.request("/panel/api/totp/setup", {"password": "wrong-password"}, **auth_rem)
        self.assertEqual(c_totp_bad, 400)

        # 6) last_seen disk write throttling (< 900s skips write; >= 900s flushes to disk)
        initial_disk = json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"][0]["last_seen"]
        with patch.object(hosted.time, "time", return_value=initial_disk + 120):
            self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 200)
        after_short = json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"][0]["last_seen"]
        self.assertEqual(after_short, initial_disk)
        with patch.object(hosted.time, "time", return_value=initial_disk + 950):
            self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 200)
        after_flush = json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"][0]["last_seen"]
        self.assertEqual(after_flush, initial_disk + 950)

        # 7) Single revoke, scope=others revoke, TOTP enable/disable, logout, password change all sync sessions.json (no resurrection)
        c_rem2, h_rem2, b_rem2 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
            **{"X-Real-IP": "198.51.100.23"},
        )
        self.assertEqual(c_rem2, 200)
        auth_rem2 = {"Cookie": h_rem2["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_rem2)["data"]["csrf"]}
        c_rem3, h_rem3, b_rem3 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
            **{"X-Real-IP": "198.51.100.24"},
        )
        self.assertEqual(c_rem3, 200)
        auth_rem3 = {"Cookie": h_rem3["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_rem3)["data"]["csrf"]}

        rows = json.loads(self.request("/panel/api/sessions", **auth_rem)[2])["data"]["sessions"]
        sid2 = next(r["id"] for r in rows if r["ip"] == "198.51.100.23")
        self.assertEqual(self.request("/panel/api/sessions/revoke", {"session_id": sid2}, **auth_rem)[0], 200)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_rem2)[0], 401)
        self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 200)
        self.assertEqual(self.request("/panel/api/session", **auth_rem3)[0], 200)

        # scope="others" revokes auth_rem3 and syncs disk
        self.assertEqual(self.request("/panel/api/sessions/revoke", {"scope": "others"}, **auth_rem)[0], 200)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_rem3)[0], 401)
        self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 200)

        # TOTP enable revokes other remembered session, keeps current remembered session on disk
        c_other, h_other, b_other = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
            **{"X-Real-IP": "198.51.100.25"},
        )
        self.assertEqual(c_other, 200)
        auth_other = {"Cookie": h_other["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_other)["data"]["csrf"]}
        c_setup, _, b_setup = self.request("/panel/api/totp/setup", {"password": "test-password-123"}, **auth_rem)
        self.assertEqual(c_setup, 200)
        secret = json.loads(b_setup)["data"]["secret"]
        now_step = int(_time.time()) // 30
        c_en, _, b_en = self.request(
            "/panel/api/totp/enable",
            {"password": "test-password-123", "code": totp_auth.totp_code(secret, step=now_step)},
            **auth_rem,
        )
        self.assertEqual(c_en, 200)
        rec_codes = json.loads(b_en)["data"]["recovery_codes"]
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_other)[0], 401)
        self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 200)

        # TOTP disable also revokes other remembered sessions while keeping current
        c_other2, h_other2, b_other2 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "totp_code": rec_codes[0], "remember": True},
            **{"X-Real-IP": "198.51.100.26"},
        )
        self.assertEqual(c_other2, 200)
        auth_other2 = {"Cookie": h_other2["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_other2)["data"]["csrf"]}
        c_dis, _, _ = self.request(
            "/panel/api/totp/disable",
            {"password": "test-password-123", "code": rec_codes[1]},
            **auth_rem,
        )
        self.assertEqual(c_dis, 200)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_other2)[0], 401)
        self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 200)

        # Logout removes session from disk -> no resurrection
        self.assertEqual(self.request("/panel/api/logout", {}, **auth_rem)[0], 200)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_rem)[0], 401)
        self.assertEqual(json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"], [])

        # 8) Exceeding 8 sessions triggers LRU eviction & syncs sessions.json + DISASTER_RESTORE_TICKETS
        auths = []
        base_ts = int(_time.time())
        for idx in range(9):
            with patch.object(hosted.time, "time", return_value=base_ts + idx * 10):
                c_i, h_i, b_i = self.request(
                    "/panel/api/login",
                    {"username": "admin", "password": "test-password-123", "remember": True},
                    **{"X-Real-IP": f"198.51.100.{40 + idx}"},
                )
            self.assertEqual(c_i, 200)
            a_i = {"Cookie": h_i["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_i)["data"]["csrf"]}
            auths.append(a_i)
            if idx == 0:
                hosted.DISASTER_RESTORE_TICKETS[a_i["X-CSRF-Token"]] = {"ticket": "t0", "expires": base_ts + 999}
        self.assertNotIn(auths[0]["X-CSRF-Token"], hosted.DISASTER_RESTORE_TICKETS)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auths[0])[0], 401)
        self.assertEqual(self.request("/panel/api/session", **auths[-1])[0], 200)
        self.assertEqual(len(json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"]), 8)

        # 9) Password change wipes ALL remembered sessions from memory & disk
        c_pw_ok, _, _ = self.request(
            "/panel/api/password",
            {"old_password": "test-password-123", "new_password": "ChangedPass456"},
            **auths[-1],
        )
        self.assertEqual(c_pw_ok, 200)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auths[-1])[0], 401)
        self.assertEqual(self.request("/panel/api/session", **auths[1])[0], 401)
        self.assertEqual(json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"], [])

        # 10) Fail-safe degradation on corrupt JSON / malformed schema / directory / symlink sessions.json
        c_ok, h_ok, b_ok = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "ChangedPass456", "remember": True},
        )
        self.assertEqual(c_ok, 200)
        auth_ok = {"Cookie": h_ok["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_ok)["data"]["csrf"]}

        # Corrupt JSON
        sessions_file.write_text("{corrupt json", encoding="utf-8")
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_ok)[0], 401)

        # Malformed schema / invalid record
        sessions_file.write_text(json.dumps({"schema": 1, "sessions": [{"token_hash": "bad", "remembered": True}]}), encoding="utf-8")
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_ok)[0], 401)

        # Symlink sessions.json
        sessions_file.unlink()
        outside = self.root / "outside-sessions.json"
        outside.write_text(json.dumps({"schema": 1, "sessions": []}), encoding="utf-8")
        sessions_file.symlink_to(outside)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_ok)[0], 401)
        self.assertFalse(session_store.save_remembered_sessions(self.root, hosted.SESSIONS))
        sessions_file.unlink()

        # Directory sessions.json
        sessions_file.mkdir()
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth_ok)[0], 401)
        self.assertFalse(session_store.save_remembered_sessions(self.root, hosted.SESSIONS))
        sessions_file.rmdir()

    def test_remember_device_write_failure_no_resurrection_and_safe_cleanup(self):
        import time as _time
        import session_store

        sessions_file = self.root / "sessions.json"

        # 1) Logout write failure with safe unlink fallback: removes stale sessions.json, no resurrection in-process or after restart
        c1, h1, b1 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
        )
        self.assertEqual(c1, 200)
        auth1 = {"Cookie": h1["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b1)["data"]["csrf"]}
        self.assertTrue(sessions_file.is_file())
        with patch.object(session_store, "save_remembered_sessions", return_value=False):
            c_out, _, _ = self.request("/panel/api/logout", {}, **auth1)
        self.assertEqual(c_out, 200)
        self.assertFalse(sessions_file.exists())
        self.assertEqual(self.request("/panel/api/session", **auth1)[0], 401)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth1)[0], 401)

        # 2) Logout when BOTH write AND unlink fail: returns 500, does NOT re-hydrate stale file in-process when SESSIONS is empty
        c2, h2, b2 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
        )
        self.assertEqual(c2, 200)
        auth2 = {"Cookie": h2["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b2)["data"]["csrf"]}
        with patch.object(session_store, "save_remembered_sessions", return_value=False), \
                patch.object(session_store, "clear_remembered_sessions_file", return_value=False):
            c_out_fail, h_out_fail, _ = self.request("/panel/api/logout", {}, **auth2)
        self.assertEqual(c_out_fail, 500)
        self.assertIn("Max-Age=0", h_out_fail.get("Set-Cookie", ""))
        self.assertEqual(hosted.SESSIONS, {})
        # Crucial P0-1 regression check: even though sessions.json is still on disk and SESSIONS is empty, must NOT re-hydrate!
        self.assertTrue(sessions_file.is_file())
        self.assertEqual(self.request("/panel/api/session", **auth2)[0], 401)

        # 3) Password change write failure with safe unlink fallback -> unlinks sessions.json & no resurrection
        c3, h3, b3 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "test-password-123", "remember": True},
        )
        self.assertEqual(c3, 200)
        auth3 = {"Cookie": h3["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b3)["data"]["csrf"]}
        with patch.object(session_store, "save_remembered_sessions", return_value=False):
            c_pw1, _, _ = self.request(
                "/panel/api/password",
                {"old_password": "test-password-123", "new_password": "NewPassStep1"},
                **auth3,
            )
        self.assertEqual(c_pw1, 200)
        self.assertFalse(sessions_file.exists())
        self.assertEqual(self.request("/panel/api/session", **auth3)[0], 401)
        hosted.reset_sessions_cache()
        self.assertEqual(self.request("/panel/api/session", **auth3)[0], 401)

        # 4) Password change when BOTH write AND unlink fail -> returns 500 + audit ok=False + NO in-process resurrection
        c4, h4, b4 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "NewPassStep1", "remember": True},
        )
        self.assertEqual(c4, 200)
        auth4 = {"Cookie": h4["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b4)["data"]["csrf"]}
        with patch.object(session_store, "save_remembered_sessions", return_value=False), \
                patch.object(session_store, "clear_remembered_sessions_file", return_value=False):
            c_pw2, h_pw2, b_pw2 = self.request(
                "/panel/api/password",
                {"old_password": "NewPassStep1", "new_password": "NewPassStep2"},
                **auth4,
            )
        self.assertEqual(c_pw2, 500)
        self.assertIn("Max-Age=0", h_pw2.get("Set-Cookie", ""))
        self.assertIn("持久化会话文件清理失败", json.loads(b_pw2)["error"])
        self.assertTrue(sessions_file.is_file())
        self.assertEqual(self.request("/panel/api/session", **auth4)[0], 401)
        events = app.audit_log.query_events(self.root, limit=5, event_prefix="password")
        self.assertFalse(events[0]["ok"])

        # 5) P2-3: last_seen flush failure must NOT advance last_persisted_seen so next request retries
        c5, h5, b5 = self.request(
            "/panel/api/login",
            {"username": "admin", "password": "NewPassStep2", "remember": True},
        )
        self.assertEqual(c5, 200)
        auth5 = {"Cookie": h5["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b5)["data"]["csrf"]}
        raw_t5 = auth5["Cookie"].split("=", 1)[1]
        k5 = hashlib.sha256(raw_t5.encode("utf-8")).hexdigest()
        init_persisted = hosted.SESSIONS[k5]["last_persisted_seen"]
        t_later = init_persisted + 950
        with patch.object(hosted.time, "time", return_value=t_later), \
                patch.object(session_store, "save_remembered_sessions", return_value=False):
            self.assertEqual(self.request("/panel/api/session", **auth5)[0], 200)
        self.assertEqual(hosted.SESSIONS[k5]["last_persisted_seen"], init_persisted)
        with patch.object(hosted.time, "time", return_value=t_later + 5):
            self.assertEqual(self.request("/panel/api/session", **auth5)[0], 200)
        self.assertEqual(hosted.SESSIONS[k5]["last_persisted_seen"], t_later + 5)
        self.assertEqual(json.loads(sessions_file.read_text(encoding="utf-8"))["sessions"][0]["last_seen"], t_later + 5)

    # ---------- Item 81: Passkey / WebAuthn real-crypto & adversarial tests ----------

    @classmethod
    def _cbor_encode(cls, val) -> bytes:
        import struct
        if val is None:
            return b"\xf6"
        if isinstance(val, bool):
            return b"\xf5" if val else b"\xf4"
        if isinstance(val, int):
            if val >= 0:
                major, n = 0, val
            else:
                major, n = 1, -1 - val
            if n < 24:
                return bytes([(major << 5) | n])
            if n < 256:
                return bytes([(major << 5) | 24, n])
            if n < 65536:
                return bytes([(major << 5) | 25]) + struct.pack(">H", n)
            if n < (1 << 32):
                return bytes([(major << 5) | 26]) + struct.pack(">I", n)
            return bytes([(major << 5) | 27]) + struct.pack(">Q", n)
        if isinstance(val, bytes):
            n = len(val)
            hdr = cls._cbor_encode(n)
            return bytes([0x40 | (hdr[0] & 0x1F)]) + hdr[1:] + val
        if isinstance(val, str):
            raw = val.encode("utf-8")
            hdr = cls._cbor_encode(len(raw))
            return bytes([0x60 | (hdr[0] & 0x1F)]) + hdr[1:] + raw
        if isinstance(val, list):
            hdr = cls._cbor_encode(len(val))
            return bytes([0x80 | (hdr[0] & 0x1F)]) + hdr[1:] + b"".join(cls._cbor_encode(x) for x in val)
        if isinstance(val, dict):
            hdr = cls._cbor_encode(len(val))
            out = bytearray(bytes([0xA0 | (hdr[0] & 0x1F)]) + hdr[1:])
            for k, v in val.items():
                out.extend(cls._cbor_encode(k))
                out.extend(cls._cbor_encode(v))
            return bytes(out)
        raise TypeError(f"Unsupported CBOR type: {type(val)}")

    @staticmethod
    def _der_read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
        tag = data[offset]
        offset += 1
        first = data[offset]
        offset += 1
        if first < 0x80:
            length = first
        else:
            nbytes = first & 0x7F
            length = int.from_bytes(data[offset:offset + nbytes], "big")
            offset += nbytes
        return tag, data[offset:offset + length], offset + length

    @classmethod
    def _generate_openssl_keypair(cls, alg: str, work_dir: Path, prefix: str) -> tuple[Path, dict]:
        import subprocess
        priv = work_dir / f"{prefix}.priv.pem"
        pub_der_path = work_dir / f"{prefix}.pub.der"
        if alg == "ES256":
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der_path)], check=True, capture_output=True)
            spki = pub_der_path.read_bytes()
            _, seq_body, _ = cls._der_read_tlv(spki, 0)
            _, _, after_alg = cls._der_read_tlv(seq_body, 0)
            _, bit_str, _ = cls._der_read_tlv(seq_body, after_alg)
            point = bit_str[1:]  # skip unused-bits 0x00
            assert len(point) == 65 and point[0] == 0x04
            cose = {1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]}
            return priv, cose
        if alg == "RS256":
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der_path)], check=True, capture_output=True)
            spki = pub_der_path.read_bytes()
            _, seq_body, _ = cls._der_read_tlv(spki, 0)
            _, _, after_alg = cls._der_read_tlv(seq_body, 0)
            _, bit_str, _ = cls._der_read_tlv(seq_body, after_alg)
            rsa_der = bit_str[1:]
            _, rsa_body, _ = cls._der_read_tlv(rsa_der, 0)
            _, n_raw, pos = cls._der_read_tlv(rsa_body, 0)
            _, e_raw, _ = cls._der_read_tlv(rsa_body, pos)
            cose = {1: 3, 3: -257, -1: n_raw.lstrip(b"\x00"), -2: e_raw.lstrip(b"\x00")}
            return priv, cose
        raise ValueError(alg)

    @classmethod
    def _build_attestation_credential(
        cls,
        *,
        cred_id: bytes,
        cose_key: dict,
        challenge: str,
        rp_id: str,
        origin: str,
        flags: int = 0x45,  # UP | UV | AT
        sign_count: int = 1,
        cross_origin: bool | None = False,
        trailing_bytes: bytes = b"",
    ) -> dict:
        import struct
        import webauthn_auth
        client_obj = {"type": "webauthn.create", "challenge": challenge, "origin": origin}
        if cross_origin is not None:
            client_obj["crossOrigin"] = cross_origin
        client_bytes = json.dumps(client_obj, separators=(",", ":")).encode("utf-8")
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        aaguid = b"\x00" * 16
        auth_data = (
            rp_hash
            + bytes([flags])
            + struct.pack(">I", sign_count)
            + aaguid
            + struct.pack(">H", len(cred_id))
            + cred_id
            + cls._cbor_encode(cose_key)
            + trailing_bytes
        )
        att_obj = cls._cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
        cid_b64 = webauthn_auth.b64url_encode(cred_id)
        return {
            "id": cid_b64,
            "rawId": cid_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": webauthn_auth.b64url_encode(client_bytes),
                "attestationObject": webauthn_auth.b64url_encode(att_obj),
                "transports": ["internal"],
            },
        }

    @classmethod
    def _build_assertion_credential(
        cls,
        *,
        priv_pem: Path,
        cred_id: bytes,
        challenge: str,
        rp_id: str,
        origin: str,
        flags: int = 0x05,  # UP | UV
        sign_count: int = 2,
        cross_origin: bool | None = False,
        tamper_sig: bool = False,
        auth_rp_id: str | None = None,
        extra_auth_data: bytes = b"",
    ) -> dict:
        import struct
        import subprocess
        import webauthn_auth
        client_obj = {"type": "webauthn.get", "challenge": challenge, "origin": origin}
        if cross_origin is not None:
            client_obj["crossOrigin"] = cross_origin
        client_bytes = json.dumps(client_obj, separators=(",", ":")).encode("utf-8")
        rp_hash = hashlib.sha256((auth_rp_id or rp_id).encode("utf-8")).digest()
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count) + extra_auth_data
        signed_data = auth_data + hashlib.sha256(client_bytes).digest()
        with tempfile.TemporaryDirectory() as td:
            msg_p = Path(td) / "msg.bin"
            sig_p = Path(td) / "sig.bin"
            msg_p.write_bytes(signed_data)
            subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(priv_pem), "-out", str(sig_p), str(msg_p)], check=True, capture_output=True)
            sig_bytes = bytearray(sig_p.read_bytes())
        if tamper_sig:
            sig_bytes[-1] ^= 0xFF
        cid_b64 = webauthn_auth.b64url_encode(cred_id)
        return {
            "id": cid_b64,
            "rawId": cid_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": webauthn_auth.b64url_encode(client_bytes),
                "authenticatorData": webauthn_auth.b64url_encode(auth_data),
                "signature": webauthn_auth.b64url_encode(bytes(sig_bytes)),
            },
        }

    def test_webauthn_cbor_spki_rp_origin_and_storage_security_unit(self):
        import webauthn_auth

        # 1) Minimal RFC 8949 CBOR valid round-trip & strict DoS / malformed guards
        sample = {"a": 1, "b": -7, "c": b"\x01\x02", "d": [True, False, None, "ok"]}
        self.assertEqual(webauthn_auth.decode_cbor(self._cbor_encode(sample)), sample)
        # Trailing garbage rejected
        with self.assertRaises(webauthn_auth.PasskeyVerificationError):
            webauthn_auth.decode_cbor(self._cbor_encode(sample) + b"\x00")
        # Oversized > 16 KiB rejected
        with self.assertRaises(webauthn_auth.PasskeyVerificationError):
            webauthn_auth.decode_cbor(b"\x00" * (webauthn_auth.MAX_CBOR_BYTES + 1))
        # Depth > 8 rejected
        deep = b"\x81" * 9 + b"\x00"
        with self.assertRaises(webauthn_auth.PasskeyVerificationError):
            webauthn_auth.decode_cbor(deep)
        # > 64 container items rejected
        with self.assertRaises(webauthn_auth.PasskeyVerificationError):
            webauthn_auth.decode_cbor(self._cbor_encode(list(range(65))))
        # Indefinite-length map/array/bytes rejected
        for indef in (b"\xbf\xff", b"\x9f\xff", b"\x5f\xff"):
            with self.assertRaises(webauthn_auth.PasskeyVerificationError):
                webauthn_auth.decode_cbor(indef)
        # Duplicate keys in CBOR map rejected
        dup_map = b"\xa2\x01\x02\x01\x03"  # {1: 2, 1: 3}
        with self.assertRaises(webauthn_auth.PasskeyVerificationError):
            webauthn_auth.decode_cbor(dup_map)

        # 2) COSE key validation: reject off-curve P-256 point, <2048-bit RSA, even e, unsupported alg
        with tempfile.TemporaryDirectory() as key_dir:
            _, ec_cose = self._generate_openssl_keypair("ES256", Path(key_dir), "ec")
            alg_name, cose_alg, pem = webauthn_auth.cose_key_to_spki_pem(ec_cose)
            self.assertEqual((alg_name, cose_alg), ("ES256", -7))
            self.assertIn("-----BEGIN PUBLIC KEY-----", pem)
            bad_ec = dict(ec_cose)
            bad_y = bytearray(ec_cose[-3])
            bad_y[-1] ^= 0x01
            bad_ec[-3] = bytes(bad_y)
            with self.assertRaises(webauthn_auth.PasskeyVerificationError):
                webauthn_auth.cose_key_to_spki_pem(bad_ec)

            # < 2048-bit RSA rejected
            small_n = ((1 << 1023) | 1).to_bytes(128, "big")
            with self.assertRaises(webauthn_auth.PasskeyVerificationError):
                webauthn_auth.cose_key_to_spki_pem({1: 3, 3: -257, -1: small_n, -2: (65537).to_bytes(3, "big")})
            # Even exponent rejected
            big_n = ((1 << 2047) | 1).to_bytes(256, "big")
            with self.assertRaises(webauthn_auth.PasskeyVerificationError):
                webauthn_auth.cose_key_to_spki_pem({1: 3, 3: -257, -1: big_n, -2: b"\x04"})
            # Unsupported EdDSA (-8) rejected
            with self.assertRaises(webauthn_auth.PasskeyVerificationError):
                webauthn_auth.cose_key_to_spki_pem({1: 1, 3: -8, -1: 6, -2: b"\x01" * 32})

        # 3) Server-side RP ID / Origin derivation (incl. P1-3 numeric TLD / inet_aton / >253B / punycode)
        self.assertEqual(webauthn_auth.derive_rp_and_origin("example.com", "https"), ("example.com", "https://example.com"))
        self.assertEqual(webauthn_auth.derive_rp_and_origin("localhost:18080", ""), ("localhost", "http://localhost:18080"))
        self.assertEqual(
            webauthn_auth.derive_rp_and_origin("sub.xn--fiqs8s.xn--fiq228c5hs", "https"),
            ("sub.xn--fiqs8s.xn--fiq228c5hs", "https://sub.xn--fiqs8s.xn--fiq228c5hs"),
        )
        overlong_domain = ("a" * 62 + ".") * 4 + "example.com"  # 263 chars (> 253)
        overlong_256 = ("a" * 61 + ".") * 4 + "abcd.com"  # 256 chars (> 253)
        for bad_host, bad_proto in (
            ("127.0.0.1:8080", "http"),
            ("127.1", "https"),
            ("192.168.1", "https"),
            ("example.123", "https"),
            (overlong_domain, "https"),
            (overlong_256, "https"),
            ("198.51.100.1", "https"),
            ("[::1]:8080", "http"),
            ("example.com", "http"),
            ("example.com\r\nX: y", "https"),
            ("", "https"),
        ):
            with self.assertRaises(ValueError, msg=(bad_host, bad_proto)):
                webauthn_auth.derive_rp_and_origin(bad_host, bad_proto)

        # 4) Fail-closed passkeys.json & session_store schema boolean trap (P2-1)
        import session_store
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            self.assertEqual(webauthn_auth.list_passkeys(d), [])
            pf = d / "passkeys.json"
            # P2-1: schema: true must be rejected (bool is subclass of int in Python)
            pf.write_text('{"schema": true, "credentials": []}', encoding="utf-8")
            with self.assertRaises(webauthn_auth.PasskeyConfigError):
                webauthn_auth.list_passkeys(d)
            sf = d / "sessions.json"
            sf.write_text('{"schema": true, "sessions": []}', encoding="utf-8")
            self.assertEqual(session_store.load_remembered_sessions(d), {})
            sf.unlink()
            # Non-finite JSON constant (NaN) rejected
            pf.write_text('{"schema": 1, "credentials": [{"sign_count": NaN}]}', encoding="utf-8")
            with self.assertRaises(webauthn_auth.PasskeyConfigError):
                webauthn_auth.list_passkeys(d)
            # Oversized > 256 KiB rejected
            pf.write_text(" " * (webauthn_auth.MAX_PASSKEYS_FILE_BYTES + 10), encoding="utf-8")
            with self.assertRaises(webauthn_auth.PasskeyConfigError):
                webauthn_auth.list_passkeys(d)
            # Directory instead of file rejected
            pf.unlink()
            pf.mkdir()
            with self.assertRaises(webauthn_auth.PasskeyConfigError):
                webauthn_auth.list_passkeys(d)
            pf.rmdir()
            # Symlink rejected
            target = d / "outside.json"
            target.write_text('{"schema": 1, "credentials": []}', encoding="utf-8")
            pf.symlink_to(target)
            with self.assertRaises(webauthn_auth.PasskeyConfigError):
                webauthn_auth.list_passkeys(d)

    def test_passkey_es256_rs256_full_lifecycle_remember_totp_bypass_and_persistence(self):
        import stat
        import time as _time
        import totp_auth

        # 1) Initially unavailable, zero leakage
        c0, _, b0 = self.request("/panel/api/passkeys/available")
        self.assertEqual(c0, 200)
        self.assertEqual(json.loads(b0), {"ok": True, "available": False})

        auth = self.login()

        # Enable TOTP 2FA so we also verify Passkey login bypasses 2FA while password login keeps TOTP fallback
        c_ts, _, b_ts = self.request("/panel/api/totp/setup", {"password": "test-password-123"}, **auth)
        self.assertEqual(c_ts, 200)
        totp_secret = json.loads(b_ts)["data"]["secret"]
        c_te, _, b_te = self.request(
            "/panel/api/totp/enable",
            {"password": "test-password-123", "code": totp_auth.totp_code(totp_secret, step=int(_time.time()) // 30)},
            **auth,
        )
        self.assertEqual(c_te, 200)
        recovery_codes = json.loads(b_te)["data"]["recovery_codes"]

        with tempfile.TemporaryDirectory() as key_dir:
            kd = Path(key_dir)
            es_priv, es_cose = self._generate_openssl_keypair("ES256", kd, "es256")
            rs_priv, rs_cose = self._generate_openssl_keypair("RS256", kd, "rs256")
            es_cid = b"es256-cred-0001-bytes"
            rs_cid = b"rs256-cred-0002-bytes"

            # Wrong current_password rejected
            c_bad_pw, _, _ = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "wrong-password", "name": "MacBook Touch ID"},
                **auth,
            )
            self.assertEqual(c_bad_pw, 400)

            # 2) Register ES256 passkey
            c_ro1, _, b_ro1 = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "test-password-123", "name": "MacBook Touch ID"},
                **auth,
            )
            self.assertEqual(c_ro1, 200, b_ro1)
            ro1 = json.loads(b_ro1)["data"]
            self.assertEqual(ro1["publicKey"]["rp"]["id"], "example.com")
            self.assertEqual(ro1["publicKey"]["authenticatorSelection"]["userVerification"], "required")
            att1 = self._build_attestation_credential(
                cred_id=es_cid,
                cose_key=es_cose,
                challenge=ro1["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=1,
            )
            c_rv1, _, b_rv1 = self.request(
                "/panel/api/passkeys/register/verify",
                {"challenge_id": ro1["challenge_id"], "credential": att1},
                **auth,
            )
            self.assertEqual(c_rv1, 200, b_rv1)
            rv1 = json.loads(b_rv1)["data"]
            self.assertEqual(rv1["passkey"]["alg"], "ES256")
            self.assertEqual(rv1["passkey"]["name"], "MacBook Touch ID")
            self.assertNotIn("public_key_pem", rv1["passkey"])

            # passkeys.json mode 0o600
            pk_file = self.root / "passkeys.json"
            self.assertTrue(pk_file.is_file())
            self.assertEqual(stat.S_IMODE(pk_file.stat().st_mode), 0o600)

            # Duplicate credential_id rejected
            c_ro_dup, _, b_ro_dup = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "test-password-123", "name": "Dup Key"},
                **auth,
            )
            self.assertEqual(c_ro_dup, 200)
            ro_dup = json.loads(b_ro_dup)["data"]
            self.assertEqual(len(ro_dup["publicKey"]["excludeCredentials"]), 1)
            att_dup = self._build_attestation_credential(
                cred_id=es_cid,
                cose_key=es_cose,
                challenge=ro_dup["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=1,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": ro_dup["challenge_id"], "credential": att_dup}, **auth)[0],
                400,
            )

            # 3) Register RS256 passkey (sign_count=0 to test Apple iCloud Keychain 0 -> 0 compatibility)
            c_ro2, _, b_ro2 = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "test-password-123", "name": "iPhone Face ID"},
                **auth,
            )
            self.assertEqual(c_ro2, 200)
            ro2 = json.loads(b_ro2)["data"]
            att2 = self._build_attestation_credential(
                cred_id=rs_cid,
                cose_key=rs_cose,
                challenge=ro2["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=0,
            )
            c_rv2, _, b_rv2 = self.request(
                "/panel/api/passkeys/register/verify",
                {"challenge_id": ro2["challenge_id"], "credential": att2},
                **auth,
            )
            self.assertEqual(c_rv2, 200, b_rv2)
            self.assertEqual(json.loads(b_rv2)["data"]["passkey"]["alg"], "RS256")

            # Available now returns True with zero metadata leakage
            c_av, _, b_av = self.request("/panel/api/passkeys/available")
            self.assertEqual(c_av, 200)
            self.assertEqual(json.loads(b_av), {"ok": True, "available": True})

            # 4) Passkey login (ES256, signCount 1 -> 2, remember=True -> 30d persistent + restart + bypass TOTP)
            c_lo1, _, b_lo1 = self.request("/panel/api/passkeys/login/options", {})
            self.assertEqual(c_lo1, 200)
            lo1 = json.loads(b_lo1)["data"]
            self.assertEqual(lo1["publicKey"]["allowCredentials"], [])
            self.assertEqual(lo1["publicKey"]["userVerification"], "required")

            # Non-boolean remember value rejected with 400 without consuming good flow? (separate challenge)
            c_bad_rem, _, _ = self.request(
                "/panel/api/passkeys/login/verify",
                {"challenge_id": "x", "credential": {}, "remember": "yes"},
            )
            self.assertEqual(c_bad_rem, 400)

            asr1 = self._build_assertion_credential(
                priv_pem=es_priv,
                cred_id=es_cid,
                challenge=lo1["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=2,
            )
            c_lv1, h_lv1, b_lv1 = self.request(
                "/panel/api/passkeys/login/verify",
                {"challenge_id": lo1["challenge_id"], "credential": asr1, "remember": True},
                **{"X-Real-IP": "198.51.100.51", "User-Agent": "Mozilla/5.0 (Macintosh) Safari/605.1"},
            )
            self.assertEqual(c_lv1, 200, b_lv1)
            self.assertIn("Max-Age=2592000", h_lv1["Set-Cookie"])
            self.assertTrue(json.loads(b_lv1)["data"]["remembered"])
            auth_pk = {"Cookie": h_lv1["Set-Cookie"].split(";", 1)[0], "X-CSRF-Token": json.loads(b_lv1)["data"]["csrf"]}
            # Survives simulated process restart via sessions.json
            hosted.reset_sessions_cache()
            self.assertEqual(self.request("/panel/api/session", **auth_pk)[0], 200)

            # 5) Passkey login (RS256, signCount 0 -> 0 allowed for iCloud Keychain, remember=False -> 12h)
            c_lo2, _, b_lo2 = self.request("/panel/api/passkeys/login/options", {})
            self.assertEqual(c_lo2, 200)
            lo2 = json.loads(b_lo2)["data"]
            asr2 = self._build_assertion_credential(
                priv_pem=rs_priv,
                cred_id=rs_cid,
                challenge=lo2["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=0,
            )
            c_lv2, h_lv2, b_lv2 = self.request(
                "/panel/api/passkeys/login/verify",
                {"challenge_id": lo2["challenge_id"], "credential": asr2, "remember": False},
                **{"X-Real-IP": "198.51.100.52"},
            )
            self.assertEqual(c_lv2, 200, b_lv2)
            self.assertIn("Max-Age=43200", h_lv2["Set-Cookie"])

            # Verify GET /panel/api/passkeys updated last_used_at and excludes public_key_pem
            c_ls, _, b_ls = self.request("/panel/api/passkeys", **auth_pk)
            self.assertEqual(c_ls, 200)
            ls_rows = json.loads(b_ls)["data"]["passkeys"]
            self.assertEqual(len(ls_rows), 2)
            self.assertTrue(all(r["last_used_at"] is not None for r in ls_rows))
            self.assertNotIn("BEGIN PUBLIC KEY", b_ls.decode("utf-8"))

            # 6) Delete requires current_password; deleting all keeps password + TOTP fallback intact
            self.assertEqual(
                self.request("/panel/api/passkeys/delete", {"id": ls_rows[0]["id"], "current_password": "wrong"}, **auth_pk)[0],
                400,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/delete", {"id": "nonexistent-id", "current_password": "test-password-123"}, **auth_pk)[0],
                404,
            )
            for row in ls_rows:
                c_del, _, _ = self.request(
                    "/panel/api/passkeys/delete",
                    {"id": row["id"], "current_password": "test-password-123"},
                    **auth_pk,
                )
                self.assertEqual(c_del, 200)
            self.assertEqual(json.loads(self.request("/panel/api/passkeys/available")[2])["available"], False)

            # Password + TOTP fallback still works cleanly
            c_fb, _, _ = self.request(
                "/panel/api/login",
                {"username": "admin", "password": "test-password-123", "totp_code": recovery_codes[0]},
            )
            self.assertEqual(c_fb, 200)

            # Audit log recorded register, login_success, delete
            ev_names = [e["event"] for e in app.audit_log.query_events(self.root, limit=30, event_prefix="passkey")]
            self.assertIn("passkey_register", ev_names)
            self.assertIn("passkey_login_success", ev_names)
            self.assertIn("passkey_delete", ev_names)

    def test_passkey_rename_validation_auth_fail_closed_and_audit(self):
        """In-place passkey rename: auth/CSRF/Origin guards, name sanitization, key preservation, Fail-Closed 503, and audit."""
        import stat
        import webauthn_auth

        auth = self.login()
        with tempfile.TemporaryDirectory() as key_dir:
            kd = Path(key_dir)
            priv, cose = self._generate_openssl_keypair("ES256", kd, "ren")
            cid = b"ren-cred-0001"

            # Register one passkey
            c_ro, _, b_ro = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "test-password-123", "name": "MacBook Touch ID"},
                **{**auth, "X-Real-IP": "198.51.100.71"},
            )
            self.assertEqual(c_ro, 200, b_ro)
            ro = json.loads(b_ro)["data"]
            att = self._build_attestation_credential(
                cred_id=cid,
                cose_key=cose,
                challenge=ro["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=2,
            )
            c_rv, _, b_rv = self.request(
                "/panel/api/passkeys/register/verify",
                {"challenge_id": ro["challenge_id"], "credential": att},
                **{**auth, "X-Real-IP": "198.51.100.71"},
            )
            self.assertEqual(c_rv, 200, b_rv)
            created = json.loads(b_rv)["data"]["passkey"]
            cred_id = created["id"]
            before_disk = json.loads((self.root / "passkeys.json").read_text(encoding="utf-8"))["credentials"][0]

            # 1) Unauthenticated / missing CSRF / bad Origin rejected
            self.assertEqual(self.request("/panel/api/passkeys/rename", {"id": cred_id, "name": "New"})[0], 401)
            self.assertEqual(
                self.request("/panel/api/passkeys/rename", {"id": cred_id, "name": "New"}, Cookie=auth["Cookie"], **{"X-CSRF-Token": "bad"})[0],
                401,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/rename", {"id": cred_id, "name": "New"}, **{**auth, "Origin": "https://evil.example"})[0],
                403,
            )

            # 2) Input validation & 404
            self.assertEqual(self.request("/panel/api/passkeys/rename", {"id": "", "name": "Valid"}, **auth)[0], 400)
            self.assertEqual(self.request("/panel/api/passkeys/rename", {"id": "nonexistent-id", "name": "Valid"}, **auth)[0], 404)
            for bad_name in (None, "", "   ", "\x00\t\n", 123, "A" * 41):
                c_bad, _, _ = self.request("/panel/api/passkeys/rename", {"id": cred_id, "name": bad_name}, **auth)
                self.assertEqual(c_bad, 400, f"expected 400 for bad name {bad_name!r}")

            # 3) Valid rename with whitespace & control-char normalization
            c_ok, _, b_ok = self.request(
                "/panel/api/passkeys/rename",
                {"id": cred_id, "name": "  书房\tMacBook\x07  Pro  "},
                **{**auth, "X-Real-IP": "198.51.100.72"},
            )
            self.assertEqual(c_ok, 200, b_ok)
            self.assertNotIn("BEGIN PUBLIC KEY", b_ok.decode("utf-8"))
            ok_data = json.loads(b_ok)["data"]
            self.assertEqual(ok_data["passkey"]["name"], "书房 MacBook Pro")
            self.assertEqual(ok_data["passkeys"][0]["name"], "书房 MacBook Pro")

            # Disk persistence: mode 0o600 and all non-name fields preserved verbatim
            pk_file = self.root / "passkeys.json"
            self.assertEqual(stat.S_IMODE(pk_file.stat().st_mode), 0o600)
            after_disk = json.loads(pk_file.read_text(encoding="utf-8"))["credentials"][0]
            self.assertEqual(after_disk["name"], "书房 MacBook Pro")
            for k in ("id", "rp_id", "alg", "cose_alg", "public_key_pem", "sign_count", "aaguid", "transports", "created_at", "last_used_at"):
                self.assertEqual(after_disk[k], before_disk[k], f"field {k} altered on rename")

            # Audit log recorded passkey_rename with old -> new
            ren_events = [e for e in app.audit_log.query_events(self.root, limit=30, event_prefix="passkey") if e["event"] == "passkey_rename"]
            self.assertEqual(len(ren_events), 1)
            self.assertTrue(ren_events[0]["ok"])
            self.assertIn("MacBook Touch ID", ren_events[0]["detail"])
            self.assertIn("书房 MacBook Pro", ren_events[0]["detail"])

            # 4) No-op rename to identical name succeeds without duplicate audit noise
            c_noop, _, b_noop = self.request(
                "/panel/api/passkeys/rename",
                {"id": cred_id, "name": "书房 MacBook Pro"},
                **{**auth, "X-Real-IP": "198.51.100.72"},
            )
            self.assertEqual(c_noop, 200, b_noop)
            ren_events_after = [e for e in app.audit_log.query_events(self.root, limit=30, event_prefix="passkey") if e["event"] == "passkey_rename"]
            self.assertEqual(len(ren_events_after), 1)

            # 5) Renamed passkey still authenticates cleanly
            c_lo, _, b_lo = self.request("/panel/api/passkeys/login/options", {}, **{"X-Real-IP": "198.51.100.73"})
            self.assertEqual(c_lo, 200, b_lo)
            lo = json.loads(b_lo)["data"]
            asr = self._build_assertion_credential(
                cred_id=cid,
                priv_pem=priv,
                challenge=lo["publicKey"]["challenge"],
                rp_id="example.com",
                origin="https://example.com",
                sign_count=3,
            )
            c_lv, _, b_lv = self.request(
                "/panel/api/passkeys/login/verify",
                {"challenge_id": lo["challenge_id"], "credential": asr},
                **{"X-Real-IP": "198.51.100.73"},
            )
            self.assertEqual(c_lv, 200, b_lv)

            # 6) Corrupt passkeys.json -> Fail-Closed HTTP 503
            pk_file.write_text("{CORRUPT_PASSKEYS", encoding="utf-8")
            self.assertEqual(
                self.request("/panel/api/passkeys/rename", {"id": cred_id, "name": "Another"}, **auth)[0],
                503,
            )
            with self.assertRaises(webauthn_auth.PasskeyConfigError):
                webauthn_auth.rename_passkey(self.root, cred_id, "Another")

    def test_passkey_adversarial_attacks_fail_closed_and_rate_limit(self):
        auth1 = self.login()
        auth2 = self.login()
        with tempfile.TemporaryDirectory() as key_dir:
            kd = Path(key_dir)
            priv, cose = self._generate_openssl_keypair("ES256", kd, "adv")
            cid = b"adv-cred-0001"

            # 1) Registration attacks: missing UV (flags=0x41), trailing bytes without ED, cross-session hijack
            def new_reg_opt(hdrs):
                c, _, b = self.request(
                    "/panel/api/passkeys/register/options",
                    {"current_password": "test-password-123", "name": "AdvKey"},
                    **hdrs,
                )
                self.assertEqual(c, 200, b)
                return json.loads(b)["data"]

            # Missing UV bit rejected
            opt_no_uv = new_reg_opt(auth1)
            att_no_uv = self._build_attestation_credential(
                cred_id=cid, cose_key=cose, challenge=opt_no_uv["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", flags=0x41,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": opt_no_uv["challenge_id"], "credential": att_no_uv}, **{**auth1, "X-Real-IP": "198.51.100.61"})[0],
                400,
            )

            # Trailing bytes without ED flag rejected
            opt_trail = new_reg_opt(auth1)
            att_trail = self._build_attestation_credential(
                cred_id=cid, cose_key=cose, challenge=opt_trail["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", trailing_bytes=b"\x01\x02",
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": opt_trail["challenge_id"], "credential": att_trail}, **{**auth1, "X-Real-IP": "198.51.100.62"})[0],
                400,
            )

            # Cross-session registration challenge hijack rejected & immediately consumed
            opt_hijack = new_reg_opt(auth1)
            att_hijack = self._build_attestation_credential(
                cred_id=cid, cose_key=cose, challenge=opt_hijack["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", sign_count=5,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": opt_hijack["challenge_id"], "credential": att_hijack}, **{**auth2, "X-Real-IP": "198.51.100.63"})[0],
                400,
            )
            # Even original session cannot reuse consumed challenge
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": opt_hijack["challenge_id"], "credential": att_hijack}, **{**auth1, "X-Real-IP": "198.51.100.64"})[0],
                400,
            )

            # Cross-purpose: register challenge used on login/verify rejected & consumed
            opt_xpurp = new_reg_opt(auth1)
            self.assertEqual(
                self.request("/panel/api/passkeys/login/verify", {"challenge_id": opt_xpurp["challenge_id"], "credential": {}}, **{"X-Real-IP": "198.51.100.70"})[0],
                401,
            )
            self.assertNotIn(opt_xpurp["challenge_id"], hosted.PASSKEY_REGISTER_CHALLENGES)

            # Legitimate registration with sign_count=5
            opt_ok = new_reg_opt(auth1)
            att_ok = self._build_attestation_credential(
                cred_id=cid, cose_key=cose, challenge=opt_ok["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", sign_count=5,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": opt_ok["challenge_id"], "credential": att_ok}, **auth1)[0],
                200,
            )

            # 2) Assertion attacks (distinct source IPs so rate limiter doesn't mask individual checks)
            def new_login_opt(ip):
                c, _, b = self.request("/panel/api/passkeys/login/options", {}, **{"X-Real-IP": ip})
                self.assertEqual(c, 200, b)
                return json.loads(b)["data"]

            attack_cases = [
                ("tamper_sig", dict(tamper_sig=True, sign_count=6)),
                ("wrong_origin", dict(origin="https://evil.example", sign_count=6)),
                ("cross_origin", dict(cross_origin=True, sign_count=6)),
                ("wrong_rpid_hash", dict(auth_rp_id="other.example", sign_count=6)),
                ("missing_uv", dict(flags=0x01, sign_count=6)),
                ("sign_count_equal", dict(sign_count=5)),
                ("sign_count_rollback", dict(sign_count=4)),
            ]
            for idx, (label, kwargs) in enumerate(attack_cases):
                ip = f"198.51.100.{80 + idx}"
                lo = new_login_opt(ip)
                params = {
                    "priv_pem": priv,
                    "cred_id": cid,
                    "challenge": lo["publicKey"]["challenge"],
                    "rp_id": "example.com",
                    "origin": "https://example.com",
                }
                params.update(kwargs)
                asr = self._build_assertion_credential(**params)
                c_atk, _, b_atk = self.request(
                    "/panel/api/passkeys/login/verify",
                    {"challenge_id": lo["challenge_id"], "credential": asr},
                    **{"X-Real-IP": ip},
                )
                self.assertEqual(c_atk, 401, f"{label}: {b_atk}")

            # 3) Challenge replay after successful login strictly rejected
            lo_ok = new_login_opt("198.51.100.90")
            asr_ok = self._build_assertion_credential(
                priv_pem=priv, cred_id=cid, challenge=lo_ok["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", sign_count=6,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/login/verify", {"challenge_id": lo_ok["challenge_id"], "credential": asr_ok}, **{"X-Real-IP": "198.51.100.90"})[0],
                200,
            )
            # Replay same challenge_id -> 401
            self.assertEqual(
                self.request("/panel/api/passkeys/login/verify", {"challenge_id": lo_ok["challenge_id"], "credential": asr_ok}, **{"X-Real-IP": "198.51.100.90"})[0],
                401,
            )

            # 4) Cross-purpose: login challenge submitted to register/verify rejected & consumed
            lo_xp = new_login_opt("198.51.100.91")
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": lo_xp["challenge_id"], "credential": {}}, **{**auth1, "X-Real-IP": "198.51.100.92"})[0],
                400,
            )
            self.assertNotIn(lo_xp["challenge_id"], hosted.PASSKEY_LOGIN_CHALLENGES)

            # 5) Public passkey login IP rate limit: 5 failures -> 6th returns 429
            rl_ip = "198.51.100.95"
            for _ in range(5):
                self.assertEqual(
                    self.request("/panel/api/passkeys/login/verify", {"challenge_id": "invalid", "credential": {}}, **{"X-Real-IP": rl_ip})[0],
                    401,
                )
            self.assertEqual(
                self.request("/panel/api/passkeys/login/verify", {"challenge_id": "invalid", "credential": {}}, **{"X-Real-IP": rl_ip})[0],
                429,
            )

            # 6) Sensitive op password rate limit on register/options
            sens_ip = "198.51.100.96"
            for _ in range(5):
                self.assertEqual(
                    self.request("/panel/api/passkeys/register/options", {"current_password": "wrong"}, **{**auth1, "X-Real-IP": sens_ip})[0],
                    400,
                )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/options", {"current_password": "test-password-123"}, **{**auth1, "X-Real-IP": sens_ip})[0],
                429,
            )

            # 7) Fail-Closed on corrupt / symlinked passkeys.json -> HTTP 503 on passkey APIs, password login still works!
            pk_file = self.root / "passkeys.json"
            pk_file.write_text("{CORRUPT_PASSKEYS", encoding="utf-8")
            self.assertEqual(self.request("/panel/api/passkeys/available")[0], 503)
            self.assertEqual(self.request("/panel/api/passkeys", **auth1)[0], 503)
            self.assertEqual(self.request("/panel/api/passkeys/login/options", {}, **{"X-Real-IP": "198.51.100.97"})[0], 503)
            # Password login fallback remains 200!
            self.assertEqual(
                self.request("/panel/api/login", {"username": "admin", "password": "test-password-123"}, **{"X-Real-IP": "198.51.100.98"})[0],
                200,
            )
            pk_file.unlink()
            outside = self.root / "outside-pk.json"
            outside.write_text('{"schema": 1, "credentials": []}', encoding="utf-8")
            pk_file.symlink_to(outside)
            self.assertEqual(self.request("/panel/api/passkeys/available")[0], 503)
            self.assertEqual(self.request("/panel/api/passkeys", **auth1)[0], 503)
            pk_file.unlink()

    def test_passkey_audit_remediation_p1_p2_guards(self):
        """Regression tests for blind-review P1-1..P1-3 and P2-1..P2-4 security hardenings."""
        import subprocess
        import webauthn_auth

        auth = self.login()
        with tempfile.TemporaryDirectory() as key_dir:
            kd = Path(key_dir)
            priv, cose = self._generate_openssl_keypair("ES256", kd, "rem")
            cid1 = b"rem-cred-0001"
            cid2 = b"rem-cred-0002"

            # Register first key so login/options is active
            c_r0, _, b_r0 = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "test-password-123", "name": "KeyOne"},
                **{**auth, "X-Real-IP": "198.51.100.101"},
            )
            self.assertEqual(c_r0, 200, b_r0)
            r0 = json.loads(b_r0)["data"]
            att0 = self._build_attestation_credential(
                cred_id=cid1, cose_key=cose, challenge=r0["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", sign_count=1,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": r0["challenge_id"], "credential": att0}, **{**auth, "X-Real-IP": "198.51.100.101"})[0],
                200,
            )

            # P1-1: Issuing >64 unauthenticated login challenges must NEVER evict an active register challenge
            c_reg, _, b_reg = self.request(
                "/panel/api/passkeys/register/options",
                {"current_password": "test-password-123", "name": "KeyTwo"},
                **{**auth, "X-Real-IP": "198.51.100.102"},
            )
            self.assertEqual(c_reg, 200, b_reg)
            reg_data = json.loads(b_reg)["data"]
            with hosted.AUTH_LOCK:
                for i in range(70):
                    hosted._issue_passkey_challenge_locked(
                        purpose="login",
                        rp_id="example.com",
                        origin="https://example.com",
                        now=hosted.time.time() + i * 0.001,
                    )
                self.assertEqual(len(hosted.PASSKEY_LOGIN_CHALLENGES), hosted.PASSKEY_LOGIN_CHALLENGE_MAX)
                self.assertIn(reg_data["challenge_id"], hosted.PASSKEY_REGISTER_CHALLENGES)
            att2 = self._build_attestation_credential(
                cred_id=cid2, cose_key=cose, challenge=reg_data["publicKey"]["challenge"],
                rp_id="example.com", origin="https://example.com", sign_count=1,
            )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": reg_data["challenge_id"], "credential": att2}, **{**auth, "X-Real-IP": "198.51.100.102"})[0],
                200,
            )

            # P1-2: Repeated invalid POST /panel/api/passkeys/register/verify triggers HTTP 429 rate limit
            rv_rl_ip = "198.51.100.103"
            for _ in range(5):
                self.assertEqual(
                    self.request("/panel/api/passkeys/register/verify", {"challenge_id": "bogus", "credential": {}}, **{**auth, "X-Real-IP": rv_rl_ip})[0],
                    400,
                )
            self.assertEqual(
                self.request("/panel/api/passkeys/register/verify", {"challenge_id": "bogus", "credential": {}}, **{**auth, "X-Real-IP": rv_rl_ip})[0],
                429,
            )

            # P2-3: Assertion authData checks (AT=1 rejected, ED=0 trailing rejected, ED=1 valid CBOR map accepted, ED=1 malformed rejected)
            def run_assert_case(ip, flags, extra_bytes, sc):
                c_lo, _, b_lo = self.request("/panel/api/passkeys/login/options", {}, **{"X-Real-IP": ip})
                self.assertEqual(c_lo, 200, b_lo)
                lo = json.loads(b_lo)["data"]
                asr = self._build_assertion_credential(
                    priv_pem=priv,
                    cred_id=cid1,
                    challenge=lo["publicKey"]["challenge"],
                    rp_id="example.com",
                    origin="https://example.com",
                    flags=flags,
                    sign_count=sc,
                    extra_auth_data=extra_bytes,
                )
                return self.request("/panel/api/passkeys/login/verify", {"challenge_id": lo["challenge_id"], "credential": asr}, **{"X-Real-IP": ip})[0]

            # AT flag (0x40) set on assertion -> rejected
            self.assertEqual(run_assert_case("198.51.100.110", 0x45, b"", 2), 401)
            # ED=0 with trailing bytes -> rejected
            self.assertEqual(run_assert_case("198.51.100.111", 0x05, b"\x01\x02", 2), 401)
            # ED=1 without extension payload -> rejected
            self.assertEqual(run_assert_case("198.51.100.112", 0x85, b"", 2), 401)
            # ED=1 with trailing bytes after CBOR map -> rejected
            valid_ext = self._cbor_encode({"credProps": {"rk": True}})
            self.assertEqual(run_assert_case("198.51.100.113", 0x85, valid_ext + b"\x00", 2), 401)
            # ED=1 with valid CBOR extension map -> accepted
            self.assertEqual(run_assert_case("198.51.100.114", 0x85, valid_ext, 2), 200)

            # P2-4: verify_signature_openssl requires BOTH returncode == 0 AND b"Verified OK" in stdout
            _, _, pem = webauthn_auth.cose_key_to_spki_pem(cose)
            fake_empty_ok = subprocess.CompletedProcess(["openssl"], 0, stdout=b"", stderr=b"")
            with patch.object(webauthn_auth.subprocess, "run", return_value=fake_empty_ok):
                self.assertFalse(webauthn_auth.verify_signature_openssl(pem, b"msg", b"\x30\x06\x02\x01\x01\x02\x01\x01"))
            fake_verified_ok = subprocess.CompletedProcess(["openssl"], 0, stdout=b"Verified OK\n", stderr=b"")
            with patch.object(webauthn_auth.subprocess, "run", return_value=fake_verified_ok):
                self.assertTrue(webauthn_auth.verify_signature_openssl(pem, b"msg", b"\x30\x06\x02\x01\x01\x02\x01\x01"))

            # P2-2: Concurrent session revocation during off-lock scrypt check blocks register/options & delete with 401
            orig_verify_pw = hosted.verify_password
            auth_race1 = self.login()
            before_reg_cnt = len(hosted.PASSKEY_REGISTER_CHALLENGES)

            def verify_and_revoke_all(pw, rec):
                ok = orig_verify_pw(pw, rec)
                with hosted.AUTH_LOCK:
                    hosted.SESSIONS.clear()
                return ok

            with patch.object(hosted, "verify_password", side_effect=verify_and_revoke_all):
                c_ro_race, _, _ = self.request(
                    "/panel/api/passkeys/register/options",
                    {"current_password": "test-password-123", "name": "RaceKey"},
                    **{**auth_race1, "X-Real-IP": "198.51.100.120"},
                )
            self.assertEqual(c_ro_race, 401)
            self.assertEqual(len(hosted.PASSKEY_REGISTER_CHALLENGES), before_reg_cnt)

            auth_race2 = self.login()
            cid1_b64 = webauthn_auth.b64url_encode(cid1)
            with patch.object(hosted, "verify_password", side_effect=verify_and_revoke_all):
                c_del_race, _, _ = self.request(
                    "/panel/api/passkeys/delete",
                    {"id": cid1_b64, "current_password": "test-password-123"},
                    **{**auth_race2, "X-Real-IP": "198.51.100.121"},
                )
            self.assertEqual(c_del_race, 401)
            # Credential must NOT have been deleted
            remaining_ids = [item["id"] for item in webauthn_auth.list_passkeys(self.root)]
            self.assertIn(cid1_b64, remaining_ids)


if __name__ == "__main__":
    unittest.main()
