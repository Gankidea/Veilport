import datetime as dt
import errno
import io
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe


class DiagnoseTests(unittest.TestCase):
    def setUp(self):
        self._p1 = patch.object(probe, "TARGET_IP", "192.0.2.10")
        self._p2 = patch.object(probe, "TARGET_IPV6", "2001:db8::10")
        self._p1.start()
        self._p2.start()
        self.addCleanup(self._p1.stop)
        self.addCleanup(self._p2.stop)

    def test_all_healthy(self):
        diag = probe.diagnose(
            {"ok": True},
            {"ok": True, "tls_ok": True, "cert_days_left": 70, "cert_renew_warning": False},
            {"ok": True},
            {"ok": True, "direct_ip_ok": True, "domain_ok": True},
        )
        self.assertEqual(diag["code"], "all_healthy")
        self.assertEqual(diag["warnings"], [])

    def test_dns_mismatch(self):
        diag = probe.diagnose(
            {"ok": False},
            {"ok": True, "tls_ok": True, "cert_days_left": 70, "cert_renew_warning": False},
            {"ok": True},
            None,
        )
        self.assertEqual(diag["code"], "dns_mismatch")

    def test_web_backend_down(self):
        diag = probe.diagnose(
            {"ok": True},
            {"ok": False, "tls_ok": True, "cert_days_left": 70, "cert_renew_warning": False},
            {"ok": True},
            {"ok": True, "direct_ip_ok": True, "domain_ok": True},
        )
        self.assertEqual(diag["code"], "web_backend_down")

    def test_nginx_443_down(self):
        diag = probe.diagnose(
            {"ok": True},
            {"ok": False, "tls_ok": False},
            {"ok": True},
            {"ok": False, "direct_ip_ok": False, "domain_ok": False},
        )
        self.assertEqual(diag["code"], "nginx_443_down")

    def test_xray_down(self):
        diag = probe.diagnose(
            {"ok": True},
            {"ok": True, "tls_ok": True, "cert_days_left": 70, "cert_renew_warning": False},
            {"ok": True},
            {"ok": False, "direct_ip_ok": False, "domain_ok": False},
        )
        self.assertEqual(diag["code"], "xray_down")

    def test_vps_unreachable(self):
        diag = probe.diagnose(
            {"ok": True},
            {"ok": False, "tls_ok": False, "reachable": False},
            {"ok": False, "reachable": False},
            None,
        )
        self.assertEqual(diag["code"], "vps_unreachable")
        self.assertTrue(diag["dual_port_failure"])

    def test_live_ipv6_tcp_blocks_whole_host_recovery_even_when_ipv4_fails(self):
        failed = {"ok": False, "reachable": False}
        ipv6 = {"dns": {"ok": True}, "https": {"ok": False, "reachable": True, "tls_ok": False}}
        result = probe.diagnose({"ok": True}, failed, failed, ipv6=ipv6)
        self.assertEqual(result["code"], "partial_degradation")
        self.assertFalse(result["dual_port_failure"])

    def test_only_confirmed_ipv6_failure_can_count_when_ipv6_requested(self):
        failed = {"ok": False, "reachable": False}
        for reachable, count in ((None, 0), (False, 1)):
            ipv6 = {"dns": {"ok": True}, "https": {"ok": reachable, "reachable": reachable}}
            diag = probe.diagnose({"ok": True}, failed, failed, ipv6=ipv6)
            self.assertEqual(probe.outage_status({"diagnosis": diag})["consecutive_failures"], count)

    def test_ipv6_dns_rejects_additional_public_a_record(self):
        def resolve(req, timeout):
            response = MagicMock()
            record = ({"type": 28, "data": probe.TARGET_IPV6} if req.full_url.endswith("type=AAAA")
                      else {"type": 1, "data": probe.TARGET_IP})
            response.__enter__.return_value.read.return_value = json.dumps({"Status": 0, "Answer": [record]}).encode()
            return response
        with patch.object(probe.urllib.request, "urlopen", side_effect=resolve):
            self.assertFalse(probe.check_ipv6_dns()["ok"])

    def test_cert_expiry_warning(self):
        diag = probe.diagnose(
            {"ok": True},
            {"ok": True, "tls_ok": True, "cert_days_left": 14.5, "cert_renew_warning": True},
            {"ok": True},
            None,
        )
        self.assertEqual(diag["code"], "all_healthy")
        self.assertEqual(len(diag["warnings"]), 1)
        self.assertIn("14.5", diag["warnings"][0])


    def test_partial_and_unknown_paths_are_not_healthy_or_a_power_signal(self):
        healthy = {"ok": True, "reachable": True, "tls_ok": True}
        failed_https = {"ok": False, "reachable": True, "tls_ok": False}
        failed_ssh = {"ok": False, "reachable": False}
        cases = [
            ({"ok": None}, healthy, healthy, None, "partial_degradation"),
            (healthy, failed_https, failed_ssh, None, "partial_degradation"),
            (healthy, {"ok": False, "reachable": False}, failed_ssh,
             {"direct_ip_ok": True, "domain_ok": True}, "partial_degradation"),
            (healthy, healthy, healthy, {"ok": None}, "partial_degradation"),
            (healthy, healthy, healthy, {"direct_ip_ok": False, "domain_ok": True}, "partial_degradation"),
            (healthy, healthy, healthy, {"direct_ip_ok": True, "domain_ok": False}, "partial_degradation"),
            (healthy, healthy, healthy, {"direct_ip_ok": True, "domain_ok": False, "local_fake_ip": True}, "ok_local_dns_fakeip"),
        ]
        for dns, https, ssh, proxy, code in cases:
            with self.subTest(code=code, proxy=proxy):
                result = probe.diagnose(dns, https, ssh, proxy)
                self.assertEqual(result["code"], code)
                self.assertFalse(result["dual_port_failure"])


class ProbeBoundaryTests(unittest.TestCase):
    def setUp(self):
        self._p1 = patch.object(probe, "TARGET_IP", "192.0.2.10")
        self._p2 = patch.object(probe, "TARGET_IPV6", "2001:db8::10")
        self._p1.start()
        self._p2.start()
        self.addCleanup(self._p1.stop)
        self.addCleanup(self._p2.stop)

    def test_requested_ipv6_failure_or_unknown_cannot_report_healthy(self):
        healthy = {"ok": True, "tls_ok": True, "reachable": True}
        for dns, https, expected in ((False, False, False), (True, None, None), (True, True, True)):
            with self.subTest(dns=dns, https=https), patch.object(sys, "argv", ["probe", "--with-ipv6"]), \
                    patch.object(probe, "check_dns", return_value=healthy), \
                    patch.object(probe, "check_https", return_value=healthy), \
                    patch.object(probe, "check_ssh", return_value=healthy), \
                    patch.object(probe, "check_ipv6_dns", return_value={"ok": dns}), \
                    patch.object(probe, "check_https_ipv6", return_value={"ok": https, "reachable": https, "tls_ok": https}), \
                    patch.object(sys, "stdout", new_callable=io.StringIO) as output:
                code = probe.main()
                report = json.loads(output.getvalue())
                self.assertEqual(code, 0 if expected else 2)
                self.assertEqual(report["diagnosis"]["code"] == "all_healthy", expected is True)
                self.assertIs(report["ipv6"]["ok"], expected)
                self.assertFalse(report["diagnosis"]["dual_port_failure"])
                self.assertEqual(report["outage"]["consecutive_failures"], 0)

    def test_ipv6_tcp_success_distinct_from_site_tls_and_real_tunnel(self):
        with patch.object(probe.socket, "create_connection") as connect, \
                patch.object(probe.ssl, "create_default_context") as context:
            context.return_value.wrap_socket.side_effect = probe.ssl.SSLCertVerificationError("fixture-secret")
            result = probe.check_https_ipv6()
            connect.assert_called_once_with((probe.TARGET_IPV6, 443), timeout=8)
            self.assertEqual(context.return_value.wrap_socket.call_args.kwargs["server_hostname"], probe.WEB_HOST)
            self.assertTrue(result["reachable"])
            self.assertFalse(result["tls_ok"])
            self.assertFalse(result["ok"])
            self.assertNotIn("fixture-secret", json.dumps(result))

    def test_ipv6_xray_checks_ip_and_domain_and_rejects_unproven_paths(self):
        fake_app = MagicMock()
        fake_app.ssh_command.return_value = ["ssh", "fixture"]
        fake_app.probe.return_value = {"exit_ip": probe.TARGET_IP, "elapsed_ms": 30}
        fake_app.DATA.__truediv__.return_value.read_text.return_value = json.dumps({
            "hosts": [{"host": probe.TARGET_IP, "host_key_alias": "fixture"}]})
        state = {"users": [{"enabled": True}], "version": "test", "port": 443, "ipv6_endpoint": probe.V6_HOST}
        config = subprocess.CompletedProcess([], 0, json.dumps(state), "")
        with patch.dict(sys.modules, app=fake_app), patch.object(probe.subprocess, "run", return_value=config) as run, \
                patch.object(probe.socket, "getaddrinfo") as resolve, patch.object(sys, "path", list(sys.path)):
            resolve.return_value = [(None, None, None, None, (probe.TARGET_IPV6, 443))]
            result = probe.check_proxy_via_local_xray(ipv6_https={"reachable": True})
            self.assertTrue(result["ipv6"]["ok"])
            self.assertIn("ipv6_endpoint", run.call_args.args[0][-1])
            self.assertTrue(result["ipv6"]["endpoint_ok"])
            self.assertEqual([call.args[0]["endpoint"] for call in fake_app.probe.call_args_list],
                             [probe.TARGET_IP, probe.NODE_HOST, probe.TARGET_IPV6, probe.V6_HOST])
            for address in ("198.18.0.1", "::ffff:198.19.0.8", "fd00::abcd", probe.TARGET_IP):
                fake_app.probe.reset_mock()
                resolve.return_value = [(None, None, None, None, (address, 443))]
                result = probe.check_proxy_via_local_xray(ipv6_https={"reachable": True})["ipv6"]
                self.assertIsNone(result["ok"])
                self.assertIsNone(result["domain_ok"])
                self.assertTrue(result["direct_ip_ok"])
                self.assertEqual(fake_app.probe.call_count, 3)
            fake_app.probe.reset_mock()
            self.assertIsNone(probe.check_proxy_via_local_xray(ipv6_https={"reachable": None})["ipv6"]["ok"])
            self.assertEqual(fake_app.probe.call_count, 2)
            self.assertNotIn("ipv6", probe.check_proxy_via_local_xray())
            resolve.return_value = [(None, None, None, None, (probe.TARGET_IPV6, 443))]
            fake_app.probe.return_value = {"exit_ip": "192.0.2.3", "elapsed_ms": 12}
            self.assertFalse(probe.check_proxy_via_local_xray(ipv6_https={"reachable": True})["ipv6"]["ok"])

    def test_unpublished_or_unexpected_ipv6_endpoint_never_probes_an_arbitrary_host(self):
        healthy = {"ok": True, "tls_ok": True, "reachable": True}
        fake_app = MagicMock()
        fake_app.probe.return_value = {"exit_ip": probe.TARGET_IP, "elapsed_ms": 35}
        for endpoint, error in ((None, "missing_ipv6_endpoint"), ("fixture-secret.invalid", "unexpected_ipv6_endpoint")):
            with self.subTest(endpoint=endpoint), patch.object(probe.socket, "getaddrinfo") as resolve:
                node = {"port": 443, "ipv6_endpoint": endpoint}
                proxy = probe._ipv6_proxy(fake_app, node, probe.TARGET_IP, healthy)
                self.assertFalse(proxy["endpoint_ok"])
                self.assertIs(proxy["ok"], False)
                self.assertEqual(proxy["error"], error)
                self.assertIsNone(proxy["domain_ok"])
                self.assertNotIn("fixture-secret", json.dumps(proxy))
                resolve.assert_not_called()
                fake_app.probe.assert_not_called()
                ipv6 = {"dns": healthy, "https": healthy, "proxy": proxy}
                diag = probe.diagnose(healthy, healthy, healthy, ipv6=ipv6)
                self.assertEqual(diag["code"], "partial_degradation")
                self.assertIn("入口", diag["summary"])
                self.assertNotIn("隧道及出口失败", diag["summary"])

    def test_ipv6_ingress_recognizes_both_exits_and_distinguishes_no_trace(self):
        fake_app = MagicMock()
        node = {"port": 443, "ipv6_endpoint": probe.TARGET_IPV6}
        healthy = {"ok": True, "tls_ok": True, "reachable": True}
        with patch.object(probe.socket, "getaddrinfo", return_value=[(None, None, None, None, (probe.TARGET_IPV6, 443))]):
            fake_app.probe.side_effect = [{"exit_ip": probe.TARGET_IPV6, "elapsed_ms": 40},
                                          {"exit_ip": probe.TARGET_IP, "elapsed_ms": 41}]
            proxy = probe._ipv6_proxy(fake_app, node, probe.TARGET_IP, healthy)
            self.assertTrue(proxy["ok"])
            self.assertTrue(all(p["exit_matches"] and p["trace_received"] for p in proxy["paths"].values()))
            fake_app.probe.side_effect = [{"exit_ip": "192.0.2.3", "elapsed_ms": 42}, TimeoutError("fixture-secret")]
            proxy = probe._ipv6_proxy(fake_app, node, probe.TARGET_IP, healthy)
            direct, domain = proxy["paths"]["direct_ip_443"], proxy["paths"]["domain_node_443"]
            self.assertFalse(proxy["ok"])
            self.assertTrue(direct["trace_received"])
            self.assertFalse(direct["exit_matches"])
            self.assertEqual(direct["error"], "unexpected_exit")
            self.assertFalse(domain["trace_received"])
            self.assertIsNone(domain["exit_matches"])
            self.assertEqual(domain["error"], "TimeoutError")
            self.assertNotIn("fixture-secret", json.dumps(proxy))
            ipv6 = {"dns": healthy, "https": healthy, "proxy": proxy}
            diag = probe.diagnose(healthy, healthy, healthy, ipv6=ipv6)
            self.assertEqual(diag["code"], "partial_degradation")
            self.assertIn("字面地址的出口校验失败", diag["summary"])
            self.assertIn("域名的 REALITY 隧道请求失败", diag["summary"])

    def test_cli_propagates_tunnel_failure_even_when_site_ipv6_tls_works(self):
        healthy = {"ok": True, "tls_ok": True, "reachable": True}
        proxy = {"ok": True, "direct_ip_ok": True, "domain_ok": True,
                 "ipv6": {"ok": False, "direct_ip_ok": True, "domain_ok": False}}
        with patch.object(sys, "argv", ["probe", "--with-proxy", "--with-ipv6"]), \
                patch.object(probe, "check_dns", return_value=healthy), \
                patch.object(probe, "check_https", return_value=healthy), \
                patch.object(probe, "check_ssh", return_value=healthy), \
                patch.object(probe, "check_ipv6_dns", return_value=healthy), \
                patch.object(probe, "check_https_ipv6", return_value=healthy), \
                patch.object(probe, "check_proxy_via_local_xray", return_value=proxy) as check, \
                patch.object(sys, "stdout", new_callable=io.StringIO) as output:
            self.assertEqual(probe.main(), 2)
            check.assert_called_once_with(
                probe.TARGET_IP,
                expected_ipv6=probe.TARGET_IPV6,
                ipv6_https=healthy,
                node_host=probe.NODE_HOST,
                v6_host=probe.V6_HOST,
            )
            report = json.loads(output.getvalue())
            self.assertFalse(report["ipv6"]["proxy"]["domain_ok"])
            self.assertFalse(report["diagnosis"]["dual_port_failure"])
            self.assertIn("REALITY", report["diagnosis"]["summary"])

    def test_ssh_fragmented_banner_and_connect_errors(self):
        with patch.object(probe.socket, "create_connection") as connect:
            sock = connect.return_value.__enter__.return_value
            sock.recv.side_effect = [b"prelude\r\nSSH-", b"2.0-OpenSSH\r\n"]
            result = probe.check_ssh()
            self.assertTrue(result["reachable"])
            self.assertTrue(result["ok"])
            self.assertNotIn("banner", result)

            sock.recv.side_effect = TimeoutError("fixture-secret")
            self.assertEqual(probe.check_ssh()["error"], "TimeoutError")
            self.assertTrue(probe.check_ssh()["reachable"])
            connect.side_effect = TimeoutError("fixture-secret")
            self.assertIs(probe.check_ssh()["reachable"], False)
            connect.side_effect = OSError(errno.ENETUNREACH, "fixture-secret")
            self.assertIsNone(probe.check_ssh()["reachable"])

    def test_tls_failure_and_missing_http_client_keep_tcp_signal(self):
        with patch.object(probe.socket, "create_connection"), patch.object(probe.ssl, "create_default_context") as context:
            tls = context.return_value.wrap_socket
            tls.side_effect = probe.ssl.SSLCertVerificationError("fixture-secret")
            result = probe.check_https()
            self.assertTrue(result["reachable"])
            self.assertFalse(result["tls_ok"])
            self.assertEqual(result["error"], "SSLCertVerificationError")

            tls.side_effect = None
            tls_socket = tls.return_value.__enter__.return_value
            tls_socket.getpeercert.return_value = {"notAfter": "Dec  9 12:00:00 2099 GMT"}
            tls_socket.version.return_value = "TLSv1.3"
            with patch.object(probe.subprocess, "run", side_effect=FileNotFoundError("fixture-secret")):
                result = probe.check_https()
            self.assertTrue(result["reachable"])
            self.assertTrue(result["tls_ok"])
            self.assertIsNone(result["ok"])
            self.assertNotIn("fixture-secret", json.dumps(result))

    def test_dns_timeout_is_unknown_and_conflicting_public_answer_is_mismatch(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps({
            "Status": 0, "Answer": [{"type": 1, "data": probe.TARGET_IP}, {"type": 1, "data": "192.0.2.1"}]
        }).encode()
        with patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess(["dig"], 9, "", "")):
            with patch.object(probe.urllib.request, "urlopen", side_effect=TimeoutError("fixture-secret")):
                result = probe.check_dns()
                self.assertIsNone(result["ok"])
                self.assertNotIn("fixture-secret", json.dumps(result))
            with patch.object(probe.urllib.request, "urlopen", side_effect=[response, TimeoutError(), response, TimeoutError()]):
                self.assertIs(probe.check_dns()["ok"], False)

    def test_three_double_failures_reset_on_unknown_recovery_or_gap(self):
        start = dt.datetime(2026, 12, 1, tzinfo=probe.CST)
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "probe.jsonl"
            for minute, dual_failure, expected in (
                (0, True, 1), (1, True, 2), (2, True, 3), (3, False, 0), (4, True, 1), (10, True, 1),
            ):
                report = {"checked_at_cst": (start + dt.timedelta(minutes=minute)).isoformat(),
                          "diagnosis": {"dual_port_failure": dual_failure}}
                probe.append_jsonl(log, report)
                self.assertEqual(report["outage"]["consecutive_failures"], expected)
                self.assertEqual(report["outage"]["threshold_reached"], expected == 3)
            self.assertEqual(len(log.read_text().splitlines()), 6)

    def test_ipv6_dns_and_https_graceful_skip_on_ipv4_only_prober(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps({
            "Status": 0, "Answer": [{"type": 28, "data": probe.TARGET_IPV6}]
        }).encode()
        with patch.object(probe.urllib.request, "urlopen", return_value=response):
            dns_v6 = probe.check_ipv6_dns()
        self.assertTrue(dns_v6["ok"])
        with patch.object(probe.socket, "create_connection", side_effect=OSError(errno.ENETUNREACH, "no ipv6")):
            https_v6 = probe.check_https_ipv6()
        self.assertIsNone(https_v6["ok"])
        self.assertIsNone(https_v6["reachable"])

    def test_primary_dns_rejects_unexpected_aaaa_record(self):
        def fake_urlopen(req, timeout):
            resp = MagicMock()
            if "type=A&" in req.full_url or req.full_url.endswith("type=A"):
                payload = {"Status": 0, "Answer": [{"type": 1, "data": probe.TARGET_IP}]}
            elif "name=node.example.com" in req.full_url:
                # Primary node unexpectedly has an AAAA record!
                payload = {"Status": 0, "Answer": [{"type": 28, "data": probe.TARGET_IPV6}]}
            else:
                payload = {"Status": 0, "Answer": []}
            resp.__enter__.return_value.read.return_value = json.dumps(payload).encode()
            return resp

        with patch.object(probe.urllib.request, "urlopen", side_effect=fake_urlopen), \
                patch.object(probe.subprocess, "run", side_effect=FileNotFoundError):
            dns_res = probe.check_dns()
        self.assertIs(dns_res["ok"], False)
        self.assertIs(dns_res["aaaa_absent_ok"], False)
        diag = probe.diagnose(dns_res, {"ok": True, "tls_ok": True}, {"ok": True})
        self.assertEqual(diag["code"], "dns_mismatch")
        self.assertIn("AAAA", diag["summary"])

        # When both primary hosts have matching A and NO AAAA, check_dns passes
        def clean_urlopen(req, timeout):
            resp = MagicMock()
            if req.full_url.endswith("type=A"):
                payload = {"Status": 0, "Answer": [{"type": 1, "data": probe.TARGET_IP}]}
            else:
                payload = {"Status": 0, "Answer": []}
            resp.__enter__.return_value.read.return_value = json.dumps(payload).encode()
            return resp

        with patch.object(probe.urllib.request, "urlopen", side_effect=clean_urlopen), \
                patch.object(probe.subprocess, "run", side_effect=FileNotFoundError):
            clean = probe.check_dns()
        self.assertIs(clean["ok"], True)
        self.assertIs(clean["aaaa_absent_ok"], True)

    def test_probe_has_no_hardcoded_production_ips_and_resolves_targets_dynamically(self):
        src = Path(probe.__file__).read_text(encoding="utf-8")
        allowed_v4 = {"1.1.1.1", "8.8.8.8", "127.0.0.1", "0.0.0.0", "223.5.5.5"}
        for ip_str in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", src):
            if ip_str in allowed_v4:
                continue
            addr = ipaddress.IPv4Address(ip_str)
            self.assertFalse(addr.is_global, f"probe.py 不得硬编码公网 IPv4: {ip_str}")
        with patch.object(probe, "TARGET_IP", ""), patch.object(probe, "TARGET_IPV6", ""), \
                patch.dict(probe.os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "IPv4"):
                probe.resolve_target()
            with self.assertRaisesRegex(ValueError, "IPv6"):
                probe.resolve_target(target_ip="192.0.2.10", require_ipv6=True)
            cfg = probe.resolve_target(target_ip="192.0.2.10", target_ipv6="2001:db8::10", require_ipv6=True)
            self.assertEqual(cfg["target_ip"], "192.0.2.10")
            self.assertEqual(cfg["target_ipv6"], "2001:db8::10")
            with tempfile.TemporaryDirectory() as folder:
                hosts_file = Path(folder) / "hosts.json"
                hosts_file.write_text(json.dumps({
                    "hosts": [{"id": "n1", "host": "198.51.100.7", "public_ipv6": "2001:db8::7", "local": True}]
                }), encoding="utf-8")
                from_file = probe.resolve_target(hosts_file=hosts_file, require_ipv6=True)
                self.assertEqual(from_file["target_ip"], "198.51.100.7")
                self.assertEqual(from_file["target_ipv6"], "2001:db8::7")

    def test_ipv4_ingress_accepts_dual_stack_ipv6_egress_consistently_with_console(self):
        fake_app = MagicMock()
        fake_app.ssh_command.return_value = ["ssh", "fixture"]
        fake_app.client_export = None
        fake_app.probe.return_value = {"exit_ip": "2001:db8::10", "elapsed_ms": 25}
        fake_app.DATA.__truediv__.return_value.read_text.return_value = json.dumps({
            "hosts": [{"host": probe.TARGET_IP, "host_key_alias": "fixture"}]
        })
        state = {
            "users": [{"enabled": True}],
            "version": "test",
            "port": 443,
            "ipv6_endpoint": probe.V6_HOST,
            "public_ipv4": probe.TARGET_IP,
            "public_ipv6": probe.TARGET_IPV6,
        }
        config = subprocess.CompletedProcess([], 0, json.dumps(state), "")
        with patch.dict(sys.modules, app=fake_app), \
                patch.object(probe.subprocess, "run", return_value=config), \
                patch.object(sys, "path", list(sys.path)):
            result = probe.check_proxy_via_local_xray()
        self.assertTrue(result["ok"])
        self.assertTrue(result["direct_ip_ok"])
        self.assertTrue(result["domain_ok"])

    def test_append_jsonl_concurrent_locking_and_atomic_state_file(self):
        from concurrent.futures import ThreadPoolExecutor
        import stat
        start = dt.datetime(2026, 12, 20, 10, 0, 0, tzinfo=probe.CST)
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "concurrent.jsonl"
            state = Path(folder) / "latest-state.json"

            def writer(idx: int):
                rec = {
                    "checked_at_cst": (start + dt.timedelta(seconds=idx * 5)).isoformat(),
                    "target_ip": "198.51.100.10",
                    "diagnosis": {"code": "vps_unreachable", "dual_port_failure": True},
                    "seq": idx,
                }
                probe.append_jsonl(log, rec, state_file=state)
                return rec

            with ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(writer, range(18)))

            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 18)
            parsed = [json.loads(line) for line in lines]
            self.assertEqual(sorted(item["seq"] for item in parsed), list(range(18)))
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            saved_state = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(saved_state["target_ip"], "198.51.100.10")
            self.assertIn("outage", saved_state)

    def test_atomic_write_json_and_append_jsonl_reject_symlinks(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(folder) / "link.json"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                probe.atomic_write_json(link, {"ok": True})
            with self.assertRaises(ValueError):
                probe.append_jsonl(link, {"checked_at_cst": "2026-12-20T10:00:00+08:00",
                                          "diagnosis": {"dual_port_failure": False}})

    def test_vault_probe_healthy_down_cert_expiring_dns_error_and_backward_compat(self):
        healthy = {"ok": True, "tls_ok": True, "reachable": True}
        # 1) Backward compatibility: without --vault-domain, report has no "vault" key and exits 0
        with patch.object(sys, "argv", ["probe"]), \
                patch.object(probe, "check_dns", return_value=healthy), \
                patch.object(probe, "check_https", return_value=healthy), \
                patch.object(probe, "check_ssh", return_value=healthy), \
                patch.object(sys, "stdout", new_callable=io.StringIO) as out_compat:
            self.assertEqual(probe.main(), 0)
            rep_compat = json.loads(out_compat.getvalue())
            self.assertNotIn("vault", rep_compat)
            self.assertEqual(rep_compat["diagnosis"]["code"], "all_healthy")
            self.assertTrue(rep_compat["diagnosis"]["all_healthy"])

        # 2) check_vault healthy (DNS ok, TLS ok, cert > 14 days, /alive HTTP 200 valid JSON)
        future_after = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=60)).strftime("%b %d %H:%M:%S %Y GMT")
        with patch.object(probe, "check_dns", return_value={"ok": True, "aaaa_absent_ok": True}), \
                patch.object(probe.socket, "create_connection"), \
                patch.object(probe.ssl, "create_default_context") as ssl_ctx, \
                patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '"2026-12-21T11:26:19Z"\n200', "")):
            ssock = ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value
            ssock.getpeercert.return_value = {"notAfter": future_after}
            ssock.version.return_value = "TLSv1.3"
            v_ok = probe.check_vault("vault.example.com", probe.TARGET_IP, cert_warn_days=14)
        self.assertTrue(v_ok["ok"])
        self.assertFalse(v_ok["cert_expiring"])
        self.assertTrue(v_ok["alive"]["json_ok"])
        d_ok = probe.diagnose(healthy, healthy, healthy, vault=v_ok)
        self.assertEqual(d_ok["code"], "all_healthy")
        self.assertTrue(d_ok["all_healthy"])
        self.assertFalse(d_ok["cert_expiring"])

        # 3) check_vault cert expiring (<= 14 days) -> distinct cert_expiring warning & NOT all_healthy
        soon_after = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)).strftime("%b %d %H:%M:%S %Y GMT")
        with patch.object(probe, "check_dns", return_value={"ok": True, "aaaa_absent_ok": True}), \
                patch.object(probe.socket, "create_connection"), \
                patch.object(probe.ssl, "create_default_context") as ssl_ctx, \
                patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '"2026-12-21T11:26:19Z"\n200', "")):
            ssock = ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value
            ssock.getpeercert.return_value = {"notAfter": soon_after}
            ssock.version.return_value = "TLSv1.3"
            v_exp = probe.check_vault("vault.example.com", probe.TARGET_IP, cert_warn_days=14)
        self.assertTrue(v_exp["ok"])
        self.assertTrue(v_exp["cert_expiring"])
        d_exp = probe.diagnose(healthy, healthy, healthy, vault=v_exp)
        self.assertEqual(d_exp["code"], "cert_expiring")
        self.assertFalse(d_exp["all_healthy"])
        self.assertTrue(d_exp["cert_expiring"])
        self.assertTrue(any("cert_expiring" in w for w in d_exp["warnings"]))

        # 4) /alive non-200 or invalid JSON -> vault_down & CLI exit code 2
        with patch.object(probe, "check_dns", return_value={"ok": True, "aaaa_absent_ok": True}), \
                patch.object(probe.socket, "create_connection"), \
                patch.object(probe.ssl, "create_default_context") as ssl_ctx, \
                patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "<html>502</html>\n502", "")):
            ssock = ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value
            ssock.getpeercert.return_value = {"notAfter": future_after}
            ssock.version.return_value = "TLSv1.3"
            v_down = probe.check_vault("vault.example.com", probe.TARGET_IP, cert_warn_days=14)
        self.assertFalse(v_down["ok"])
        self.assertFalse(v_down["alive"]["ok"])
        with patch.object(sys, "argv", ["probe", "--vault-domain", "vault.example.com", "--cert-warn-days", "14"]), \
                patch.object(probe, "check_dns", return_value=healthy), \
                patch.object(probe, "check_https", return_value=healthy), \
                patch.object(probe, "check_ssh", return_value=healthy), \
                patch.object(probe, "check_vault", return_value=v_down), \
                patch.object(sys, "stdout", new_callable=io.StringIO) as out_down:
            self.assertEqual(probe.main(), 2)
            rep_down = json.loads(out_down.getvalue())
            self.assertEqual(rep_down["diagnosis"]["code"], "vault_down")
            self.assertFalse(rep_down["diagnosis"]["all_healthy"])

        # 5) DNS error on vault domain (e.g. unexpected AAAA) -> vault_down
        with patch.object(probe, "check_dns", return_value={"ok": False, "aaaa_absent_ok": False}), \
                patch.object(probe.socket, "create_connection"), \
                patch.object(probe.ssl, "create_default_context") as ssl_ctx, \
                patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '"2026-12-21T11:26:19Z"\n200', "")):
            ssock = ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value
            ssock.getpeercert.return_value = {"notAfter": future_after}
            ssock.version.return_value = "TLSv1.3"
            v_dns_bad = probe.check_vault("vault.example.com", probe.TARGET_IP, cert_warn_days=14)
        self.assertFalse(v_dns_bad["ok"])
        d_dns = probe.diagnose(healthy, healthy, healthy, vault=v_dns_bad)
        self.assertEqual(d_dns["code"], "vault_down")
        self.assertIn("DNS", d_dns["summary"])

    def test_multi_app_endpoints_and_ntfy_alert_channel(self):
        healthy = {"ok": True, "tls_ok": True, "reachable": True}
        future_after = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=60)).strftime("%b %d %H:%M:%S %Y GMT")
        soon_after = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=5)).strftime("%b %d %H:%M:%S %Y GMT")

        # 1) check_app_endpoint for ntfy (/v1/health JSON) & goatcounter (/status 200)
        with patch.object(probe, "check_dns", return_value={"ok": True, "aaaa_absent_ok": True}), \
                patch.object(probe.socket, "create_connection"), \
                patch.object(probe.ssl, "create_default_context") as ssl_ctx, \
                patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{"healthy":true}\n200', "")):
            ssock = ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value
            ssock.getpeercert.return_value = {"notAfter": future_after}
            ssock.version.return_value = "TLSv1.3"
            ntfy_ok = probe.check_app_endpoint("notify.example.com/v1/health", probe.TARGET_IP)
        self.assertTrue(ntfy_ok["ok"])
        self.assertFalse(ntfy_ok["cert_expiring"])

        with patch.object(probe, "check_dns", return_value={"ok": True, "aaaa_absent_ok": True}), \
                patch.object(probe.socket, "create_connection"), \
                patch.object(probe.ssl, "create_default_context") as ssl_ctx, \
                patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "ok\n200", "")):
            ssock = ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value
            ssock.getpeercert.return_value = {"notAfter": soon_after}
            ssock.version.return_value = "TLSv1.3"
            stats_exp = probe.check_app_endpoint("stats.example.com", probe.TARGET_IP, cert_warn_days=14)
        self.assertEqual(stats_exp["path"], "/status")
        self.assertTrue(stats_exp["ok"])
        self.assertTrue(stats_exp["cert_expiring"])

        d_exp = probe.diagnose(healthy, healthy, healthy, apps=[ntfy_ok, stats_exp])
        self.assertEqual(d_exp["code"], "cert_expiring")
        self.assertFalse(d_exp["all_healthy"])

        # App failure triggers app_down
        stats_down = dict(stats_exp, ok=False, health={"ok": False, "path": "/status", "http_code": 502})
        d_down = probe.diagnose(healthy, healthy, healthy, apps=[ntfy_ok, stats_down])
        self.assertEqual(d_down["code"], "app_down")
        self.assertFalse(d_down["all_healthy"])

        # 2) ntfy alert channel: no-op when unconfigured; fault -> send with Bearer token; duplicate -> skip; recovery -> send
        self.assertIsNone(probe.maybe_notify_ntfy({"diagnosis": d_down}, None))
        sent_reqs = []

        def fake_urlopen(req, timeout=10):
            sent_reqs.append((req.full_url, dict(req.header_items()), req.data.decode("utf-8")))
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            resp.read.return_value = b'{"id":"1"}'
            return resp

        secret_tok = "tk_super_secret_token_value"
        with patch.object(probe.urllib.request, "urlopen", side_effect=fake_urlopen):
            # Healthy -> fault sends high-priority alert with Bearer auth
            r1 = probe.maybe_notify_ntfy(
                {"checked_at_cst": "2026-12-21T22:00:00+08:00", "diagnosis": d_down},
                {"diagnosis": {"code": "all_healthy", "all_healthy": True}},
                ntfy_url="https://notify.example.com",
                ntfy_topic="vps-alerts",
                ntfy_token=secret_tok,
            )
            self.assertTrue(r1["sent"])
            self.assertNotIn(secret_tok, json.dumps(r1))
            # Repeated identical fault skips spam
            r2 = probe.maybe_notify_ntfy(
                {"checked_at_cst": "2026-12-21T22:05:00+08:00", "diagnosis": d_down},
                {"diagnosis": d_down},
                ntfy_url="https://notify.example.com",
                ntfy_topic="vps-alerts",
                ntfy_token=secret_tok,
            )
            self.assertFalse(r2["sent"])
            self.assertEqual(r2["skipped"], "duplicate_fault")
            # Fault -> healthy sends recovery notification
            r3 = probe.maybe_notify_ntfy(
                {"checked_at_cst": "2026-12-21T22:10:00+08:00", "diagnosis": {"code": "all_healthy", "all_healthy": True, "summary": "全部正常"}},
                {"diagnosis": d_down},
                ntfy_url="https://notify.example.com",
                ntfy_topic="vps-alerts",
                ntfy_token=secret_tok,
            )
            self.assertTrue(r3["sent"])

        self.assertEqual(len(sent_reqs), 2)
        self.assertEqual(sent_reqs[0][0], "https://notify.example.com/vps-alerts")
        self.assertEqual(sent_reqs[0][1].get("Authorization"), f"Bearer {secret_tok}")
        self.assertIn("app_down", sent_reqs[0][2])
        self.assertIn("已恢复", sent_reqs[1][2])

        # P2-5: _validate_ntfy_config strictly validates URL with urlsplit & rejects userinfo
        for bad_url in (
            "http://localhost:80@evil.example",
            "https://user:pass@notify.example.com",
            "http://notify.example.com",
            "https://notify.example.com?foo=bar",
            "http://127.0.0.1",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                probe._validate_ntfy_config(bad_url, "vps-alerts")
        self.assertEqual(probe._validate_ntfy_config("https://notify.example.com/", "vps-alerts"), ("https://notify.example.com", "vps-alerts"))
        self.assertEqual(probe._validate_ntfy_config("http://127.0.0.1:18081", "vps-alerts"), ("http://127.0.0.1:18081", "vps-alerts"))

        # P1-3: ok_local_dns_fakeip (without cert_expiring) counts as healthy: no steady alert, and recovers from fault
        fakeip_diag = {"code": "ok_local_dns_fakeip", "all_healthy": False, "cert_expiring": False, "summary": "本机 Fake-IP，公网正常"}
        sent_fakeip = []

        def fake_urlopen2(req, timeout=10):
            sent_fakeip.append((req.full_url, req.data.decode("utf-8")))
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            resp.read.return_value = b'{"id":"2"}'
            return resp

        with patch.object(probe.urllib.request, "urlopen", side_effect=fake_urlopen2):
            r_steady = probe.maybe_notify_ntfy(
                {"checked_at_cst": "2026-12-21T22:15:00+08:00", "diagnosis": fakeip_diag},
                {"diagnosis": fakeip_diag},
                ntfy_url="https://notify.example.com",
                ntfy_topic="vps-alerts",
            )
            self.assertFalse(r_steady["sent"])
            self.assertEqual(r_steady["skipped"], "steady_healthy")

            r_recover = probe.maybe_notify_ntfy(
                {"checked_at_cst": "2026-12-21T22:20:00+08:00", "diagnosis": fakeip_diag},
                {"diagnosis": d_down},
                ntfy_url="https://notify.example.com",
                ntfy_topic="vps-alerts",
            )
            self.assertTrue(r_recover["sent"])
        self.assertEqual(len(sent_fakeip), 1)
        self.assertIn("已恢复", sent_fakeip[0][1])

        # P1-3: main() falls back to last valid JSON line in --log-file when --append-log is set without --state-file
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "probe.jsonl"
            log_path.write_text(
                json.dumps({"checked_at_cst": "2026-12-21T22:00:00+08:00", "diagnosis": d_down}) + "\n",
                encoding="utf-8",
            )
            with patch.object(
                sys,
                "argv",
                [
                    "probe", "--append-log", "--log-file", str(log_path),
                    "--ntfy-url", "https://notify.example.com", "--ntfy-topic", "vps-alerts",
                ],
            ), \
                    patch.object(probe, "check_dns", return_value=healthy), \
                    patch.object(probe, "check_https", return_value=healthy), \
                    patch.object(probe, "check_ssh", return_value=healthy), \
                    patch.object(probe.urllib.request, "urlopen", side_effect=fake_urlopen2), \
                    patch.object(sys, "stdout", new_callable=io.StringIO) as out_buf:
                self.assertEqual(probe.main(), 0)
                rep_log = json.loads(out_buf.getvalue())
            self.assertTrue(rep_log["ntfy_alert"]["sent"])
            self.assertEqual(len(sent_fakeip), 2)
            self.assertIn("已恢复", sent_fakeip[1][1])


if __name__ == "__main__":
    unittest.main()
