"""Offline unit tests for post-cutover single-primary certbot.timer activation."""
import ast
import json
import subprocess
import sys
import unittest
from pathlib import Path

BACKUP_DIR = Path(__file__).resolve().parents[1] / "vps-backup"
if str(BACKUP_DIR) not in sys.path:
    sys.path.insert(0, str(BACKUP_DIR))

import activate_certbot as ac

NEW_HOST = {
    "id": "new-primary",
    "host": "198.51.100.20",
    "port": 22,
    "user": "root",
    "identity": "/tmp/fake-key-new",
    "host_key_alias": "vps-ed25519-new",
}
OLD_HOST = {
    "id": "old-primary",
    "host": "203.0.113.10",
    "port": 22,
    "user": "root",
    "identity": "/tmp/fake-key-old",
    "host_key_alias": "vps-ed25519-old",
}


def _healthy_payload(marker_present: bool = True, marker_host: str = "198.51.100.20", services_active: bool = True, https_ok: bool = True) -> str:
    return json.dumps({
        "services": {
            "nginx": "active" if services_active else "failed",
            "vps-web": "active",
            "vps-xray": "active",
        },
        "services_active": services_active,
        "https_ok": https_ok,
        "https_status": 200 if https_ok else 502,
        "https_error": None if https_ok else "bad_gateway",
        "certbot_before": {"enabled": "disabled", "active": "inactive"},
        "staged_marker": {
            "present": marker_present,
            "state": "awaiting_verification" if marker_present else None,
            "target_host": marker_host if marker_present else None,
            "error": None,
        },
    })


def _dns_exact(target_v4: str, target_v6: list[str] | None = None):
    def _query(resolver: str, domain: str, qtype: str) -> dict:
        if qtype == "A":
            return {"ok": True, "ips": [target_v4], "error": None}
        return {"ok": True, "ips": list(target_v6 or []), "error": None}
    return _query


class TestActivateCertbot(unittest.TestCase):
    def test_embedded_remote_scripts_parse_cleanly(self):
        ast.parse(ac.REMOTE_HEALTH_SCRIPT, filename="REMOTE_HEALTH_SCRIPT")
        ast.parse(ac.REMOTE_INFRA_ACTIVATE_SCRIPT, filename="REMOTE_INFRA_ACTIVATE_SCRIPT")
        ast.parse(ac.REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT, filename="REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT")
        ast.parse(ac.REMOTE_FINALIZE_MARKER_SCRIPT, filename="REMOTE_FINALIZE_MARKER_SCRIPT")

    def test_blocks_when_dns_not_converged_or_resolvers_disagree(self):
        def disagree(resolver: str, domain: str, qtype: str) -> dict:
            if qtype == "AAAA":
                return {"ok": True, "ips": [], "error": None}
            return {"ok": True, "ips": ["198.51.100.20" if resolver == "google" else "203.0.113.10"], "error": None}

        ssh_calls = []
        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            domains=("example.com",),
            old_source=OLD_HOST,
            dns_query=disagree,
            ssh_runner=lambda *a, **k: ssh_calls.append((a, k)),
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "dns_convergence_blocked")
        self.assertEqual(ssh_calls, [])

    def test_blocks_when_old_primary_ip_remains_in_dns(self):
        def mixed(resolver: str, domain: str, qtype: str) -> dict:
            if qtype == "AAAA":
                return {"ok": True, "ips": [], "error": None}
            return {"ok": True, "ips": ["198.51.100.20", "203.0.113.10"], "error": None}

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            domains=("example.com",),
            old_source=OLD_HOST,
            dns_query=mixed,
            ssh_runner=lambda *a, **k: self.fail("DNS 未收敛时不应发起 SSH"),
        )
        self.assertFalse(res["ok"])
        self.assertIn("example.com@google:old_primary_ip_present", res["dns"]["errors"])

    def test_blocks_when_target_services_or_https_unhealthy(self):
        calls = []

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            calls.append((host["id"], cmd))
            return subprocess.CompletedProcess([], 0, _healthy_payload(services_active=False, https_ok=True), "")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=fake_ssh,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "target_unhealthy")
        self.assertEqual(len(calls), 1)

    def test_dry_run_performs_read_only_checks_without_mutations(self):
        calls = []

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            calls.append((host["id"], cmd))
            return subprocess.CompletedProcess([], 0, _healthy_payload(marker_present=True), "")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            old_source=OLD_HOST,
            dry_run=True,
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=fake_ssh,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["stage"], "dry_run_ready")
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(res["planned_actions"]), 3)

    def test_target_only_activation_and_staged_marker_cleanup(self):
        calls = []

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            calls.append((host["id"], cmd))
            if stdin_text == ac.REMOTE_HEALTH_SCRIPT:
                return subprocess.CompletedProcess([], 0, _healthy_payload(marker_present=True), "")
            if "systemctl enable --now certbot.timer" in cmd:
                return subprocess.CompletedProcess([], 0, "enabled\nactive\n", "")
            if stdin_text == ac.REMOTE_FINALIZE_MARKER_SCRIPT:
                return subprocess.CompletedProcess([], 0, json.dumps({"present": False, "action": "removed"}), "")
            raise AssertionError(f"意外命令: {cmd}")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=fake_ssh,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["stage"], "completed")
        self.assertTrue(res["certbot_activation"]["verified"])
        self.assertEqual(res["staged_marker"]["action"], "removed")
        self.assertIsNone(res["old_source"])
        self.assertEqual(res["warnings"], [])

    def test_target_activation_and_old_source_deactivation_succeed(self):
        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            if host["id"] == NEW_HOST["id"]:
                if stdin_text == ac.REMOTE_HEALTH_SCRIPT:
                    return subprocess.CompletedProcess([], 0, _healthy_payload(marker_present=True), "")
                if "systemctl enable --now certbot.timer" in cmd:
                    return subprocess.CompletedProcess([], 0, "enabled\nactive\n", "")
                if stdin_text == ac.REMOTE_FINALIZE_MARKER_SCRIPT:
                    return subprocess.CompletedProcess([], 0, json.dumps({"present": True, "action": "marked", "state": "certbot_activated"}), "")
            elif host["id"] == OLD_HOST["id"]:
                return subprocess.CompletedProcess([], 0, "EN=disabled\nAC=inactive\n", "")
            raise AssertionError(f"意外调用: {host['id']} {cmd}")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            old_source=OLD_HOST,
            staged_action="mark",
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=fake_ssh,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["old_source"]["status"], "disabled")
        self.assertTrue(res["old_source"]["disabled"])
        self.assertEqual(res["staged_marker"]["action"], "marked")
        self.assertEqual(res["warnings"], [])

    def test_old_source_unreachable_warns_without_blocking_or_rolling_back_target(self):
        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            if host["id"] == NEW_HOST["id"]:
                if stdin_text == ac.REMOTE_HEALTH_SCRIPT:
                    return subprocess.CompletedProcess([], 0, _healthy_payload(marker_present=False), "")
                if "systemctl enable --now certbot.timer" in cmd:
                    return subprocess.CompletedProcess([], 0, "enabled\nactive\n", "")
            elif host["id"] == OLD_HOST["id"]:
                raise subprocess.TimeoutExpired(cmd="ssh", timeout=20)
            raise AssertionError(f"意外调用: {host['id']} {cmd}")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            old_source=OLD_HOST,
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=fake_ssh,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["certbot_activation"]["verified"])
        self.assertEqual(res["old_source"]["status"], "old_source_unreachable")
        self.assertIn("old_source_unreachable", res["warnings"])
        self.assertIn("systemctl disable --now certbot.timer", res["old_source"]["manual_followup"])

    def test_ssh_exception_on_target_returns_structured_failure(self):
        def boom(*a, **k):
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=25)

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=boom,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "target_ssh_error")

    def test_rejects_same_target_and_old_source_or_staged_marker_host_mismatch(self):
        with self.assertRaises(ValueError):
            ac.activate_certbot_for_primary(
                NEW_HOST,
                old_source=dict(NEW_HOST),
                dns_query=_dns_exact("198.51.100.20"),
            )

        def mismatch_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            return subprocess.CompletedProcess(
                [], 0, _healthy_payload(marker_present=True, marker_host="203.0.113.99"), ""
            )

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=mismatch_ssh,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "staged_marker_mismatch")

    def test_p0_1_rejects_shell_metacharacters_in_domain_and_quotes_ssh_args(self):
        for bad_domain in ("example.com; id", "$(whoami).example.com", "example.com\nid", "bad domain.example", "-bad.example.com"):
            with self.assertRaises(ValueError):
                ac.activate_certbot_for_primary(
                    NEW_HOST,
                    domains=(bad_domain,),
                    dns_query=_dns_exact("198.51.100.20"),
                )

        recorded_cmds = []

        def capture_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            recorded_cmds.append(cmd)
            if stdin_text == ac.REMOTE_HEALTH_SCRIPT:
                return subprocess.CompletedProcess([], 0, _healthy_payload(marker_present=True), "")
            if "systemctl enable --now certbot.timer" in cmd:
                return subprocess.CompletedProcess([], 0, "enabled\nactive\n", "")
            return subprocess.CompletedProcess([], 0, json.dumps({"present": False, "action": "removed"}), "")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            domains=("example.com",),
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=capture_ssh,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(recorded_cmds[0], "python3 -B - example.com /etc/vps-control/staged-website.json")
        self.assertEqual(recorded_cmds[-1], "python3 -B - remove /etc/vps-control/staged-website.json 198.51.100.20")

    def test_vault_domain_linkage_activates_infra_and_deactivates_old_source_infra(self):
        # Reject shell metacharacters in vault_domain
        with self.assertRaises(ValueError):
            ac.activate_certbot_for_primary(
                NEW_HOST,
                domains=("example.com",),
                vault_domain="vault.example.com; id",
                dns_query=_dns_exact("198.51.100.20"),
            )

        queried_domains = []

        def tracking_dns(resolver: str, domain: str, qtype: str) -> dict:
            queried_domains.append(domain)
            if qtype == "A":
                return {"ok": True, "ips": ["198.51.100.20"], "error": None}
            return {"ok": True, "ips": [], "error": None}

        # Auto-discover vault_domain from staged-website.json with deferred infra start
        health_with_deferred_infra = json.dumps({
            "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active"},
            "services_active": True,
            "https_ok": True,
            "https_status": 200,
            "https_error": None,
            "certbot_before": {"enabled": "disabled", "active": "inactive"},
            "staged_marker": {
                "present": True,
                "state": "awaiting_verification",
                "target_host": "198.51.100.20",
                "infra": {"present": True, "vault_domain": "vault.example.com", "started": False, "deferred": True},
                "error": None,
            },
            "infra": {
                "compose_present": True,
                "docker_active": True,
                "containers": [],
                "containers_ok": False,
                "infra_active": False,
                "vault_domain": "vault.example.com",
                "vault_https_ok": False,
                "vault_https_status": 0,
                "vault_https_error": None,
                "backup_timer_before": {"enabled": "disabled", "active": "inactive"},
            },
        })

        seen_steps = []

        def fake_ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
            seen_steps.append((host["id"], cmd))
            if host["id"] == NEW_HOST["id"]:
                if stdin_text == ac.REMOTE_HEALTH_SCRIPT:
                    return subprocess.CompletedProcess([], 0, health_with_deferred_infra, "")
                if "systemctl enable --now certbot.timer" in cmd:
                    return subprocess.CompletedProcess([], 0, "enabled\nactive\n", "")
                if stdin_text == ac.REMOTE_INFRA_ACTIVATE_SCRIPT:
                    self.assertIn("vault.example.com", cmd)
                    return subprocess.CompletedProcess([], 0, json.dumps({
                        "ok": True,
                        "vault_domain": "vault.example.com",
                        "started_now": True,
                        "containers": [{"name": "infra-caddy", "state": "running", "ok": True}],
                        "vault_https_ok": True,
                        "infra_backup_timer": {"present": True, "enabled": True, "active": True},
                    }), "")
                if stdin_text == ac.REMOTE_FINALIZE_MARKER_SCRIPT:
                    return subprocess.CompletedProcess([], 0, json.dumps({"present": False, "action": "removed"}), "")
            elif host["id"] == OLD_HOST["id"]:
                if stdin_text == ac.REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT:
                    return subprocess.CompletedProcess([], 0, json.dumps({
                        "infra_backup_timer_disabled": True,
                        "infra_backup_timer": {"is_enabled": "disabled", "is_active": "inactive"},
                        "old_caddy_stop_requested": True,
                        "old_caddy_stopped": True,
                        "old_caddy_detail": "stopped",
                    }), "")
                return subprocess.CompletedProcess([], 0, "EN=disabled\nAC=inactive\n", "")
            raise AssertionError(f"意外调用: {host['id']} {cmd}")

        res = ac.activate_certbot_for_primary(
            NEW_HOST,
            old_source=OLD_HOST,
            dns_query=tracking_dns,
            ssh_runner=fake_ssh,
        )
        self.assertTrue(res["ok"], res)
        self.assertIn("vault.example.com", queried_domains)
        self.assertTrue(res["infra_activation"]["started_now"])
        self.assertTrue(res["infra_activation"]["infra_backup_timer"]["active"])
        self.assertTrue(res["old_source"]["infra"]["infra_backup_timer_disabled"])
        self.assertTrue(res["old_source"]["infra"]["old_caddy_stopped"])
        self.assertEqual(res["warnings"], [])

        # Non-deferred mode blocks if infra_active or vault_https_ok is False
        unhealthy_infra = json.loads(health_with_deferred_infra)
        unhealthy_infra["staged_marker"]["infra"]["deferred"] = False
        unhealthy_infra["staged_marker"]["infra"]["started"] = True
        res_block = ac.activate_certbot_for_primary(
            NEW_HOST,
            vault_domain="vault.example.com",
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, json.dumps(unhealthy_infra), ""),
        )
        self.assertFalse(res_block["ok"])
        self.assertEqual(res_block["stage"], "target_unhealthy")
        self.assertIn("宿主机 Nginx 8443 或 Caddy 18443", res_block["error"])

    def test_zero_caddy_old_source_not_present_emits_no_caddy_warning(self):
        health_ready = json.dumps({
            "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active"},
            "services_active": True,
            "https_ok": True,
            "certbot_timer_before": {"enabled": "disabled", "active": "inactive"},
            "local_https_ok": True,
            "local_https_status": 200,
            "local_https_error": None,
            "staged_marker": {"present": False, "state": None, "target_host": None, "infra": None, "error": None},
            "infra": {
                "compose_present": True,
                "mode": "nginx",
                "docker_active": True,
                "containers": [{"name": "infra-vaultwarden", "state": "running", "ok": True}],
                "containers_ok": True,
                "infra_active": True,
                "vault_domain": "vault.example.com",
                "vault_https_ok": True,
                "vault_https_status": 200,
                "vault_https_error": None,
                "backup_timer_before": {"enabled": "disabled", "active": "inactive"},
            },
        })

        def make_ssh(old_caddy_detail, old_caddy_stopped):
            def _ssh(host, known_hosts, cmd, *, stdin_text=None, timeout=30):
                if host["id"] == NEW_HOST["id"]:
                    if stdin_text == ac.REMOTE_HEALTH_SCRIPT:
                        return subprocess.CompletedProcess([], 0, health_ready, "")
                    if "systemctl enable --now certbot.timer" in cmd:
                        return subprocess.CompletedProcess([], 0, "enabled\nactive\n", "")
                    if stdin_text == ac.REMOTE_INFRA_ACTIVATE_SCRIPT:
                        return subprocess.CompletedProcess([], 0, json.dumps({
                            "ok": True,
                            "mode": "nginx",
                            "vault_domain": "vault.example.com",
                            "started_now": False,
                            "containers": [{"name": "infra-vaultwarden", "state": "running", "ok": True}],
                            "vault_https_ok": True,
                            "infra_backup_timer": {"present": True, "enabled": True, "active": True},
                        }), "")
                elif host["id"] == OLD_HOST["id"]:
                    if stdin_text == ac.REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT:
                        return subprocess.CompletedProcess([], 0, json.dumps({
                            "infra_backup_timer_disabled": True,
                            "infra_backup_timer": {"is_enabled": "disabled", "is_active": "inactive"},
                            "old_caddy_stop_requested": True,
                            "old_caddy_stopped": old_caddy_stopped,
                            "old_caddy_detail": old_caddy_detail,
                        }), "")
                    return subprocess.CompletedProcess([], 0, "EN=disabled\nAC=inactive\n", "")
                raise AssertionError(f"意外调用: {host['id']} {cmd}")
            return _ssh

        res_ok = ac.activate_certbot_for_primary(
            NEW_HOST,
            old_source=OLD_HOST,
            vault_domain="vault.example.com",
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=make_ssh("not_present", False),
        )
        self.assertTrue(res_ok["ok"], res_ok)
        self.assertNotIn("old_source_caddy_stop_unconfirmed", res_ok["warnings"])

        res_warn = ac.activate_certbot_for_primary(
            NEW_HOST,
            old_source=OLD_HOST,
            vault_domain="vault.example.com",
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=make_ssh("rc_1", False),
        )
        self.assertTrue(res_warn["ok"], res_warn)
        self.assertIn("old_source_caddy_stop_unconfirmed", res_warn["warnings"])

    def test_auto_discovers_app_domains_and_blocks_on_app_dns_or_https_failure(self):
        health_multi = {
            "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active"},
            "services_active": True,
            "https_ok": True,
            "https_status": 200,
            "https_error": None,
            "certbot_before": {"enabled": "disabled", "active": "inactive"},
            "staged_marker": {"present": False, "state": None, "target_host": None, "error": None},
            "infra": {
                "compose_present": True,
                "mode": "nginx",
                "docker_active": True,
                "containers": [
                    {"name": "infra-vaultwarden", "state": "running", "health": "healthy", "ok": True},
                    {"name": "infra-ntfy", "state": "running", "health": "healthy", "ok": True},
                    {"name": "infra-goatcounter", "state": "running", "health": "healthy", "ok": True},
                ],
                "containers_ok": True,
                "infra_active": True,
                "vault_domain": "vault.example.com",
                "vault_https_port": 443,
                "vault_https_ok": True,
                "app_domains": ["notify.example.com", "stats.example.com"],
                "app_https_checks": {
                    "notify.example.com": {"path": "/v1/health", "ok": True, "status": 200, "error": None},
                    "stats.example.com": {"path": "/status", "ok": True, "status": 200, "error": None},
                },
                "apps_https_ok": True,
                "backup_timer_before": {"enabled": "disabled", "active": "inactive"},
            },
        }

        def partial_dns(resolver, domain, qtype):
            if qtype == "AAAA":
                return {"ok": True, "ips": [], "error": None}
            if domain == "stats.example.com":
                return {"ok": True, "ips": ["198.51.100.10"], "error": None}
            return {"ok": True, "ips": ["198.51.100.20"], "error": None}

        res_dns_block = ac.activate_certbot_for_primary(
            NEW_HOST,
            vault_domain="vault.example.com",
            dns_query=partial_dns,
            ssh_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, json.dumps(health_multi), ""),
        )
        self.assertFalse(res_dns_block["ok"])
        self.assertEqual(res_dns_block["stage"], "dns_convergence_blocked")
        self.assertIn("stats.example.com", res_dns_block["error"])

        health_bad_app = json.loads(json.dumps(health_multi))
        health_bad_app["infra"]["apps_https_ok"] = False
        res_app_block = ac.activate_certbot_for_primary(
            NEW_HOST,
            vault_domain="vault.example.com",
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, json.dumps(health_bad_app), ""),
        )
        self.assertFalse(res_app_block["ok"])
        self.assertEqual(res_app_block["stage"], "target_unhealthy")

    def test_explicit_app_domains_forwarded_and_gated_without_vault_domain(self):
        recorded_cmds: list[str] = []
        health_app_only_bad = {
            "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active"},
            "services_active": True,
            "https_ok": True,
            "https_status": 200,
            "https_error": None,
            "certbot_before": {"enabled": "disabled", "active": "inactive"},
            "staged_marker": {"present": False, "state": None, "target_host": None, "error": None},
            "infra": {
                "compose_present": True,
                "mode": "nginx",
                "docker_active": True,
                "containers": [{"name": "infra-ntfy", "state": "running", "health": "healthy", "ok": True}],
                "containers_ok": True,
                "infra_active": True,
                "vault_domain": None,
                "vault_https_port": 443,
                "vault_https_ok": False,
                "app_domains": ["notify.example.com"],
                "app_https_checks": {"notify.example.com": {"path": "/v1/health", "ok": False, "status": 502, "error": "http_502"}},
                "apps_https_ok": False,
                "backup_timer_before": {"enabled": "disabled", "active": "inactive"},
            },
        }

        def fake_runner(_host, _kh, cmd, **kwargs):
            recorded_cmds.append(cmd)
            return subprocess.CompletedProcess([], 0, json.dumps(health_app_only_bad), "")

        res_bad_app = ac.activate_certbot_for_primary(
            NEW_HOST,
            vault_domain=None,
            app_domains=("notify.example.com",),
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=fake_runner,
        )
        self.assertFalse(res_bad_app["ok"])
        self.assertEqual(res_bad_app["stage"], "target_unhealthy")
        self.assertIn("notify.example.com", recorded_cmds[0])

        # Also blocks when infra_active is False without vault_domain
        health_infra_down = json.loads(json.dumps(health_app_only_bad))
        health_infra_down["infra"]["infra_active"] = False
        health_infra_down["infra"]["apps_https_ok"] = True
        res_down = ac.activate_certbot_for_primary(
            NEW_HOST,
            vault_domain=None,
            app_domains=("notify.example.com",),
            dns_query=_dns_exact("198.51.100.20"),
            ssh_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, json.dumps(health_infra_down), ""),
        )
        self.assertFalse(res_down["ok"])
        self.assertEqual(res_down["stage"], "target_unhealthy")


if __name__ == "__main__":
    unittest.main()
