"""Offline unit tests for multi-observer quorum, single-master failover lease lock, and cutover gates."""
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import failover_lock as fl


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class TestQuorumEvaluation(unittest.TestCase):
    def test_quorum_reached_with_dedup_and_latest_report(self):
        now = 1_700_000_500.0
        obs = [
            # obs-a earlier said reachable, later confirmed outage -> latest wins
            {"observer_id": "obs-a", "observed_at": now - 120, "outage_confirmed": False, "source_reachable": True},
            {"observer_id": "obs-a", "observed_at": now - 10, "outage_confirmed": True, "source_reachable": False},
            {"observer_id": "obs-b", "observed_at": now - 20, "outage_confirmed": True, "source_reachable": False},
            # stale observer ignored for quorum calculation
            {"observer_id": "obs-stale", "observed_at": now - 600, "outage_confirmed": False, "source_reachable": True},
        ]
        res = fl.evaluate_quorum(obs, now=now, max_observation_age_sec=300, min_quorum=2, min_ratio=0.5)
        self.assertTrue(res["quorum_reached"])
        self.assertEqual(res["confirmed_observers"], ["obs-a", "obs-b"])
        self.assertEqual(res["stale_observers"], ["obs-stale"])
        self.assertEqual(res["reachable_observers"], [])
        self.assertEqual(res["reasons"], [])

    def test_any_fresh_reachable_vetoes_failover(self):
        now = 1_700_000_500.0
        obs = [
            {"observer_id": "obs-a", "observed_at": now - 5, "outage_confirmed": True},
            {"observer_id": "obs-b", "observed_at": now - 5, "outage_confirmed": True},
            {"observer_id": "obs-c", "observed_at": now - 5, "outage_confirmed": False, "source_reachable": True},
        ]
        res = fl.evaluate_quorum(obs, now=now, min_quorum=2, min_ratio=0.5)
        self.assertFalse(res["quorum_reached"])
        self.assertEqual(res["reachable_observers"], ["obs-c"])
        self.assertIn("source_reported_reachable", res["reasons"])

    def test_single_observer_cannot_reach_default_quorum(self):
        now = 1_700_000_500.0
        obs = [{"observer_id": "obs-only", "observed_at": now - 5, "outage_confirmed": True}]
        res = fl.evaluate_quorum(obs, now=now)
        self.assertFalse(res["quorum_reached"])
        self.assertIn("quorum_count_not_met", res["reasons"])

    def test_ratio_gate_and_future_skew_filtering(self):
        now = 1_700_000_500.0
        obs = [
            {"observer_id": "obs-1", "observed_at": now - 10, "outage_confirmed": True},
            {"observer_id": "obs-2", "observed_at": now - 10, "outage_confirmed": True},
            {"observer_id": "obs-3", "observed_at": now - 10, "outage_confirmed": False},
            {"observer_id": "obs-4", "observed_at": now - 10, "outage_confirmed": False},
            {"observer_id": "obs-future", "observed_at": now + 600, "outage_confirmed": True},
        ]
        res = fl.evaluate_quorum(obs, now=now, min_quorum=2, min_ratio=0.6)
        self.assertFalse(res["quorum_reached"])
        self.assertIn("quorum_ratio_not_met", res["reasons"])
        self.assertEqual(res["future_skew_observers"], ["obs-future"])


class TestFailoverLockManager(unittest.TestCase):
    def test_acquire_conflict_renew_expiry_takeover_and_release_fencing(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "failover.lock.json"
            mgr = fl.FailoverLockManager(fl.FileLockStore(lock_path), clock=clock)

            # Initial inspect
            info0 = mgr.inspect()
            self.assertFalse(info0["initialized"])
            self.assertFalse(info0["active"])

            # Acquire token 1
            r1 = mgr.acquire("exec-a", "198.51.100.20", ttl_sec=120)
            self.assertTrue(r1["acquired"])
            self.assertEqual(r1["fencing_token"], 1)
            self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

            # Conflict from another holder while active
            conflict = mgr.acquire("exec-b", "198.51.100.20", ttl_sec=120)
            self.assertFalse(conflict["acquired"])
            self.assertTrue(conflict["conflict"])
            self.assertEqual(conflict["current_holder"], "exec-a")
            self.assertEqual(conflict["current_token"], 1)

            # Wrong holder or wrong token cannot renew or release
            self.assertFalse(mgr.renew("exec-b", 1, ttl_sec=120)["renewed"])
            self.assertFalse(mgr.renew("exec-a", 99, ttl_sec=120)["renewed"])
            self.assertFalse(mgr.release("exec-b", 1, "hijack")["released"])
            self.assertFalse(mgr.release("exec-a", 99, "wrong")["released"])

            # Valid renew extends deadline
            clock.advance(100)
            ren = mgr.renew("exec-a", 1, ttl_sec=120)
            self.assertTrue(ren["renewed"])
            self.assertTrue(mgr.verify_fencing("exec-a", 1, expected_target_host="198.51.100.20")["valid"])

            # Expire and let exec-b take over -> fencing token strictly increments to 2
            clock.advance(121)
            self.assertFalse(mgr.verify_fencing("exec-a", 1)["valid"])
            self.assertEqual(mgr.verify_fencing("exec-a", 1)["reason"], "lease_expired")
            r2 = mgr.acquire("exec-b", "198.51.100.20", ttl_sec=120)
            self.assertTrue(r2["acquired"])
            self.assertTrue(r2["took_over_expired"])
            self.assertEqual(r2["fencing_token"], 2)

            # Old holder token 1 is permanently fenced out
            self.assertEqual(mgr.verify_fencing("exec-a", 1)["reason"], "fencing_token_mismatch")
            self.assertFalse(mgr.release("exec-a", 1, "late_cleanup")["released"])

            # Valid release by exec-b, next acquire increments token to 3
            rel = mgr.release("exec-b", 2, "cutover_done")
            self.assertTrue(rel["released"])
            r3 = mgr.acquire("exec-c", "198.51.100.21", ttl_sec=60)
            self.assertTrue(r3["acquired"])
            self.assertEqual(r3["fencing_token"], 3)

    def test_concurrent_acquire_grants_exactly_one_winner(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "concurrent.lock.json"

            def try_acquire(idx: int):
                mgr = fl.FailoverLockManager(fl.FileLockStore(lock_path))
                return mgr.acquire(f"worker-{idx}", "198.51.100.20", ttl_sec=60)

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(try_acquire, range(12)))
            winners = [r for r in results if r["acquired"]]
            losers = [r for r in results if not r["acquired"]]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), 11)
            self.assertTrue(all(r["conflict"] for r in losers))

    def test_symlink_lock_path_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.json"
            real.write_text("{}", encoding="utf-8")
            link = Path(tmp) / "link.json"
            link.symlink_to(real)
            mgr = fl.FailoverLockManager(fl.FileLockStore(link))
            with self.assertRaises(ValueError):
                mgr.acquire("exec-a", "198.51.100.20")


class TestFailoverGatesAndCLI(unittest.TestCase):
    def test_gates_approve_only_when_all_conditions_pass(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            mgr = fl.FailoverLockManager(fl.FileLockStore(Path(tmp) / "lock.json"), clock=clock)
            acq = mgr.acquire("exec-a", "198.51.100.20", ttl_sec=180)
            quorum = fl.evaluate_quorum(
                [
                    {"observer_id": "obs-1", "observed_at": clock.now - 10, "outage_confirmed": True},
                    {"observer_id": "obs-2", "observed_at": clock.now - 12, "outage_confirmed": True},
                ],
                now=clock.now,
            )

            ok_gate = fl.evaluate_failover_gates(
                quorum_result=quorum,
                lock_manager=mgr,
                holder_id="exec-a",
                fencing_token=acq["fencing_token"],
                target_host="198.51.100.20",
                target_healthy=True,
                backup_age_sec=3600,
                authoritative_dns_ips=["203.0.113.10"],
                expected_source_ip="203.0.113.10",
            )
            self.assertTrue(ok_gate["approved"])
            self.assertEqual(ok_gate["action"], "proceed_failover")

            # Stale backup + dual-primary DNS + unhealthy target all block and hold for manual confirmation
            bad_gate = fl.evaluate_failover_gates(
                quorum_result=quorum,
                lock_manager=mgr,
                holder_id="exec-a",
                fencing_token=acq["fencing_token"],
                target_host="198.51.100.20",
                target_healthy=False,
                backup_age_sec=48 * 3600,
                max_backup_age_sec=36 * 3600,
                old_primary_still_serving=True,
                authoritative_dns_ips=["203.0.113.10", "198.51.100.20"],
                expected_source_ip="203.0.113.10",
            )
            self.assertFalse(bad_gate["approved"])
            self.assertEqual(bad_gate["action"], "hold_for_manual_confirmation")
            self.assertIn("target_unhealthy", bad_gate["blocking_reasons"])
            self.assertIn("backup_too_old", bad_gate["blocking_reasons"])
            self.assertIn("split_brain:old_primary_still_serving", bad_gate["blocking_reasons"])
            self.assertIn("split_brain:authoritative_dns_dual_primary", bad_gate["blocking_reasons"])

    def test_cli_lifecycle_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_file = Path(tmp) / "cli.lock.json"
            obs_file = Path(tmp) / "obs.json"
            now = fl.time.time()
            obs_file.write_text(
                json.dumps([
                    {"observer_id": "o1", "observed_at": now - 5, "outage_confirmed": True},
                    {"observer_id": "o2", "observed_at": now - 5, "outage_confirmed": True},
                ]),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = fl.main(["--lock-file", str(lock_file), "acquire", "--holder-id", "h1", "--target-host", "198.51.100.20"])
            self.assertEqual(rc, 0)
            acq = json.loads(buf.getvalue())
            token = acq["fencing_token"]

            # Conflicting acquire returns exit code 2
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = fl.main(["--lock-file", str(lock_file), "acquire", "--holder-id", "h2", "--target-host", "198.51.100.20"])
            self.assertEqual(rc, 2)

            # Evaluate succeeds with healthy target + fresh backup
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = fl.main([
                    "--lock-file", str(lock_file), "evaluate",
                    "--observations-file", str(obs_file),
                    "--holder-id", "h1", "--fencing-token", str(token),
                    "--target-host", "198.51.100.20", "--target-healthy",
                    "--backup-age-sec", "600",
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["approved"])

            # Release succeeds
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = fl.main(["--lock-file", str(lock_file), "release", "--holder-id", "h1", "--fencing-token", str(token)])
            self.assertEqual(rc, 0)

    def test_p1_2_empty_target_host_nonfinite_numbers_and_dns_fail_closed_without_source_ip(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            mgr = fl.FailoverLockManager(fl.FileLockStore(Path(tmp) / "lock.json"), clock=clock)
            acq = mgr.acquire("exec-a", "198.51.100.20", ttl_sec=180)
            quorum = fl.evaluate_quorum(
                [
                    {"observer_id": "obs-1", "observed_at": clock.now - 10, "outage_confirmed": True},
                    {"observer_id": "obs-2", "observed_at": clock.now - 10, "outage_confirmed": True},
                ],
                now=clock.now,
            )

            # 1) Empty / whitespace target_host cannot bypass check
            with self.assertRaises(ValueError):
                mgr.verify_fencing("exec-a", acq["fencing_token"], expected_target_host="")
            with self.assertRaises(ValueError):
                mgr.verify_fencing("exec-a", acq["fencing_token"], expected_target_host="   ")
            empty_target_gate = fl.evaluate_failover_gates(
                quorum_result=quorum, lock_manager=mgr, holder_id="exec-a",
                fencing_token=acq["fencing_token"], target_host="  ",
                target_healthy=True, backup_age_sec=60,
            )
            self.assertFalse(empty_target_gate["approved"])
            self.assertIn("lock:target_host_empty", empty_target_gate["blocking_reasons"])

            # 2) NaN / inf / -inf rejected across all numeric parameters and clock
            for bad_num in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaises(ValueError):
                    mgr.acquire("exec-b", "198.51.100.20", ttl_sec=bad_num)
                with self.assertRaises(ValueError):
                    fl.evaluate_quorum([], now=clock.now, min_ratio=bad_num)
                with self.assertRaises(ValueError):
                    fl.evaluate_quorum([], now=clock.now, max_observation_age_sec=bad_num)
                with self.assertRaises(ValueError):
                    fl.evaluate_failover_gates(
                        quorum_result=quorum, lock_manager=mgr, holder_id="exec-a",
                        fencing_token=acq["fencing_token"], target_host="198.51.100.20",
                        target_healthy=True, backup_age_sec=60, max_backup_age_sec=bad_num,
                    )
                bad_age = fl.evaluate_failover_gates(
                    quorum_result=quorum, lock_manager=mgr, holder_id="exec-a",
                    fencing_token=acq["fencing_token"], target_host="198.51.100.20",
                    target_healthy=True, backup_age_sec=bad_num,
                )
                self.assertFalse(bad_age["approved"])
                self.assertIn("backup_age_not_finite", bad_age["blocking_reasons"])

            bad_clock_mgr = fl.FailoverLockManager(fl.FileLockStore(Path(tmp) / "c.json"), clock=lambda: float("nan"))
            with self.assertRaises(ValueError):
                bad_clock_mgr.inspect()

            # 3) Authoritative DNS checks stay fail-closed even when expected_source_ip is None
            for dns_ips, expected_reason in (
                ([], "split_brain:authoritative_dns_empty"),
                (["203.0.113.10", "198.51.100.20"], "split_brain:authoritative_dns_multiple_ips"),
                (["198.51.100.20"], "split_brain:authoritative_dns_already_switched"),
                (["203.0.113.99"], "split_brain:authoritative_dns_source_unverified"),
            ):
                gate = fl.evaluate_failover_gates(
                    quorum_result=quorum, lock_manager=mgr, holder_id="exec-a",
                    fencing_token=acq["fencing_token"], target_host="198.51.100.20",
                    target_healthy=True, backup_age_sec=60,
                    authoritative_dns_ips=dns_ips, expected_source_ip=None,
                )
                self.assertFalse(gate["approved"], f"should fail-closed for {dns_ips}")
                self.assertEqual(gate["action"], "hold_for_manual_confirmation")
                self.assertIn(expected_reason, gate["blocking_reasons"])


if __name__ == "__main__":
    unittest.main()
