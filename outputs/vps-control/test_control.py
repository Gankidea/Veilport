"""Focused tests for credentials, host input and local API boundaries."""
import copy
import datetime
import http.client
import io
import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, Mock, MagicMock

import app
import remote


SCAN_LINE = "192.0.2.1 ssh-ed25519 dGVzdC1ob3N0LWtleQ==\n"
SCAN_FINGERPRINT = "SHA256:" + app.base64.b64encode(
    app.hashlib.sha256(b"test-host-key").digest()).decode().rstrip("=")


def state():
    return {
        "schema": 1, "name": "测试节点", "endpoint": "192.0.2.1", "port": 443,
        "sni": "www.microsoft.com", "private_key": "a" * 43, "public_key": "b" * 43,
        "short_id": "0123456789abcdef", "version": "v26.11.9",
        "users": [{"name": "用户", "id": "bc488ec7-2350-459e-abcb-66c95349a021", "enabled": True}],
    }


class IsolatedDirectoryRestoreTests(unittest.TestCase):
    def test_content_modes_rollback_new_file_and_link_boundaries(self):
        import restore_transaction as tx
        for failure in (None, "write", "health"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); target=root/"root"; (target/"etc/vps-control").mkdir(parents=True); (target/"etc/ssh").mkdir(parents=True)
                old=target/"etc/vps-control/state.json"; old.write_bytes(b"synthetic-old"); old.chmod(0o640)
                ssh=target/"etc/ssh/sshd_config"; ssh.write_bytes(b"synthetic-ssh")
                sentinel=root/"outside"; sentinel.write_bytes(b"synthetic-outside")
                entries={"etc/vps-control/state.json":(b"synthetic-new",0o600),"etc/vps-control/new.json":(b"synthetic-created",0o600)}
                class Backend(tx.IsolatedDirectoryBackend):
                    def verify(self, source, digest, target_id, members):
                        return target_id == self.target and set(members) == set(self.entries)
                    def apply(self, source, target_id, members):
                        self._write(members[0], self.entries[members[0]])
                        self._write(members[1], self.entries[members[1]])
                        if failure == "write": raise OSError("synthetic interruption")
                fd=os.open(target,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    backend=Backend(fd,"synthetic",entries,lambda:failure != "health")
                    blob=b"synthetic ciphertext"; result=tx.execute_restore(io.BytesIO(blob),hashlib.sha256(blob).hexdigest(),"synthetic","synthetic",list(entries),backend)
                    self.assertEqual(result["state"],"completed" if failure is None else "rolled_back")
                    if failure is None:
                        self.assertEqual(old.read_bytes(),b"synthetic-new"); self.assertEqual(old.stat().st_mode & 0o777,0o600)
                    else:
                        self.assertEqual(old.read_bytes(),b"synthetic-old"); self.assertEqual(old.stat().st_mode & 0o777,0o640)
                        self.assertFalse((target/"etc/vps-control/new.json").exists())
                    self.assertEqual(ssh.read_bytes(),b"synthetic-ssh"); self.assertEqual(sentinel.read_bytes(),b"synthetic-outside")
                    old.unlink(); old.symlink_to(sentinel)
                    with self.assertRaises(OSError): backend.snapshot("synthetic",["etc/vps-control/state.json"])
                finally: os.close(fd)


class RestoreExclusiveBoundaryTests(unittest.TestCase):
    def test_unproven_exclusivity_rejects_parent_and_file_changes(self):
        import restore_transaction as tx
        for scenario in ("parent_replaced", "inplace_modified"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); target=root/"target"; directory=target/"etc/vps-control"; directory.mkdir(parents=True)
                old=directory/"state.json"; old.write_bytes(b"synthetic-original")
                outside=root/"outside"; outside.mkdir(); sentinel=outside/"sentinel"; sentinel.write_bytes(b"synthetic-outside")
                ssh=target/"etc/ssh"; ssh.mkdir(); (ssh/"config").write_bytes(b"synthetic-ssh")
                fd=os.open(target,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    backend=tx.IsolatedDirectoryBackend(fd,"fixture",{"etc/vps-control/state.json":(b"synthetic-new",0o600)},lambda:True)
                    if scenario == "parent_replaced":
                        directory.rename(directory.with_name("old-dir")); directory.symlink_to(outside, target_is_directory=True)
                    else: old.write_bytes(b"concurrent-edit")
                    blob=b"synthetic ciphertext"
                    with self.assertRaisesRegex(ValueError,"未通过验真"):
                        tx.execute_restore(io.BytesIO(blob),hashlib.sha256(blob).hexdigest(),"fixture","fixture",["etc/vps-control/state.json"],backend)
                    self.assertEqual(sentinel.read_bytes(),b"synthetic-outside")
                    self.assertEqual((ssh/"config").read_bytes(),b"synthetic-ssh")
                    if scenario == "inplace_modified": self.assertEqual(old.read_bytes(),b"concurrent-edit")
                    else: self.assertEqual((directory.parent/"old-dir/state.json").read_bytes(),b"synthetic-original")
                finally: os.close(fd)


class RestoreConcurrentConflictTests(unittest.TestCase):
    def test_conflicts_during_apply_and_rollback_never_report_success(self):
        import restore_transaction as tx
        for stage in ("apply", "rollback"):
            for mutation in ("parent", "inplace"):
                with self.subTest(stage=stage, mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                    root=Path(tmp); target=root/"target"; directory=target/"etc/vps-control"; directory.mkdir(parents=True)
                    (directory/"first").write_bytes(b"old-first"); (directory/"second").write_bytes(b"old-second")
                    ssh=target/"etc/ssh"; ssh.mkdir(); (ssh/"config").write_bytes(b"synthetic-ssh")
                    outside=root/"outside"; outside.mkdir(); sentinel=outside/"sentinel"; sentinel.write_bytes(b"synthetic-outside")
                    names=["etc/vps-control/first", "etc/vps-control/second"]
                    entries={names[0]:(b"new-first",0o600), names[1]:(b"new-second",0o600)}
                    markers=[]
                    def inject():
                        markers.append(stage + ":" + mutation)
                        if mutation == "inplace": (directory/"second").write_bytes(b"concurrent-change")
                        else:
                            directory.rename(directory.with_name("moved")); directory.symlink_to(outside, target_is_directory=True)
                    class SyntheticBackend(tx.IsolatedDirectoryBackend):
                        def verify(self, source, digest, target_id, members): return True
                        def apply(self, source, target_id, members):
                            self._write(members[0], self.entries[members[0]])
                            if stage == "apply": inject()
                            self._write(members[1], self.entries[members[1]])
                        def rollback(self, snapshot, target_id, members):
                            if stage == "rollback": inject()
                            return super().rollback(snapshot, target_id, members)
                    fd=os.open(target,os.O_RDONLY|os.O_DIRECTORY)
                    try:
                        backend=SyntheticBackend(fd,"fixture",entries,lambda:False)
                        blob=b"synthetic"; result=tx.execute_restore(io.BytesIO(blob),hashlib.sha256(blob).hexdigest(),"fixture","fixture",names,backend)
                        self.assertEqual(markers,[stage+":"+mutation]); self.assertEqual(result["state"],"rollback_failed")
                        self.assertEqual(sentinel.read_bytes(),b"synthetic-outside")
                        self.assertEqual((ssh/"config").read_bytes(),b"synthetic-ssh")
                        if mutation == "inplace": self.assertEqual((directory/"second").read_bytes(),b"concurrent-change")
                        self.assertFalse(any(path.name.startswith(".vps-restore-") for path in (directory if mutation == "inplace" else directory.parent/"moved").iterdir()))
                    finally: os.close(fd)


class RestorePrivateSnapshotTests(unittest.TestCase):
    def test_original_mutation_does_not_change_private_readonly_snapshot(self):
        import restore_transaction as tx
        blob = b"synthetic ciphertext"; original = io.BytesIO(blob)
        class Backend:
            def verify(self, source, digest, target, names):
                self.source = source
                original.seek(0); original.write(b"changed")
                with self_test.assertRaises((OSError, io.UnsupportedOperation)):
                    source.write(b"x")
                source.seek(0); self_test.assertEqual(source.read(), blob)
                return True
            def snapshot(self, target, names): return {"ok": True}
            def verify_snapshot(self, snapshot, target, names): return True
            def apply(self, source, target, names): source.seek(0); self_test.assertEqual(source.read(), blob)
            def health(self, target): return True
        self_test = self; backend = Backend()
        result = tx.execute_restore(original, hashlib.sha256(blob).hexdigest(), "target", "target", ["etc/vps-control/state.json"], backend)
        self.assertEqual(result["state"], "completed")
        self.assertTrue(backend.source.closed)

    def test_snapshot_creation_failure_never_calls_backend(self):
        import restore_transaction as tx
        backend = Mock(); blob = b"synthetic ciphertext"
        with patch.object(tx.tempfile, "TemporaryDirectory", side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                tx.execute_restore(io.BytesIO(blob), hashlib.sha256(blob).hexdigest(), "target", "target", ["etc/vps-control/state.json"], backend)
        backend.verify.assert_not_called(); backend.apply.assert_not_called()


class RemoteStdinTransportTests(unittest.TestCase):
    def test_large_request_uses_stdin_not_command_argument(self):
        import shlex
        import subprocess
        from types import SimpleNamespace
        import host_store
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "remote.py").write_text("def run(req): return {'length':len(req['payload'])}\n")
            calls = []
            def transport(cmd, **kwargs):
                calls.append((cmd, kwargs["input"]))
                return subprocess.run([sys.executable, "-B"] + shlex.split(cmd[-1])[1:], **kwargs)
            ctx = SimpleNamespace(BASE=root, ssh_command=lambda host: ["synthetic-ssh"], subprocess=SimpleNamespace(run=transport))
            request = {"action":"restore", "payload":"x" * 160000}
            self.assertEqual(host_store.ssh_run(ctx, {"local":False}, request), {"length":160000})
            self.assertLess(len(calls[0][0][-1]), 200)
            self.assertGreater(len(calls[0][1]), 150000)


class RestoreTransactionTests(unittest.TestCase):
    def test_synthetic_transactions_preserve_ssh_and_rollback(self):
        import restore_transaction as tx
        class Backend:
            def __init__(self, root, failure): self.root=root; self.failure=failure; self.calls=[]
            def verify(self, source, digest, target, names): self.calls.append("verify"); return True
            def snapshot(self, target, names):
                self.calls.append("snapshot")
                if self.failure == "snapshot": raise RuntimeError("synthetic snapshot failure")
                return {name:(self.root/name).read_bytes() for name in names}
            def verify_snapshot(self, snap, target, names): self.calls.append("verify_snapshot"); return self.failure != "snapshot_invalid"
            def apply(self, source, target, names):
                self.calls.append("apply"); (self.root/names[0]).write_bytes(b"synthetic-new")
                if self.failure == "write": raise OSError("synthetic interrupted write")
            def health(self, target): self.calls.append("health"); return self.failure != "health"
            def rollback(self, snap, target, names):
                self.calls.append("rollback")
                if self.failure == "rollback": raise OSError("synthetic rollback failure")
                for name, value in snap.items(): (self.root/name).write_bytes(value)
            def verify_rollback(self, snap, target, names): return all((self.root/n).read_bytes() == v for n,v in snap.items())
        for failure, expected in ((None,"completed"), ("write","rolled_back"), ("health","rolled_back"), ("rollback","rollback_failed"), ("snapshot","exception"), ("snapshot_invalid","exception")):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); (root/"etc/vps-control").mkdir(parents=True); (root/"etc/ssh").mkdir(parents=True)
                (root/"etc/vps-control/state.json").write_bytes(b"synthetic-old"); (root/"etc/ssh/sshd_config").write_bytes(b"synthetic-ssh")
                backend=Backend(root, failure)
                if failure == "rollback": backend.health=lambda target: False
                blob=b"synthetic authenticated artifact"; digest=hashlib.sha256(blob).hexdigest()
                if expected == "exception":
                    with self.assertRaises(RuntimeError): tx.execute_restore(io.BytesIO(blob),digest,"fixture","fixture",["etc/vps-control/state.json"],backend)
                    self.assertNotIn("apply",backend.calls)
                else:
                    result=tx.execute_restore(io.BytesIO(blob),digest,"fixture","fixture",["etc/vps-control/state.json"],backend)
                    self.assertEqual(result["state"],expected)
                    if expected == "rolled_back": self.assertEqual((root/"etc/vps-control/state.json").read_bytes(),b"synthetic-old")
                self.assertEqual((root/"etc/ssh/sshd_config").read_bytes(),b"synthetic-ssh")
                with self.assertRaises(ValueError): tx.execute_restore(io.BytesIO(blob),digest,"fixture","fixture",["etc/ssh/sshd_config"],backend)
                with self.assertRaises(ValueError): tx.execute_restore(io.BytesIO(blob),digest,"fixture","other",["etc/vps-control/state.json"],backend)
                with self.assertRaises(ValueError): tx.execute_restore(io.BytesIO(blob+b"x"),digest,"fixture","fixture",["etc/vps-control/state.json"],backend)


class XrayStatsReadTests(unittest.TestCase):
    def test_query_never_requests_counter_reset(self):
        with patch.object(remote.subprocess, "run", return_value=Mock(returncode=0, stdout='{"stat": []}')) as run:
            remote.query_xray_stats()
            self.assertNotIn("-reset", run.call_args.args[0])
            self.assertNotIn("--reset", run.call_args.args[0])


class UsageAccountingTests(unittest.TestCase):
    def _patch(self, item):
        self.addCleanup(item.stop)
        return item.start()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        for name, path in (("ROOT", root), ("STATE", root / "state.json"),
                           ("CONFIG", root / "xray.json"), ("USAGE_FILE", root / "usage.json")):
            self._patch(patch.object(remote, name, path))
        self.node = remote.validate(dict(state(), monitor_enabled=True))
        self.uid = self.node["users"][0]["id"]
        self.stats = self._patch(patch.object(remote, "query_xray_stats"))
        self._patch(patch.object(remote, "query_user_online", return_value=0))
        self.stats.return_value = {self.uid: {"uplink": 50, "downlink": 300}}
        remote.collect_usage(self.node)
        remote.atomic(remote.STATE, self.node)

    def test_coverage_intervals_with_synthetic_samples(self):
        base = int(datetime.datetime(2026, 1, 1, 15, 50, tzinfo=datetime.timezone.utc).timestamp())
        remote.save_usage({"users": {}, "last_snapshot": {}, "hourly": {}, "daily": {}})
        def sample(at, value=None):
            self.stats.return_value = {} if value == "zero" else value
            with patch.object(remote.time, "time", return_value=at):
                remote.collect_usage(self.node)
            return remote.load_usage()
        self.assertEqual(sample(base, "zero")["coverage_intervals"], [[base, base]])
        self.assertEqual(sample(base + 600, "zero")["coverage_intervals"], [[base, base + 600]])
        self.assertEqual(sample(base + 1200, "zero")["coverage_intervals"], [[base, base + 1200]])
        self.assertEqual(len(sample(base + 2400, "zero")["coverage_intervals"]), 2)
        sample(base + 3000)
        self.assertEqual(len(sample(base + 3600, "zero")["coverage_intervals"]), 3)
        sample(base + 4200, {self.uid: {"uplink": 10, "downlink": 10}})
        reset = sample(base + 4800, {self.uid: {"uplink": 1, "downlink": 1}})
        self.assertEqual(reset["coverage_intervals"][-1], [base + 4800, base + 4800])
        self.assertEqual(sample(base + 100, {self.uid: {"uplink": 1, "downlink": 1}})["coverage_intervals"], [[base + 100, base + 100]])

    def test_coverage_retention_clips_old_intervals(self):
        now = int(datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc).timestamp())
        cutoff = int((remote.cst_dt(now).replace(hour=0, minute=0, second=0, microsecond=0) - datetime.timedelta(days=364)).timestamp())
        data = {"coverage_intervals": [[cutoff - 100, cutoff - 1], [cutoff - 10, cutoff + 10]], "daily": {}, "hourly": {}}
        remote.prune_usage_buckets(data, now)
        self.assertEqual(data["coverage_intervals"], [[cutoff, cutoff + 10]])

    def test_cross_midnight_allocation_and_gaps(self):
        start = int(datetime.datetime(2026, 1, 1, 15, 55, tzinfo=datetime.timezone.utc).timestamp())
        for before, after, gap, reset in ((0, 20, False, False), (0, 0, False, False),
                                           (0, 20, True, False), (20, 3, False, True)):
            with self.subTest(before=before, after=after, gap=gap, reset=reset):
                remote.save_usage({"users": {}, "last_snapshot": {}, "hourly": {}, "daily": {}})
                def sample(at, value):
                    self.stats.return_value = None if value is None else {self.uid: {"uplink": value, "downlink": 0}}
                    with patch.object(remote.time, "time", return_value=at):
                        remote.collect_usage(self.node)
                sample(start - 600, before)
                sample(start, before)
                if gap:
                    sample(start + 300, None)
                sample(start + 600, after)
                data = remote.load_usage()
                expected_spans = {self.uid: [["2026-01-01", "2026-01-02"]]} if (after and (gap or reset)) else {}
                self.assertEqual(data["allocation_spans"], expected_spans)
                self.assertEqual(sum(row[self.uid]["uplink"] for row in data["daily"].values() if self.uid in row), before + (after if reset else after - before))
                if gap or reset:
                    self.assertEqual(data["coverage_intervals"][-1], [start + 600, start + 600])
                summary, _ = remote.build_usage_summary(self.node, data, {}, start + 600)
                self.assertEqual(summary["daily_retention"]["allocation_spans"], data["allocation_spans"])
                self.assertEqual(summary["daily_retention"]["now_ts"], start + 600)
                self.assertEqual(summary["last_30d"]["uplink"], before + (after if reset else after - before))

    def test_apply_anchors_snapshot_times_without_polluting_history(self):
        t0 = int(datetime.datetime(2026, 3, 10, 4, 0, tzinfo=datetime.timezone.utc).timestamp())
        remote.save_usage({
            "users": {self.uid: {"uplink": 100, "downlink": 200, "last_seen": t0}},
            "last_snapshot": {self.uid: {"uplink": 100, "downlink": 200}},
            "snapshot_times": {self.uid: t0},
            "coverage_intervals": [[t0 - 86400, t0]],
            "coverage_last": t0,
            "allocation_version": 1,
            "allocation_known_from": "2026-01-01",
            "allocation_spans": {},
            "hourly": {},
            "daily": {"2026-03-09": {self.uid: {"uplink": 100, "downlink": 200}}},
        })
        self.stats.return_value = {self.uid: {"uplink": 100, "downlink": 200}}
        with patch.object(remote, "command"), \
                patch.object(remote, "status", return_value={}), \
                patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                patch.object(remote.socket, "create_connection", return_value=MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False)), \
                patch.object(remote.time, "sleep"), \
                patch.object(remote.time, "time", return_value=t0 + 60):
            remote.apply(self.node)
        after_apply = remote.load_usage()
        self.assertEqual(after_apply["allocation_known_from"], "2026-01-01")
        self.assertEqual(after_apply["snapshot_times"].get(self.uid), t0 + 60)
        # First traffic sample after restart must NOT overwrite historical allocation_known_from
        self.stats.return_value = {self.uid: {"uplink": 15, "downlink": 35}}
        with patch.object(remote.time, "time", return_value=t0 + 660):
            remote.collect_usage(self.node)
        final_data = remote.load_usage()
        self.assertEqual(final_data["allocation_known_from"], "2026-01-01")
        self.assertEqual(final_data["allocation_spans"], {})

    def test_single_user_reset_does_not_pollute_other_users_or_coverage(self):
        uid_b = "22222222-2222-4222-8222-222222222222"
        self.node["users"].append({"id": uid_b, "name": "家人", "enabled": True, "monitor": True, "subscription_token": "B" * 43})
        t0 = int(datetime.datetime(2026, 3, 10, 4, 0, tzinfo=datetime.timezone.utc).timestamp())
        remote.save_usage({
            "users": {
                self.uid: {"uplink": 50, "downlink": 100, "last_seen": t0},
                uid_b: {"uplink": 80, "downlink": 160, "last_seen": t0},
            },
            "last_snapshot": {self.uid: {"uplink": 50, "downlink": 100}, uid_b: {"uplink": 80, "downlink": 160}},
            "snapshot_times": {self.uid: t0, uid_b: t0},
            "coverage_intervals": [[t0 - 86400, t0]],
            "coverage_last": t0,
            "allocation_version": 1,
            "allocation_known_from": "2026-01-01",
            "allocation_spans": {self.uid: [["2026-03-08", "2026-03-09"]], uid_b: [["2026-03-05", "2026-03-06"]]},
            "hourly": {},
            "daily": {"2026-03-09": {self.uid: {"uplink": 50, "downlink": 100}, uid_b: {"uplink": 80, "downlink": 160}}},
        })
        self.stats.return_value = {self.uid: {"uplink": 50, "downlink": 100}, uid_b: {"uplink": 80, "downlink": 160}}
        with patch.object(remote.time, "time", return_value=t0 + 120):
            remote.reset_usage_data(self.node, self.uid)
        data = remote.load_usage()
        self.assertEqual(data["users"][self.uid]["uplink"], 0)
        self.assertEqual(data["users"][uid_b]["uplink"], 80)
        self.assertEqual(data["coverage_intervals"], [[t0 - 86400, t0]])
        self.assertEqual(data["coverage_last"], t0)
        self.assertEqual(data["allocation_known_from"], "2026-01-01")
        self.assertEqual(data["snapshot_times"][uid_b], t0)
        self.assertEqual(data["snapshot_times"][self.uid], t0 + 120)
        self.assertEqual(data["allocation_spans"], {uid_b: [["2026-03-05", "2026-03-06"]]})

    def test_per_user_cross_midnight_isolation_and_normal_vs_gap(self):
        uid_b = "22222222-2222-4222-8222-222222222222"
        self.node["users"].append({"id": uid_b, "name": "家人", "enabled": True, "monitor": True, "subscription_token": "B" * 43})
        start = int(datetime.datetime(2026, 1, 1, 15, 55, tzinfo=datetime.timezone.utc).timestamp())
        remote.save_usage({"users": {}, "last_snapshot": {}, "hourly": {}, "daily": {}})
        def sample(at, val_a, val_b):
            self.stats.return_value = {self.uid: {"uplink": val_a, "downlink": 0}, uid_b: {"uplink": val_b, "downlink": 0}}
            with patch.object(remote.time, "time", return_value=at):
                remote.collect_usage(self.node)
        # Normal 10-min cross-midnight: neither user marked uncertain
        sample(start - 1200, 0, 0)
        sample(start - 600, 10, 10)
        sample(start, 10, 10)
        sample(start + 600, 30, 25)
        self.assertEqual(remote.load_usage()["allocation_spans"], {})
        # Next midnight with >900s gap: only user A has delta -> only user A gets span
        day2_start = start + 86400
        sample(day2_start - 1200, 30, 25)
        sample(day2_start + 600, 50, 25)
        self.assertEqual(remote.load_usage()["allocation_spans"], {self.uid: [["2026-01-02", "2026-01-03"]]})

    def test_load_usage_sanitizes_corrupt_metadata_types(self):
        remote.USAGE_FILE.write_text(json.dumps({
            "users": {self.uid: {"uplink": 10, "downlink": 20, "last_seen": 1}},
            "last_snapshot": "bad",
            "reset_at": "bad",
            "hourly": [],
            "daily": "bad",
            "coverage_intervals": ["bad", [10, 5], [100, 200]],
            "snapshot_times": {self.uid: "bad", "ok": 123},
            "allocation_spans": [["2026-01-01", "2026-01-02"], ["bad"], ["2026-01-05", "2026-01-01"]],
            "coverage_last": "bad",
            "allocation_known_from": 12345,
        }))
        loaded = remote.load_usage()
        self.assertEqual(loaded["coverage_intervals"], [[100, 200]])
        self.assertEqual(loaded["snapshot_times"], {"ok": 123})
        self.assertEqual(loaded["allocation_spans"], {"*": [["2026-01-01", "2026-01-02"]]})
        self.assertIsNone(loaded["coverage_last"])
        self.assertIsNone(loaded["allocation_known_from"])
        remote.prune_usage_buckets(loaded, int(datetime.datetime(2026, 2, 1, tzinfo=datetime.timezone.utc).timestamp()))

    def test_legacy_coverage_does_not_claim_precise_allocation(self):
        data = {"users": {}, "hourly": {}, "daily": {}, "coverage_intervals": [[1, 2000000000]]}
        summary, _ = remote.build_usage_summary(self.node, data, {}, 1800000000)
        self.assertEqual(summary["daily_retention"]["intervals"], [])
        self.assertIsNone(summary["daily_retention"]["allocation_spans"])

    def test_frontend_allocation_boundaries(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js unavailable")
        script = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const src = fs.readFileSync(process.argv[1], 'utf8');
const ctx = {Date: class extends Date { static now() { return Date.parse('2026-02-01T04:00:00Z'); } }, Number, Object, Array,
  sampleFailed: () => false, formatBytes: n => String(n)};
vm.createContext(ctx);
vm.runInContext(src.slice(src.indexOf('const ISO_DATE_RE'), src.indexOf('function renderUsageDashboard(')), ctx);
// Legacy array format backward compatibility
const e = [{state:'ok', usage_summary:{daily_retention:{allocation_known_from:'2025-01-01', allocation_spans:[['2026-01-02','2026-01-03']]}}}];
assert(ctx.usageAllocationUncertain(e, '2026-01-02', '2026-01-02'));
assert(ctx.usageAllocationUncertain(e, '2026-01-03', '2026-01-03'));
assert(!ctx.usageAllocationUncertain(e, '2026-01-02', '2026-01-03'));
assert(ctx.usageAllocationUncertain(e, '2026-01-03', '2026-02-01'));
assert(!ctx.usageAllocationUncertain(e, '2026-01-02', '2026-02-01'));
assert(!ctx.usageAllocationUncertain(e, '2026-01-04', '2026-02-01'));
assert(ctx.usageAllocationUncertain([{usage_summary:{daily_retention:{}}}], '2026-01-01', '2026-01-03'));
// Per-uid allocation_spans isolation
const ePerUser = [{state:'ok', usage_summary:{daily_retention:{
  allocation_known_from:'2025-01-01',
  allocation_spans:{'u1':[['2026-01-02','2026-01-03']]},
  intervals:[[Date.parse('2026-01-01T00:00:00+08:00')/1000, Date.parse('2026-02-01T12:00:05+08:00')/1000]],
  sample_max_gap:900, max_date:'2026-02-01', now_ts: Date.parse('2026-02-01T12:00:05+08:00')/1000,
}}}];
assert(ctx.usageAllocationUncertain(ePerUser, '2026-01-02', '2026-01-02', 'u1'));
assert(!ctx.usageAllocationUncertain(ePerUser, '2026-01-02', '2026-01-02', 'u2'));
// Server now_ts prevents false negative when VPS clock is 5s ahead of browser clock
assert(ctx.usageCoverage(ePerUser, '2026-02-01', '2026-02-01'));
// Weekly aggregation recomputes [weekStart, weekEnd] so intra-week span does not falsely flag whole week
const days = [];
for (let i = 0; i < 7; i++) {
  const k = ctx.usageShift('2026-01-01', i);
  days.push({key: k, label: k.slice(5), uplink: 1, downlink: 1, total: 2, missing: ctx.usageAllocationUncertain(ePerUser, k, k, 'u1')});
}
assert(days[1].missing && days[2].missing);
const weeks = ctx.usageWeekly(days, ePerUser, 'u1');
assert.strictEqual(weeks.length, 1);
assert.strictEqual(weeks[0].missing, false);
// Single-day span (a === b): uncertain whenever a falls inside [start, end], certain when outside
const eSingleDay = [{usage_summary: {daily_retention: {allocation_known_from: '2026-01-01', allocation_spans: {u1: [['2026-01-05', '2026-01-05']]}}}}];
assert.strictEqual(ctx.usageAllocationUncertain(eSingleDay, '2026-01-01', '2026-01-07', 'u1'), true);
assert.strictEqual(ctx.usageAllocationUncertain(eSingleDay, '2026-01-05', '2026-01-05', 'u1'), true);
assert.strictEqual(ctx.usageAllocationUncertain(eSingleDay, '2026-01-06', '2026-01-07', 'u1'), false);
assert.strictEqual(ctx.usageAllocationUncertain(eSingleDay, '2026-01-01', '2026-01-04', 'u1'), false);
assert.strictEqual(ctx.usageAllocationUncertain(eSingleDay, '2026-01-01', '2026-01-07', 'u2'), false);
// Invalid date guard never throws RangeError
assert.strictEqual(ctx.isValidIsoDate('2026-02-31'), false);
assert.strictEqual(ctx.isValidIsoDate('not-a-date'), false);
assert.strictEqual(ctx.usageShift('invalid', -1), '2026-01-31');
assert(ctx.usageDisplay(20, true, true).includes('归属不确定'));
assert.strictEqual(ctx.usageDisplay(20, true, false), '20');
assert(src.includes("usageAllocationUncertain(selectedEntries, s.key, s.key, usageUserFilter)"));
"""
        result = subprocess.run([node, "-e", script, str(app.BASE / "web" / "ui-usage.js")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_sample_never_recounts_existing_bytes(self):
        self.stats.return_value = {}
        missing = remote.collect_usage(self.node)
        self.stats.return_value = {self.uid: {"uplink": 75, "downlink": 420}}
        sample = remote.collect_usage(self.node)[self.uid]
        self.assertEqual((sample["uplink"], sample["downlink"]), (75, 420))
        self.assertFalse(missing[self.uid]["sample_ok"])
        self.assertTrue(sample["sample_ok"])

    def test_reset_requires_live_baseline_but_paused_user_can_clear(self):
        before = remote.USAGE_FILE.read_bytes()
        for value in (None, {}, {self.uid: {"uplink": 50}}):
            self.stats.return_value = value
            with self.assertRaisesRegex(ValueError, "清零"):
                remote.reset_usage_data(self.node, self.uid)
            self.assertEqual(remote.USAGE_FILE.read_bytes(), before)
        self.node["users"][0]["monitor"] = False
        remote.reset_usage_data(self.node, self.uid)
        self.assertEqual(remote.load_usage()["users"][self.uid]["downlink"], 0)

    def test_read_only_usage_summary_uses_same_live_sample(self):
        self.stats.return_value[self.uid]["downlink"] += 90
        data = remote.load_usage()
        remote.collect_usage(self.node, persist=False, data=data)
        summary, recent = remote.build_usage_summary(self.node, data, {})
        self.assertEqual(summary["all_time"]["total"], 440)
        self.assertEqual(recent[self.uid]["today_total"], 440)
        self.assertEqual(remote.load_usage()["users"][self.uid]["downlink"], 300)

    def test_status_dispatch_preserves_sampling_and_readonly_mode(self):
        with patch.object(remote.os, "geteuid", return_value=0), patch.object(remote, "status", return_value={}) as status:
            remote.run({"action": "status"})
            status.assert_called_once_with()
            status.reset_mock()
            remote.run({"action": "status_readonly"})
            status.assert_called_once_with(persist_usage=False)

    def test_readonly_sampling_does_not_write_or_reset_counters(self):
        before = remote.USAGE_FILE.read_bytes()
        self.stats.return_value[self.uid]["downlink"] += 90
        remote.collect_usage(self.node, persist=False)
        self.assertEqual(remote.USAGE_FILE.read_bytes(), before)
        remote.collect_usage(self.node, persist=True)
        self.assertNotEqual(remote.USAGE_FILE.read_bytes(), before)

    def test_actual_readonly_status_does_not_write_samples(self):
        from contextlib import ExitStack
        original_read = Path.read_text
        def read(path, *args, **kwargs):
            if str(path) == "/proc/meminfo": return "MemTotal: 100 kB\nMemAvailable: 50 kB\n"
            if str(path) == "/proc/uptime": return "123 0"
            return original_read(path, *args, **kwargs)
        before = remote.USAGE_FILE.read_bytes()
        self.stats.return_value[self.uid]["downlink"] += 90
        with ExitStack() as stack:
            for obj, attr, value in ((remote.os, "geteuid", lambda: 0),
                    (Path, "read_text", read),
                    (remote, "network_settings", lambda: {}),
                    (remote, "cert_summary", lambda: None),
                    (remote, "infra_summary", lambda: {}),
                    (remote, "public_node_addresses", lambda: {}),
                    (remote.os, "getloadavg", lambda: (0, 0, 0)),
                    (remote.platform, "freedesktop_os_release", lambda: {"PRETTY_NAME": "synthetic"}),
                    (remote.subprocess, "run", lambda *a, **k: Mock(returncode=0))):
                stack.enter_context(patch.object(obj, attr, value))
            result = remote.run({"action": "status_readonly"})
        self.assertEqual(remote.USAGE_FILE.read_bytes(), before)
        self.assertEqual(result["usage_summary"]["all_time"]["total"], 440)

    def test_readonly_transport_entrypoints_and_no_fallback(self):
        import base64
        import io
        from contextlib import ExitStack, redirect_stdout

        helper_template = (app.BASE.parent / "vps-backup" / "bootstrap_service.py").read_text()
        helper = helper_template.split('helper.write_text("""', 1)[1].split('""")', 1)[0]
        helper = helper.replace("/run/vps-control.lock", str(remote.ROOT / "helper.lock"))
        old_path = sys.path[:]
        original_read = Path.read_text
        def fake_read(path, *args, **kwargs):
            if str(path) == "/proc/meminfo": return "MemTotal: 100 kB\nMemAvailable: 50 kB\n"
            if str(path) == "/proc/uptime": return "123 0"
            return original_read(path, *args, **kwargs)
        before = remote.USAGE_FILE.read_bytes()
        self.stats.return_value[self.uid]["downlink"] += 90
        calls = []
        mode = "success"
        def transport(cmd, **kwargs):
            nonlocal mode
            if cmd[0] == "systemctl": return Mock(returncode=0)
            calls.append(cmd)
            if mode == "failure": return Mock(returncode=1, stderr="synthetic failure", stdout="")
            out = io.StringIO()
            if cmd[0] == "sudo":
                request = json.loads(kwargs["input"])
                self.assertEqual(request["action"], "status_readonly")
                if mode == "old": return Mock(returncode=0, stderr="", stdout=json.dumps({"ok": False, "error": "不支持的操作"}))
                with patch.object(sys, "stdin", io.StringIO(json.dumps(request))), redirect_stdout(out):
                    exec(compile(helper, "synthetic-helper", "exec"), {})
            else:
                self.assertEqual(cmd[0], "synthetic-ssh")
                encoded, request_raw = kwargs["input"].split("\n", 1)
                request = json.loads(request_raw)
                self.assertEqual(request["action"], "status_readonly")
                if mode == "old": return Mock(returncode=0, stderr="", stdout=json.dumps({"ok": False, "error": "不支持的操作"}))
                script = base64.b64decode(encoded).decode()
                marker = "\nimport base64, json, sys\ntry:\n"
                source, suffix = script.rsplit(marker, 1)
                ns = {"__name__": "synthetic_remote"}
                exec(compile(source, "synthetic-remote", "exec"), ns)
                ns.update(ROOT=remote.ROOT, STATE=remote.STATE, USAGE_FILE=remote.USAGE_FILE,
                          network_settings=lambda: {}, cert_summary=lambda: None,
                          infra_summary=lambda: {}, public_node_addresses=lambda: {},
                          query_xray_stats=lambda: self.stats.return_value, query_user_online=lambda uid: 0,
                          query_all_online_counts=lambda uids, **kw: {uid: 0 for uid in uids})
                with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(request_raw.encode()))), redirect_stdout(out):
                    exec(compile(marker + suffix, "synthetic-wrapper", "exec"), ns)
            return Mock(returncode=0, stderr="", stdout=out.getvalue())
        try:
            with ExitStack() as stack:
                for obj, attr, value in ((remote.os, "geteuid", lambda: 0), (Path, "read_text", fake_read),
                        (remote, "network_settings", lambda: {}), (remote, "cert_summary", lambda: None),
                        (remote, "infra_summary", lambda: {}), (remote, "public_node_addresses", lambda: {}),
                        (remote, "query_all_online_counts", lambda uids, **kw: {uid: 0 for uid in uids}),
                        (remote.os, "getloadavg", lambda: (0, 0, 0)),
                        (remote.platform, "freedesktop_os_release", lambda: {"PRETTY_NAME": "synthetic"}),
                        (app, "STATUS_READONLY_CACHE_TTL_SEC", 0),
                        (app, "ssh_command", lambda host: ["synthetic-ssh"]), (app.subprocess, "run", transport)):
                    stack.enter_context(patch.object(obj, attr, value))
                app.invalidate_host_caches()
                for local in (True, False):
                    host = {"id": "fixture", "local": local}
                    with patch.object(app, "host_by_id", return_value=host):
                        mode = "success"; calls.clear()
                        result = app.action({"host_id": "fixture", "action": "status_readonly"})
                        self.assertEqual(result["usage_summary"]["all_time"]["total"], 440)
                        self.assertEqual(len(calls), 1)
                        self.assertEqual(remote.USAGE_FILE.read_bytes(), before)
                        for mode in ("old", "failure"):
                            calls.clear()
                            with self.assertRaises(RuntimeError): app.action({"host_id": "fixture", "action": "status_readonly"})
                            self.assertEqual(len(calls), 1)
                            self.assertEqual(remote.USAGE_FILE.read_bytes(), before)
        finally:
            sys.path[:] = old_path

    def test_daily_retention_and_thirty_day_summary_across_year(self):
        now = int(datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc).timestamp())
        today = remote.cst_dt(now)
        def day(offset):
            return (today - datetime.timedelta(days=offset)).strftime("%Y-%m-%d")
        data = {"daily": {day(i): {self.uid: {"uplink": 1, "downlink": 2}}
                          for i in (0, 1, 29, 30, 364, 365)},
                "hourly": {}, "users": {}, "reset_at": 42}
        remote.prune_usage_buckets(data, now)
        self.assertIn(day(364), data["daily"])
        self.assertNotIn(day(365), data["daily"])
        summary, recent = remote.build_usage_summary(self.node, data, {}, now)
        self.assertEqual(summary["last_30d"], {"uplink": 3, "downlink": 6, "total": 9})
        self.assertEqual(recent[self.uid]["last_30d_total"], 9)
        self.assertEqual([row["key"] for row in summary["series_daily"]], sorted(data["daily"]))
        self.assertNotIn("min_date", summary["daily_retention"])
        self.assertEqual(summary["daily_retention"]["now_ts"], now)
        self.assertFalse(summary["daily_retention"]["coverage_known"])
        self.assertEqual(summary["daily_retention"]["retention_start"], day(364))
        self.assertEqual(summary["daily_retention"]["retention_days"], 365)
        self.assertEqual(summary["daily_retention"]["max_date"], day(0))

    def apply_node(self, node, reject=False):
        with patch.object(remote, "status", return_value={}), patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam"), patch.object(remote.time, "sleep"), \
                patch.object(remote.socket, "create_connection"), patch.object(remote, "command") as command:
            if reject:
                command.side_effect = RuntimeError("invalid candidate")
            remote.apply(node)

    def test_disabling_monitor_collects_tail_and_resuming_counts_new_bytes(self):
        self.stats.return_value[self.uid]["downlink"] = 500
        self.apply_node(dict(self.node, monitor_enabled=False))
        self.assertEqual(remote.load_usage()["users"][self.uid]["downlink"], 500)
        self.stats.return_value = {}
        self.apply_node(self.node)
        self.stats.return_value = {self.uid: {"uplink": 5, "downlink": 50}}
        self.assertEqual(remote.collect_usage(self.node)[self.uid]["downlink"], 550)

    def test_disabling_individual_monitor_keeps_history_without_counting_paused_bytes(self):
        self.stats.return_value[self.uid]["downlink"] = 500
        paused = dict(self.node, users=[dict(self.node["users"][0], monitor=False)])
        self.apply_node(paused)
        self.stats.return_value[self.uid]["downlink"] = 800
        self.assertEqual(remote.collect_usage(paused)[self.uid]["downlink"], 500)
        self.apply_node(self.node)
        self.stats.return_value = {self.uid: {"uplink": 5, "downlink": 50}}
        self.assertEqual(remote.collect_usage(self.node)[self.uid]["downlink"], 550)

    def test_deleted_usage_only_pruned_after_successful_apply(self):
        other = dict(self.node["users"][0], id="11111111-1111-4111-8111-111111111111")
        replacement = dict(self.node, users=[other])
        with self.assertRaises(RuntimeError):
            self.apply_node(replacement, reject=True)
        self.assertIn(self.uid, remote.load_usage()["users"])
        self.apply_node(replacement)
        self.assertNotIn(self.uid, remote.USAGE_FILE.read_text())



class ControlTests(unittest.TestCase):
    def test_freedom_ipv4_strategy_keeps_legacy_xray_configs(self):
        node = state()
        with patch.object(remote, "listener", return_value={"listen": "127.0.0.1", "port": 443}):
            legacy = remote.render(dict(node, version="v25.8.3"))
            modern = remote.render(dict(node, version="v26.11.9"))
        for ob in legacy["outbounds"][:2]:
            ob["streamSettings"] = {"sockopt": ob.pop("settings")}
        self.assertEqual(legacy, modern)

    def test_disabled_user_is_not_authorized(self):
        s = state()
        s["users"][0]["enabled"] = False
        self.assertEqual(remote.render(remote.validate(s))["inbounds"][0]["settings"]["users"], [])

    def test_invalid_backup_is_rejected(self):
        variants = []
        for key, value in [("port", 22), ("port", 99999), ("private_key", None),
                           ("endpoint", "-oProxyCommand=bad"), ("version", "../../escape")]:
            s = state()
            s[key] = value
            variants.append(s)
        s = state()
        s["users"].append(copy.deepcopy(s["users"][0]))
        variants.append(s)
        for item in variants + [[], "bad"]:
            with self.subTest(item=item):
                with self.assertRaises(ValueError):
                    remote.validate(item)

    def test_share_link_and_test_client_preserve_credentials(self):
        s = state()
        uri = app.share_uri(s, s["users"][0])
        self.assertIn("security=reality", uri)
        self.assertIn("pbk=" + s["public_key"], uri)
        self.assertNotIn(s["private_key"], uri)
        cfg = app.client_config(s, s["users"][0], 12345)
        self.assertEqual(cfg["outbounds"][0]["settings"]["id"], s["users"][0]["id"])
        self.assertEqual(cfg["inbounds"][0]["listen"], "127.0.0.1")

    def test_host_cannot_inject_ssh_options(self):
        with tempfile.NamedTemporaryFile() as key:
            good = {"name": "测试", "host": "192.0.2.1", "port": 22,
                    "user": "root", "identity": key.name}
            for field, value in [("host", "-oProxyCommand=bad"), ("user", "root;bad"),
                                 ("port", 99999)]:
                with self.subTest(field=field):
                    with self.assertRaises(ValueError):
                        app.validate_host(dict(good, **{field: value}))

    def test_bootstrap_password_is_not_saved_in_host_or_command(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = {"name": "测试", "host": "192.0.2.1", "port": 22,
                   "user": "root", "identity": "", "password": "one-time-test-password",
                   "host_key_fingerprint": f"256 {SCAN_FINGERPRINT} fixture (ED25519)"}
            run_command = app.subprocess.run
            result = unittest.mock.Mock(returncode=0, stdout=SCAN_LINE, stderr="")

            def run_bootstrap(args, **kwargs):
                if args[0] == "ssh-keygen":
                    return run_command(args, **kwargs)
                return result

            with patch.object(app, "DATA", app.Path(directory)), \
                    patch.object(app.subprocess, "run", side_effect=run_bootstrap) as run, \
                    patch.object(app, "ssh_run", return_value={"installed": False}):
                host = app.prepare_host(raw)
            self.assertTrue(app.Path(host["identity"]).is_file())
            self.assertNotIn("password", host)
            self.assertEqual([call.args[0][0] for call in run.call_args_list],
                             ["ssh-keyscan", "ssh-keygen", "ssh"])
            self.assertIn("HostKeyAlias=" + host["host_key_alias"], run.call_args.args[0])
            helper_env = run.call_args.kwargs["env"]
            helper = run_command([sys.executable, helper_env["SSH_ASKPASS"]],
                                 env=helper_env, capture_output=True, text=True, check=True)
            self.assertEqual(helper.stdout.rstrip("\n"), raw["password"])
            for call in run.call_args_list:
                self.assertNotIn(raw["password"], str(call.args))

    def test_existing_identity_does_not_use_password(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.NamedTemporaryFile() as key:
            raw = {"name": "测试", "host": "192.0.2.1", "port": 22, "user": "root",
                   "identity": key.name, "password": "one-time-test-password",
                   "host_key_fingerprint": SCAN_FINGERPRINT}
            result = unittest.mock.Mock(returncode=0, stdout=SCAN_LINE, stderr="")
            with patch.object(app, "DATA", app.Path(directory)), \
                    patch.object(app.subprocess, "run", return_value=result) as run, \
                    patch.object(app, "ssh_run", return_value={"installed": False}):
                host = app.prepare_host(raw)
            self.assertNotIn("password", host)
            self.assertIn("HostKeyAlias=" + host["host_key_alias"], app.ssh_command(host))
            for call in run.call_args_list:
                self.assertNotIn(raw["password"], str(call.args))

    def test_unverified_bootstrap_revokes_its_own_key(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)):
            generated = app.generate_host_key()
            identity = Path(generated["identity"])
            raw = {"name": "测试", "host": "192.0.2.1", "port": 22, "user": "root",
                   "password": "one-time-test-password", "host_key_fingerprint": SCAN_FINGERPRINT}
            with patch.object(app, "verify_host_fingerprint"), \
                    patch.object(app, "generate_host_key", return_value=generated), \
                    patch.object(app.subprocess, "run", return_value=unittest.mock.Mock(returncode=0)), \
                    patch.object(app, "ssh_run", side_effect=RuntimeError("状态检查失败")), \
                    patch.object(app, "revoke_managed_key") as revoke:
                with self.assertRaisesRegex(RuntimeError, "本次公钥授权已撤销"):
                    app.prepare_host(raw)
            revoke.assert_called_once()
            self.assertFalse(identity.exists())
            self.assertFalse(identity.with_suffix(".pub").exists())

    def test_enrollment_detects_website_independently_of_inventory_size(self):
        for states, role, sites in [
            ([], 'first', []), (['absent'], 'first', []), (['unknown'], 'unknown', []),
            (['absent', 'installed', 'unknown'], 'add', ['1']),
        ]:
            hosts = [dict(id=str(i), host_key_alias='fixed') for i in range(len(states))]
            def inspect(host, request):
                self.assertEqual(request, {'action': 'website_presence'})
                return {'presence': states[int(host['id'])]}
            with patch.object(app, 'load_hosts', return_value={'hosts':hosts}), patch.object(app, 'ssh_run', side_effect=inspect):
                self.assertEqual(app.enrollment_sites(), {'role':role, 'sites':sites})

    def test_enrollment_progress_persists_and_can_be_dismissed(self):
        # A page refresh or dropped SSH must not lose which VPS was just enrolled.
        # The in-progress marker lives on the host record so the panel can recover it.
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)):
            app.save_hosts({"hosts": [
                {"id": "local1", "name": "本机", "host": "198.51.100.1", "port": 2222,
                 "user": "root", "identity": "", "local": True},
                {"id": "new1", "name": "新机", "host": "198.51.100.9", "port": 22,
                 "user": "root", "identity": "/tmp/k", "host_key_alias": "fixed",
                 "enrollment": {"active": True, "role": "first"}},
            ]})
            # Loading the inventory keeps the marker so a reopened page finds the target.
            loaded = app.load_hosts()["hosts"]
            self.assertEqual(loaded[1]["enrollment"], {"active": True, "role": "first"})
            # Finishing (or moving to the next VPS) clears only that host's marker.
            after = app.manage_hosts({"op": "enrollment_dismiss", "host_id": "new1"})
            self.assertNotIn("enrollment", next(h for h in after["hosts"] if h["id"] == "new1"))
            self.assertEqual([h["id"] for h in after["hosts"]], ["local1", "new1"])
            # Dismissing an unknown or already-clean host is a harmless no-op.
            app.manage_hosts({"op": "enrollment_dismiss", "host_id": "new1"})
            app.manage_hosts({"op": "enrollment_dismiss", "host_id": "missing"})

    def test_web_terminal_marks_dead_when_process_exited(self):
        # 主进程退出后 poll 应报 alive=False,前端可重新开始(不再"已在运行")
        class ExitedProc:
            def poll(self): return 0
        app.TERMINAL.update(proc=ExitedProc(), master=None, buffer="x", alive=True)
        try:
            self.assertFalse(app.terminal_poll(0)["alive"])
        finally:
            app.TERMINAL.update(proc=None, master=None, buffer="", alive=False)

    def test_web_terminal_windows_rejected_and_poll_incremental(self):
        with patch.object(app.platform, "system", return_value="Windows"):
            with self.assertRaisesRegex(ValueError, "Windows"):
                app.terminal_start()
        app.TERMINAL.update(buffer="abc def", alive=True)
        try:
            r = app.terminal_poll(0)
            self.assertEqual(r["output"], "abc def")
            self.assertEqual(r["offset"], 7)
            self.assertEqual(app.terminal_poll(4)["output"], "def")
        finally:
            app.TERMINAL.update(buffer="", alive=False, proc=None, master=None)
        with self.assertRaisesRegex(ValueError, "未运行"):
            app.terminal_input("x\n")

    def test_find_working_key_returns_the_authorized_local_key(self):
        # 关闭密码的旧机:自动遍历本机私钥,返回能登入的那把,按规律命名 key-* id_*
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)), \
                patch.object(app.Path, "home", return_value=Path(folder)):
            keys = Path(folder) / "keys"; keys.mkdir()
            good = keys / "key-aaaaaaaaaaaaaaaa"; good.write_text("k"); good.chmod(0o600)
            bad = keys / "key-bbbbbbbbbbbbbbbb"; bad.write_text("k"); bad.chmod(0o600)
            host = {"host": "192.0.2.1", "port": 22, "user": "root", "host_key_alias": "pin"}
            def fake_run(cmd, **kw):
                joined = " ".join(cmd)
                return Mock(returncode=0 if "key-aaaaaaaaaaaaaaaa" in joined else 255)
            with patch.object(app.subprocess, "run", side_effect=fake_run):
                found = app.find_working_key(host)
            self.assertIsNotNone(found)
            self.assertIn("key-aaaaaaaaaaaaaaaa", found)

    def test_managed_key_auto_relocates_after_project_move(self):
        # The management host may differ and the project may move; a managed key must be
        # found by filename in the current data dir, not by a stale absolute path.
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)):
            keys = Path(folder) / "keys"; keys.mkdir()
            key = keys / "key-0123456789abcdef"; key.write_text("k"); key.chmod(0o600)
            stale = "/old/project/outputs/vps-control/.local/keys/key-0123456789abcdef"
            app.save_hosts({"hosts": [{"id": "h", "name": "n", "host": "192.0.2.1",
                                       "port": 22, "user": "root", "identity": stale}]})
            loaded = app.load_hosts()["hosts"][0]
            self.assertEqual(Path(loaded["identity"]).resolve(), key.resolve())
            self.assertTrue(loaded.get("managed_identity"))
            self.assertEqual(app.managed_key_path(loaded).resolve(), key.resolve())

    def test_grant_source_must_be_a_detected_website(self):
        # The grant source must be an actually-installed website, not just any pinned
        # host (node-only, stopped, or partial install). Never trust the client's pick.
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)):
            app.save_hosts({"hosts": [
                {"id": "panel1", "name": "节点机", "host": "198.51.100.1", "port": 22,
                 "user": "root", "identity": "/tmp/k", "host_key_alias": "pin1"},
            ]})
            candidate = {"name": "新机", "host": "198.51.100.9", "port": 22, "user": "root",
                         "identity": "", "password": "pw", "host_key_fingerprint": SCAN_FINGERPRINT}
            for presence in ("absent", "unknown"):
                with self.subTest(presence=presence), \
                     patch.object(app, "ssh_run", return_value={"presence": presence}), \
                     patch.object(app, "prepare_host") as prep:
                    with self.assertRaisesRegex(ValueError, "网站"):
                        app.manage_hosts({"host": candidate, "grant_panel_id": "panel1"})
                    prep.assert_not_called()

    def test_probe_reports_exit_match_against_expected_target(self):
        import contextlib
        node = state()
        @contextlib.contextmanager
        def fake_client(n):
            yield 12345
        for observed, expected, matches in [
            ("192.0.2.1", "192.0.2.1", True),
            ("198.51.100.7", "192.0.2.1", False),  # NAT / wrong exit / multi-address
        ]:
            with self.subTest(observed=observed), \
                 patch.object(app, "proxy_client", fake_client), \
                 patch.object(app, "proxy_trace", return_value={"exit_ip": observed}):
                result = app.probe(node, expected_exit=expected)
            self.assertEqual(result["exit_ip"], observed)
            self.assertEqual(result["expected_exit"], expected)
            self.assertIs(result["exit_matches"], matches)
        with patch.object(app, "proxy_client", fake_client), \
             patch.object(app, "proxy_trace", return_value={"exit_ip": "192.0.2.1"}):
            plain = app.probe(node)
        self.assertNotIn("exit_matches", plain)

    def test_parse_provider_text_accepts_one_unambiguous_fingerprint(self):
        self.assertEqual(app.parse_vps_text("IP: 1.1.1.1 " + SCAN_FINGERPRINT)
                         ["host_key_fingerprint"], SCAN_FINGERPRINT)
        self.assertNotIn("host_key_fingerprint",
                         app.parse_vps_text(SCAN_FINGERPRINT + "\nSHA256:" + "A" * 43))
    def test_wrong_fingerprint_does_not_trust_server_or_start_password_login(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)):
            known = Path(directory) / "known_hosts"
            known.write_text("legacy host pin\n")
            raw = {"name": "测试", "host": "192.0.2.1", "port": 22, "user": "root",
                   "identity": "", "password": "unneeded", "host_key_fingerprint": "SHA256:" + "A" * 43}
            with patch.object(app.subprocess, "run", return_value=unittest.mock.Mock(stdout=SCAN_LINE)) as run:
                with self.assertRaisesRegex(ValueError, "指纹与确认值不一致"):
                    app.prepare_host(raw)
                self.assertEqual([call.args[0][0] for call in run.call_args_list], ["ssh-keyscan"])
            self.assertEqual(known.read_text(), "legacy host pin\n")
            self.assertFalse((Path(directory) / "keys").exists())

    def test_hosted_ssh_requires_a_public_ip(self):
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://host.example"}):
            for address in ("localhost", "169.254.169.254", "10.0.0.4", "224.0.0.1"):
                with self.subTest(address=address), self.assertRaisesRegex(ValueError, "公网 IP"):
                    app.ssh_address(address)
            self.assertEqual(app.ssh_address("1.1.1.1"), "1.1.1.1")

    def test_delete_revokes_and_cleans_only_the_generated_key(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)):
            with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
                key = app.manage_hosts({"op": "generate_key"})
            self.assertEqual(set(key), {"identity", "public_key"})
            identity = Path(key["identity"])
            public = identity.with_suffix(".pub")
            manual = app.generate_host_key()["public_key"]
            remote_home = Path(directory) / "test-remote"
            authorized = remote_home / ".ssh" / "authorized_keys"
            authorized.parent.mkdir(parents=True)
            authorized.write_text(manual + "\n" + key["public_key"] + "\n")
            target = {"id": "test", "name": "测试", "host": "192.0.2.1", "port": 22,
                      "user": "root", "identity": str(identity)}
            app.save_hosts({"hosts": [target]})
            run_command = app.subprocess.run

            def run_revocation(args, **kwargs):
                if args[0] != "ssh":
                    return run_command(args, **kwargs)
                script = kwargs.pop("input").replace("Path.home()", f"Path({str(remote_home)!r})")
                return run_command([sys.executable, "-"], input=script, **kwargs)

            with patch.object(app.subprocess, "run", side_effect=run_revocation), \
                    patch.object(app, "ssh_run", return_value={"presence": "absent"}):
                self.assertEqual(app.manage_hosts({"op": "delete", "host_id": "test"})["hosts"], [])
            self.assertFalse(identity.exists())
            self.assertFalse(public.exists())
            self.assertEqual(authorized.read_text(), manual + "\n")

    def test_failed_revocation_preserves_host_and_files(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)):
            key = app.generate_host_key()
            identity = Path(key["identity"])
            target = {"id": "test", "identity": str(identity)}
            app.save_hosts({"hosts": [target]})
            with patch.object(app, "revoke_managed_key", side_effect=RuntimeError("断开连接")):
                with self.assertRaisesRegex(RuntimeError, "断开连接"):
                    app.manage_hosts({"op": "delete", "host_id": "test"})
            self.assertEqual(app.load_hosts()["hosts"][0]["id"], "test")
            self.assertTrue(identity.exists())
            self.assertTrue(identity.with_suffix(".pub").exists())

    def test_migration_does_not_overwrite_an_existing_target(self):
        with patch.object(app, "host_by_id", side_effect=lambda name: {"id": name}), \
                patch.object(app, "ssh_run", return_value={"installed": True}) as run:
            with self.assertRaisesRegex(ValueError, "目标主机已有节点"):
                app.action({"host_id": "old", "action": "migrate", "args": {"target_id": "new"}})
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[1], {"action": "inspect_migration"})

    def test_preflight_only_inspects_and_parallel_migration_never_publishes(self):
        source = {"id": "old", "host": "192.0.2.1"}
        target = {"id": "new", "host": "192.0.2.2"}
        source_info = {"installed": True, "active": True, "os": "Debian", "free_bytes": 123}
        target_info = {"installed": False, "active": False, "os": "Debian", "free_bytes": 456}
        node = {"endpoint": target["host"]}
        body = {"host_id": "old", "action": "migration_preflight", "args": {"target_id": "new"}}
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://host.example"}), \
                patch.object(app, "host_by_id", side_effect={"old": source, "new": target}.__getitem__), \
                patch.object(app, "ssh_run", side_effect=[target_info, source_info, target_info, source_info,
                                                          {"name": "源节点", "ipv6_endpoint": "v6.old.example"}, {}, {"node": node}]) as run, \
                patch.object(app, "probe", return_value={"exit_ip": target["host"]}), \
                patch.object(app.remote, "atomic") as write:
            self.assertEqual(app.action(body), {"source": source_info, "target": target_info})
            self.assertEqual([call.args[1]["action"] for call in run.call_args_list],
                             ["inspect_migration", "inspect_migration"])
            result = app.action(dict(body, action="migrate"))
            self.assertEqual(result["target_id"], "new")
            self.assertNotIn('ipv6_endpoint', run.call_args.args[1]['backup'])
            write.assert_not_called()

    def test_subscription_publication_blocks_credentials_mismatch(self):
        source = {"id": "old", "local": True}
        target = {"id": "new"}
        users = [{"id": "user", "enabled": True, "subscription_token": "existing-token"}]
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://host.example"}), \
                patch.object(app, "host_by_id", return_value=target), \
                patch.object(app, "load_hosts", return_value={"hosts": [source, target]}), \
                patch.object(app, "ssh_run", side_effect=[{"installed": True, "active": True},
                                                         {"users": users}, {"users": []}]), \
                patch.object(app.remote, "atomic") as write:
            with self.assertRaisesRegex(ValueError, "凭据或启用状态不一致"):
                app.action({"host_id": "new", "action": "publish_subscription"})
            write.assert_not_called()

    def test_manual_offsite_rotation_preserves_other_hosts_and_migration(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)), \
                patch.object(app, "host_by_id", side_effect=lambda hid: {"id": hid}):
            pinned = app.DATA / "offsite-backup-migration.tar.gz.enc"
            pinned.write_bytes(b"migration")
            def create(host):
                path = app.DATA / "verified.tar.gz.enc"
                path.write_bytes(host["id"].encode())
                return {"archive": str(path), "member_count": 22}
            def backup(hid):
                return Path(app.action({"action": "offsite_backup", "host_id": hid})["archive"])
            with patch.object(app, "verified_offsite_backup", side_effect=create):
                old = backup("a")
                other = backup("b")
                self.assertNotEqual(old, other)
                old.write_bytes(b"old")
                self.assertEqual(backup("a"), old)
            with patch.object(app, "verified_offsite_backup", side_effect=RuntimeError("bad")):
                with self.assertRaises(RuntimeError):
                    backup("a")
            self.assertEqual(old.read_bytes(), b"a")
            self.assertEqual(other.read_bytes(), b"b")
            self.assertEqual(pinned.read_bytes(), b"migration")

    def test_offsite_backup_requires_successful_verification(self):
        ok = unittest.mock.Mock(returncode=0, stdout='{"ok":true,"member_count":22}')
        bad = unittest.mock.Mock(returncode=1)
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            with patch.object(app.subprocess, "run", side_effect=[ok, ok]) as run:
                result = app.verified_offsite_backup({"id": "old"})
                self.assertEqual(Path(result["archive"]).parent, Path(directory))
                self.assertEqual(result["member_count"], 22)
                self.assertIn(result["archive"], run.call_args_list[0].args[0])
                self.assertIn(result["archive"], run.call_args_list[1].args[0])
            def create_then_fail(cmd, **kwargs):
                if "create" in cmd:
                    Path(cmd[cmd.index("--out") + 1]).write_bytes(b"candidate")
                    return ok
                return bad
            with patch.object(app.subprocess, "run", side_effect=create_then_fail):
                with self.assertRaisesRegex(RuntimeError, "校验失败"):
                    app.verified_offsite_backup({"id": "old"})
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_website_rehearsal_reuses_verified_backup_and_records_result(self):
        source = {"id": "old"}
        target = {"id": "new", "host_key_alias": "verified"}
        result = unittest.mock.Mock(returncode=0, stdout='{"checks":["HTTPS","回退"]}')
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "DATA", Path(directory)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}), \
                patch.object(app, "ssh_run", return_value={"installed": False, "active": False}), \
                patch.object(app, "verified_offsite_backup", return_value={"archive": str(Path(directory) / "sample.enc")}) as backup, \
                patch.object(app.subprocess, "run", return_value=result) as run:
            sample = Path(directory) / "sample.enc"
            sample.write_bytes(b"sample")
            report = app.website_rehearsal(source, target)
            backup.assert_called_once_with(source)
            self.assertIn(str(sample), run.call_args.args[0])
            self.assertEqual(json.loads((Path(directory) / "last-website-rehearsal.json").read_text()), report)
            self.assertEqual((report["source_id"], report["target_id"]), ("old", "new"))

    def test_retirement_requires_dns_and_subscription_to_leave_old_host(self):
        source = {"id": "old", "host": "8.8.8.8"}
        target = {"id": "new", "host": "1.1.1.1"}
        current = {"services_active": True, "local_subscription": True, "node_endpoint": source["host"]}
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            with patch.object(app, "public_addresses", side_effect=[{target["host"], source["host"]},
                                                                   {target["host"]}]), \
                    patch.object(app, "target_website_https", return_value=True), \
                    patch.object(app, "ssh_run", return_value=current):
                result = app.retirement_check(source, target)
                self.assertFalse(result["ready_for_review"])
                self.assertEqual([item["label"] for item in result["checks"] if not item["ok"]],
                                 ["example.com DNS", "订阅发布的节点地址"])
            current["node_endpoint"] = "node.example.com"
            with patch.object(app, "public_addresses", return_value={target["host"]}), \
                    patch.object(app, "target_website_https", return_value=True), \
                    patch.object(app, "ssh_run", return_value=current):
                self.assertTrue(app.retirement_check(source, target)["ready_for_review"])

    def test_retirement_fails_closed_on_dns_and_ssh_errors(self):
        source = {"id": "old", "host": "8.8.8.8"}
        target = {"id": "new", "host": "1.1.1.1"}
        with patch.object(app, "public_addresses", side_effect=OSError), \
                patch.object(app, "target_website_https", side_effect=OSError), \
                patch.object(app, "ssh_run", side_effect=RuntimeError):
            result = app.retirement_check(source, target)
        self.assertFalse(result["ready_for_review"])
        self.assertTrue(all(not item["ok"] for item in result["checks"]))

    def test_speed_rate_is_decimal_megabits_per_second(self):
        self.assertEqual(app.rate_mbps(1_000_000, 1), 8)

    def test_timed_download_reports_partial_sample(self):
        result = unittest.mock.Mock(returncode=28, stdout=b"200\t65536\t20\t1.5", stderr=b"timeout")
        with patch.object(app.subprocess, "run", return_value=result):
            measurement = app.transfer(12345)
        self.assertFalse(measurement["complete"])
        self.assertEqual(measurement["bytes"], 65536)
        self.assertEqual(measurement["ttfb_ms"], 1500)

    def test_shadowrocket_baseline_avoids_geoip_and_remote_rules(self):
        profile = app.shadowrocket_rules()
        self.assertNotIn("GEOIP,", profile)
        self.assertNotIn("RULE-SET,", profile)
        self.assertNotIn(",REJECT", profile.upper())
        self.assertIn("https://1.1.1.1/dns-query#proxy", profile)
        self.assertIn("DOMAIN-SUFFIX,qq.com,DIRECT", profile)
        self.assertIn("FINAL,PROXY", profile)

    def test_shadowrocket_general_normalizes_conflicting_options_once(self):
        for options in ("", "prefer-ipv6=true\n", "IPv6 = false\n ipv6=true\n"
                        " PREFER-IPV6 = true\nprefer-ipv6 = false\n[General]\nipv6=false\n"):
            with self.subTest(options=options):
                config = ("[General]\n# ipv6 = false\n" + options +
                          "bypass-system = true\n[Rule]\nFINAL,PROXY\n[Host]\nipv6 = 127.0.0.1")
                injected = app.client_export.inject_site_direct_rules(config)
                general = injected.partition("[Rule]")[0].splitlines()
                self.assertEqual([line for line in general if "=" in line and not line.startswith("#")],
                                 [
                                     "ipv6 = true",
                                     "prefer-ipv6 = false",
                                     "dns-server = https://1.1.1.1/dns-query#proxy",
                                     "dns-direct-system = true",
                                     "dns-fallback-system = false",
                                     "dns-direct-fallback-proxy = false",
                                     "bypass-system = true",
                                 ])
                self.assertIn("# ipv6 = false", general)
                self.assertTrue(injected.endswith("[Host]\nipv6 = 127.0.0.1"))
                self.assertEqual(app.client_export.inject_site_direct_rules(injected), injected)

    def test_shadowrocket_upstream_inject_prevents_dns_leaks(self):
        upstream = (
            "[General]\n"
            "ipv6 = false\n"
            "dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query\n"
            "dns-fallback-system = true\n"
            "[Rule]\n"
            "IP-CIDR,203.0.113.232/32,Reject\n"
            "IP-CIDR6,2001:db8:f23d::/48,Proxy\n"
            "GEOIP,CN,DIRECT\n"
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
            "FINAL,PROXY\n"
        )
        injected = app.client_export.inject_site_direct_rules(upstream)
        self.assertNotIn("dns.alidns.com", injected)
        self.assertNotIn("doh.pub", injected)
        self.assertIn("dns-server = https://1.1.1.1/dns-query#proxy", injected)
        self.assertIn("dns-fallback-system = false", injected)
        self.assertIn("IP-CIDR,1.1.1.1/32,PROXY,no-resolve", injected)
        self.assertIn("IP-CIDR,203.0.113.232/32,Reject,no-resolve", injected)
        self.assertIn("IP-CIDR6,2001:db8:f23d::/48,Proxy,no-resolve", injected)
        self.assertIn("GEOIP,CN,DIRECT,no-resolve", injected)
        self.assertEqual(injected.count("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"), 1)
        self.assertEqual(app.client_export.inject_site_direct_rules(injected), injected)

    def test_shadowrocket_static_fallback_matches_default_download(self):
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            neutral_profile = app.shadowrocket_rules()
            path = Path(__file__).resolve().parents[1] / "Shadowrocket-精简分流.conf"
            self.assertEqual(path.read_bytes(), neutral_profile.encode())
            self.assertEqual(app.client_export.inject_site_direct_rules(neutral_profile), neutral_profile)
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            profile = app.shadowrocket_rules()
            for host in ("example.com", "node.example.com", "v6.example.com"):
                self.assertEqual(profile.splitlines().count(f"DOMAIN,{host},DIRECT"), 1)
            self.assertEqual(app.client_export.inject_site_direct_rules(profile), profile)

    def test_shadowrocket_direct_rules_precede_broader_proxy_and_are_idempotent(self):
        source = ("[General]\n[Rule]\nDOMAIN-SUFFIX,example.com,PROXY\n"
                  "DOMAIN,v6.example.com,DIRECT\nDOMAIN, v6.example.com, Direct\nFINAL,PROXY\n")
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            rules = app.client_export.inject_site_direct_rules(source)
            self.assertLess(rules.index("DOMAIN,v6.example.com,DIRECT"), rules.index("DOMAIN-SUFFIX,"))
            self.assertEqual(rules.lower().count("v6.example.com"), 1)
            self.assertEqual(app.client_export.inject_site_direct_rules(rules), rules)

    def test_mihomo_does_not_need_external_geo_database(self):
        profile = json.loads(app.mihomo_profile(state(), state()["users"][0]))
        self.assertFalse(any(rule.startswith("GEOIP,") for rule in profile["rules"]))
        self.assertGreater(len(profile["rules"]), 5000)
        self.assertIn("IP-CIDR,1.1.1.1/32,代理,no-resolve", profile["rules"])
        self.assertFalse(profile["ipv6"])

    def test_local_api_requires_token_and_checks_origin_and_host(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)):
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_port
                def request(headers):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        conn.request("POST", "/api/hosts", "{}", dict(headers, Connection="close"))
                        response = conn.getresponse()
                        return response.status, json.loads(response.read())
                    finally:
                        conn.close()
                self.assertEqual(request({})[0], 403)
                auth = {"Authorization": "Bearer " + app.TOKEN}
                self.assertEqual(request(dict(auth, Origin="https://untrusted.example"))[0], 403)
                self.assertEqual(request(dict(auth, Host="untrusted.example"))[0], 403)
                code, data = request(auth)
                self.assertEqual(code, 200)
                self.assertEqual(data["data"]["hosts"], [])
                app.LOCK.acquire()
                try:
                    self.assertEqual(request(auth)[0], 200)
                finally:
                    app.LOCK.release()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_parse_vps_text_extracts_provider_email_and_ssh_command(self):
        sample = """
        您的 DediOne 洛杉矶 CMIN2 VPS 已开通
        内网管理: 10.0.0.5
        公网 IP: 8.8.4.4
        SSH端口: 2222
        用户名: root
        初始密码: TestPass#9988
        公网带宽：0.1 Gbps
        """
        parsed = app.parse_vps_text(sample)
        self.assertEqual(parsed["host"], "8.8.4.4")
        self.assertEqual(parsed["port"], 2222)
        self.assertEqual(parsed["user"], "root")
        self.assertEqual(parsed["password"], "TestPass#9988")
        self.assertIn("DediOne", parsed["name"])
        self.assertEqual(parsed["bandwidth_mbps"], 100)
        self.assertNotIn("bandwidth_mbps", app.parse_vps_text(sample + "\n端口带宽: 1 Gbps"))

        ssh_line = app.parse_vps_text("ssh admin@8.8.8.8 -p 28451")
        self.assertEqual((ssh_line["host"], ssh_line["port"], ssh_line["user"]), ("8.8.8.8", 28451, "admin"))

    def test_prepare_host_applies_automatic_name_after_verified_connection(self):
        events = []
        with tempfile.TemporaryDirectory() as folder:
            identity = Path(folder) / "fixture-key"
            identity.touch()
            raw = {"host": "1.1.1.1", "identity": str(identity), "bandwidth_mbps": 100}
            with patch.object(app, "verify_host_fingerprint", side_effect=lambda *a: events.append("pin")), \
                    patch.object(app, "ssh_run", side_effect=lambda *a: events.append("ssh")), \
                    patch.object(app, "detect_host_region", side_effect=lambda *a: events.append("geo") or "美国洛杉矶"):
                self.assertEqual(app.prepare_host(raw)["name"], "美国洛杉矶 100 Mbps")
                self.assertEqual(events, ["pin", "ssh", "geo"])
                self.assertEqual(app.prepare_host(dict(raw, name="手动名称"))["name"], "手动名称")
                self.assertEqual(events, ["pin", "ssh", "geo", "pin", "ssh"])

    def test_location_lookup_validates_target_and_keeps_enrollment_usable_when_unavailable(self):
        from unittest.mock import MagicMock
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ip":"1.1.1.1","country":"US","city":"Los Angeles"}'
        with patch.object(app.urllib.request, "urlopen", return_value=response) as request:
            self.assertEqual(app.detect_host_region("1.1.1.1"), "美国洛杉矶")
            self.assertEqual(app.detect_host_region("192.0.2.1"), "")
            self.assertEqual(app.detect_host_region("8.8.4.4"), "")
            self.assertEqual(request.call_count, 2)
        with patch.object(app.urllib.request, "urlopen", side_effect=TimeoutError):
            self.assertEqual(app.detect_host_region("1.1.1.1"), "")

    def test_parse_vps_text_handles_ipv6_and_mixed_addresses(self):
        # An ssh string with a bare IPv6 must capture the full address, not stop at the first colon.
        r = app.parse_vps_text("ssh -p 2222 root@2001:db8::1")
        self.assertEqual((r["host"], r["port"], r["user"]), ("2001:db8::1", 2222, "root"))
        # Bracketed IPv6 in an ssh string.
        r2 = app.parse_vps_text("ssh root@[2001:db8::2] -p 2200")
        self.assertEqual((r2["host"], r2["port"]), ("2001:db8::2", 2200))
        # A bare global IPv6 in provider text (no label) is still extracted.
        r3 = app.parse_vps_text("公网 IPv6 2606:4700:4700::1111 端口 2200")
        self.assertEqual(r3["host"], "2606:4700:4700::1111")
        self.assertEqual(r3["port"], 2200)
        # IPv4 still wins when both families are present (prefer IPv4 per the guide).
        r4 = app.parse_vps_text("IPv4 8.8.4.4 IPv6 2606:4700:4700::1111")
        self.assertEqual(r4["host"], "8.8.4.4")

    def test_manage_hosts_update_and_delete_protection(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "DATA", Path(folder)):
            app.save_hosts({
                "hosts": [
                    {"id": "local1", "name": "本机", "host": "198.51.100.1", "port": 2222, "user": "root", "identity": "", "local": True},
                    {"id": "rem1", "name": "备机", "host": "198.51.100.2", "port": 22, "user": "root", "identity": "/tmp/k"},
                ]
            })
            updated = app.manage_hosts({"op": "update", "host_id": "local1", "name": "西雅图主机", "host": "1.1.1.1"})
            self.assertEqual(updated["hosts"][0]["name"], "西雅图主机")
            self.assertEqual(updated["hosts"][0]["host"], "198.51.100.1")
            with self.assertRaisesRegex(ValueError, "不可删除"):
                app.manage_hosts({"op": "delete", "host_id": "local1"})
            (Path(folder) / "subscription-host.json").write_text('{"host_id":"rem1"}')
            with self.assertRaisesRegex(ValueError, "全站订阅默认来源"):
                app.manage_hosts({"op": "delete", "host_id": "rem1"})
            (Path(folder) / "subscription-host.json").unlink()
            with patch.object(app, "ssh_run", return_value={"presence": "absent"}):
                after = app.manage_hosts({"op": "delete", "host_id": "rem1"})
            self.assertEqual([h["id"] for h in after["hosts"]], ["local1"])

    def test_local_host_update_syncs_metadata_to_authorized_website_and_self_site(self):
        import web_access
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(app, "DATA", Path(folder)), \
                patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": ""}):
            app.save_hosts({
                "hosts": [
                    {"id": "phx", "name": "西雅图", "host": "192.0.2.18", "port": 2222, "user": "root",
                     "host_key_alias": "phx-pin", "identity": "/tmp/k1"},
                    {"id": "dg", "name": "洛杉矶", "host": "1.1.1.1", "port": 22, "user": "root",
                     "host_key_alias": "dg-pin", "identity": "/tmp/k2",
                     "web_access": {"panel_id": "phx", "target_id": "dg", "state": "authorized"}},
                ]
            })
            with patch.object(web_access, "sync_host_metadata", return_value={"synced": True, "changed": True}) as sync:
                res1 = app.manage_hosts({"op": "update", "host_id": "dg", "name": "美国洛杉矶 200 Mbps"})
                self.assertTrue(res1["web_sync"]["synced"])
                self.assertEqual(res1["web_sync"]["panels"], ["phx"])
                self.assertEqual(sync.call_args.args[0]["id"], "phx")
                self.assertEqual(sync.call_args.args[1]["name"], "美国洛杉矶 200 Mbps")

                sync.reset_mock()
                res2 = app.manage_hosts({"op": "update", "host_id": "phx", "name": "美国西雅图 5000 Mbps"})
                self.assertTrue(res2["web_sync"]["synced"])
                self.assertEqual(res2["web_sync"]["panels"], ["phx"])
                self.assertEqual(sync.call_args.args[0]["id"], "phx")
                self.assertEqual(sync.call_args.args[1]["id"], "phx")

            with patch.object(web_access, "sync_host_metadata", side_effect=RuntimeError("ssh timeout")):
                res3 = app.manage_hosts({"op": "update", "host_id": "dg", "name": "洛杉矶改名"})
                self.assertEqual(app.host_by_id("dg")["name"], "洛杉矶改名")
                self.assertFalse(res3["web_sync"]["synced"])
                self.assertIn("ssh timeout", res3["web_sync"]["error"])

    def test_mihomo_dns_uses_domestic_doh_and_direct_domain_rules(self):
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            profile = json.loads(app.mihomo_profile(state(), state()["users"][0]))
        self.assertIn("https://1.1.1.1/dns-query", profile["dns"]["nameserver"])
        self.assertNotIn("fallback", profile["dns"])
        self.assertIn("https://doh.pub/dns-query", profile["dns"]["nameserver-policy"]["rule-set:cn,apple-cn"])
        self.assertIn("https://1.1.1.1/dns-query", profile["dns"]["nameserver-policy"]["challenges.cloudflare.com"])
        self.assertIn("223.5.5.5", profile["dns"]["default-nameserver"])
        self.assertIn("DOMAIN,example.com,DIRECT", profile["rules"])
        self.assertNotIn("+.stun.*.*", profile["dns"]["fake-ip-filter"])

    def test_mihomo_profile_enables_xray26_reality_mlkem_and_windows_tun_compat(self):
        profile = json.loads(app.mihomo_profile(state(), state()["users"][0]))
        self.assertTrue(profile["unified-delay"])
        self.assertTrue(profile["tcp-concurrent"])
        self.assertEqual(profile["keep-alive-idle"], 600)
        self.assertEqual(profile["keep-alive-interval"], 30)
        proxy = profile["proxies"][0]
        self.assertTrue(proxy["reality-opts"]["support-x25519mlkem768"])
        self.assertEqual(proxy["packet-encoding"], "xudp")
        self.assertEqual(proxy["client-fingerprint"], "chrome")
        self.assertEqual(proxy["flow"], "xtls-rprx-vision")
        self.assertTrue(profile["sniffer"]["enable"])
        self.assertTrue(profile["sniffer"]["parse-pure-ip"])
        self.assertIn("+.msftconnecttest.com", profile["dns"]["fake-ip-filter"])
        self.assertIn("+.msftncsi.com", profile["dns"]["fake-ip-filter"])
        for rule in (
            "DOMAIN,doh.pub,DIRECT",
            "DOMAIN,dns.alidns.com,DIRECT",
            "DOMAIN,dns.google,代理",
            "IP-CIDR,8.8.8.8/32,代理,no-resolve",
        ):
            self.assertIn(rule, profile["rules"])

    def test_singbox_profile_uses_domestic_dns_and_no_external_geo(self):
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            profile = json.loads(app.singbox_profile(state(), state()["users"][0]))
        proxy_out = next(o for o in profile["outbounds"] if o["tag"] == "proxy")
        direct_out = next(o for o in profile["outbounds"] if o["tag"] == "direct")
        self.assertEqual(proxy_out["type"], "vless")
        self.assertEqual(proxy_out["uuid"], state()["users"][0]["id"])
        self.assertEqual(proxy_out["flow"], "xtls-rprx-vision")
        self.assertEqual(proxy_out["packet_encoding"], "xudp")
        self.assertTrue(proxy_out["tcp_fast_open"])
        self.assertTrue(proxy_out["tls"]["reality"]["enabled"])
        self.assertNotIn("domain_strategy", proxy_out)
        self.assertEqual(proxy_out["domain_resolver"], {"server": "local", "strategy": "ipv4_only"})
        self.assertEqual(direct_out["domain_resolver"], {"server": "local", "strategy": "ipv4_only"})
        self.assertFalse(any(o["type"] in ("dns", "block") for o in profile["outbounds"]))
        servers = {s["tag"]: s for s in profile["dns"]["servers"]}
        self.assertEqual(servers["remote"], {"tag": "remote", "type": "https", "server": "1.1.1.1", "detour": proxy_out["tag"]})
        self.assertEqual(servers["local"], {"tag": "local", "type": "udp", "server": "223.5.5.5"})
        self.assertNotIn("address", servers["local"])
        self.assertNotIn("detour", servers["local"])
        self.assertEqual(profile["route"]["default_domain_resolver"], {"server": "local", "strategy": "ipv4_only"})
        self.assertIn({"action": "sniff"}, profile["route"]["rules"])
        self.assertIn({"protocol": "dns", "action": "hijack-dns"}, profile["route"]["rules"])
        self.assertIn({"domain": ["example.com", "node.example.com"], "outbound": "direct"}, profile["route"]["rules"])
        rs_tags = {item["tag"] for item in profile["route"]["rule_set"]}
        self.assertTrue({"geosite-ads", "geosite-cn", "geoip-cn", "geosite-openai", "geosite-anthropic"}.issubset(rs_tags))
        self.assertIn({"rule_set": ["geosite-ads"], "action": "reject"}, profile["route"]["rules"])

    def test_profiles_include_extra_domain_endpoint_and_china_cidr_cache(self):
        custom = state()
        custom["endpoint"] = "alt.example.net"
        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            mihomo = json.loads(app.mihomo_profile(custom, custom["users"][0]))
            singbox = json.loads(app.singbox_profile(custom, custom["users"][0]))
        self.assertIn("DOMAIN,alt.example.net,DIRECT", mihomo["rules"])
        self.assertIn("alt.example.net", mihomo["dns"]["fake-ip-filter"])
        self.assertIn("+.claude.ai", mihomo["dns"]["nameserver-policy"])
        self.assertIn("challenges.cloudflare.com", mihomo["dns"]["nameserver-policy"])
        self.assertIn({"domain": ["example.com", "node.example.com", "alt.example.net"], "outbound": "direct"},
                      singbox["route"]["rules"])
        self.assertIn({"domain": ["example.com", "node.example.com", "alt.example.net"], "server": "local"},
                      singbox["dns"]["rules"])

        with tempfile.TemporaryDirectory() as folder:
            cidr_file = Path(folder) / "china-ipv4.txt"
            cidr_file.write_text("# comment\n198.51.100.0/24\n", encoding="utf-8")
            first = app.client_export._china_ipv4_cidrs(Path(folder))
            first.append("mutated")
            second = app.client_export._china_ipv4_cidrs(Path(folder))
            self.assertEqual(second, ["198.51.100.0/24"])
            cidr_file.write_text("198.51.100.0/24\n203.0.113.0/24\n", encoding="utf-8")
            third = app.client_export._china_ipv4_cidrs(Path(folder))
            self.assertEqual(third, ["198.51.100.0/24", "203.0.113.0/24"])

    def test_remote_render_sockopt_and_tune_network_sysctl_bundle(self):
        rendered = remote.render(remote.validate(state()))
        sockopt = rendered["inbounds"][0]["streamSettings"]["sockopt"]
        self.assertEqual(sockopt, {
            "tcpKeepAliveIdle": 30,
            "tcpKeepAliveInterval": 15,
            "tcpUserTimeout": 25000,
            "tcpFastOpen": True,
        })
        self.assertTrue(rendered["inbounds"][0]["sniffing"]["enabled"])
        self.assertTrue(rendered["inbounds"][0]["sniffing"]["routeOnly"])
        self.assertEqual(rendered["policy"]["levels"]["0"]["connIdle"], 600)
        self.assertTrue(any(s.startswith("https+local://") for s in rendered["dns"]["servers"]))
        rules = rendered["routing"]["rules"]
        self.assertTrue(any(r.get("network") == "udp" and r.get("port") == "443" and r.get("outboundTag") == "block" for r in rules))
        self.assertTrue(any("domain:claude.ai" in r.get("domain", []) and r.get("outboundTag") == "direct-v4" for r in rules))
        tuning_dict = dict(remote.NETWORK_TUNING_SYSCTL)
        self.assertEqual(tuning_dict["net.core.default_qdisc"], "fq")
        self.assertEqual(tuning_dict["net.ipv4.tcp_congestion_control"], "bbr")
        self.assertEqual(tuning_dict["net.ipv4.tcp_notsent_lowat"], "131072")
        self.assertEqual(tuning_dict["net.ipv4.tcp_ecn"], "0")
        self.assertEqual(tuning_dict["net.ipv4.tcp_keepalive_time"], "120")
        self.assertEqual(tuning_dict["vm.swappiness"], "10")

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            proc_root = root / "proc"
            etc_root = root / "etc"
            (etc_root / "sysctl.d").mkdir(parents=True)
            (etc_root / "modules-load.d").mkdir(parents=True)
            state_map = {
                "net.core.default_qdisc": "fq_codel",
                "net.ipv4.tcp_congestion_control": "cubic",
                "net.ipv4.tcp_available_congestion_control": "reno cubic bbr",
                "net.core.rmem_max": "212992",
                "net.ipv4.tcp_ecn": "2",
            }
            for k, v in state_map.items():
                p = proc_root / k.replace(".", "/")
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(v + "\n")

            def fake_sysctl_proc(key):
                return proc_root / key.replace(".", "/")

            def fake_cmd(args, timeout=15):
                if args[:2] == ["sysctl", "-w"]:
                    k, v = args[2].split("=", 1)
                    fake_sysctl_proc(k).write_text(v + "\n")
                return ""

            def fake_net():
                return {
                    "congestion_control": fake_sysctl_proc("net.ipv4.tcp_congestion_control").read_text().strip(),
                    "available": fake_sysctl_proc("net.ipv4.tcp_available_congestion_control").read_text().strip(),
                    "qdisc": fake_sysctl_proc("net.core.default_qdisc").read_text().strip(),
                    "can_revert": (root / "network-before.json").exists(),
                }

            orig_path = remote.Path
            def mapped_path(arg):
                s = str(arg)
                if s == "/etc/sysctl.d/99-vps-control-bbr.conf":
                    return etc_root / "sysctl.d" / "99-vps-control-bbr.conf"
                if s == "/etc/modules-load.d/vps-control-bbr.conf":
                    return etc_root / "modules-load.d" / "vps-control-bbr.conf"
                return orig_path(arg)

            route_unit = etc_root / "systemd" / "system" / "vps-route-tuning.service"
            route_unit.parent.mkdir(parents=True, exist_ok=True)
            with patch.object(remote, "ROOT", root), \
                 patch.object(remote, "ROUTE_TUNING_UNIT", route_unit), \
                 patch.object(remote, "_sysctl_proc_path", side_effect=fake_sysctl_proc), \
                 patch.object(remote, "network_settings", side_effect=fake_net), \
                 patch.object(remote, "command", side_effect=fake_cmd), \
                 patch.object(remote, "_default_net_ifaces", return_value=["eth0"]), \
                 patch.object(remote, "Path", side_effect=mapped_path):
                with patch.object(remote.subprocess, "run") as tc:
                    res = remote.tune_network(revert=False)
                tc_calls = [c.args[0] for c in tc.call_args_list if c.args and c.args[0][0] == "tc"]
                self.assertEqual(tc_calls, [[
                    "tc", "qdisc", "replace", "dev", "eth0", "root", "fq",
                    "limit", "20000", "flow_limit", "1000", "initial_quantum", "15140",
                ]])
                self.assertTrue(route_unit.is_file())
                self.assertNotIn("maxrate", route_unit.read_text())
                self.assertIn("initcwnd 20 initrwnd 20", route_unit.read_text())
                self.assertEqual(res["congestion_control"], "bbr")
                self.assertEqual(res["qdisc"], "fq")
                self.assertTrue(res["can_revert"])
                self.assertEqual(fake_sysctl_proc("net.core.rmem_max").read_text().strip(), "16777216")
                self.assertEqual(fake_sysctl_proc("net.ipv4.tcp_ecn").read_text().strip(), "0")
                conf_txt = (etc_root / "sysctl.d" / "99-vps-control-bbr.conf").read_text()
                self.assertIn("net.core.default_qdisc = fq", conf_txt)
                # Verify revert restores prior values and clears route tuning unit & state
                with patch.object(remote.subprocess, "run", side_effect=lambda args, **kw: fake_cmd(args)):
                    reverted = remote.tune_network(revert=True)
                self.assertFalse(route_unit.exists())
                self.assertEqual(reverted["congestion_control"], "cubic")
                self.assertEqual(fake_sysctl_proc("net.core.rmem_max").read_text().strip(), "212992")
                self.assertFalse(reverted["can_revert"])
                self.assertFalse((etc_root / "sysctl.d" / "99-vps-control-bbr.conf").exists())

    def test_route_b_ipv6_dualstack_exports_and_remote_render(self):
        s = state()
        s["endpoint"] = "node.example.com"
        s["ipv6_endpoint"] = "v6.example.com"
        validated = remote.validate(copy.deepcopy(s))
        self.assertEqual(validated["ipv6_endpoint"], "v6.example.com")
        rendered = remote.render(validated)
        self.assertEqual(rendered["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4v6")

        uris = app.client_export.share_uris(validated, validated["users"][0])
        self.assertEqual(len(uris), 2)
        self.assertIn("@node.example.com:443?", uris[0])
        self.assertIn("@v6.example.com:443?", uris[1])

        with patch.dict(app.os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}):
            mh = json.loads(app.mihomo_profile(validated, validated["users"][0]))
            self.assertTrue(mh["ipv6"])
            self.assertTrue(mh["dns"]["ipv6"])
            self.assertEqual(mh["dns"]["proxy-server-nameserver"], ["223.5.5.5", "119.29.29.29"])
            self.assertTrue(all("#disable-ipv6=true" in s for s in mh["dns"]["nameserver"]))
            self.assertTrue(all("#disable-ipv6=true" in s for s in mh["dns"]["direct-nameserver"]))
            self.assertEqual(len(mh["proxies"]), 2)
            self.assertTrue(mh["proxies"][0]["tfo"])
            self.assertEqual(mh["proxies"][1]["server"], "v6.example.com")
            self.assertEqual(mh["proxies"][1]["ip-version"], "ipv6")
            self.assertIn("ads", mh["rule-providers"])
            self.assertIn("cn-ip", mh["rule-providers"])
            self.assertEqual(mh["rule-providers"]["ads"]["format"], "mrs")
            self.assertIn("RULE-SET,ads,REJECT", mh["rules"])
            self.assertIn("RULE-SET,cn-ip,DIRECT,no-resolve", mh["rules"])
            auto_grp = next(g for g in mh["proxy-groups"] if g["type"] == "url-test")
            self.assertEqual(len(auto_grp["proxies"]), 2)
            self.assertEqual(mh["proxy-groups"][0]["proxies"][0], auto_grp["name"])
            self.assertIn("DOMAIN,v6.example.com,DIRECT", mh["rules"])

            sb = json.loads(app.singbox_profile(validated, validated["users"][0]))
            self.assertEqual(sb["outbounds"][0]["type"], "vless")
            self.assertEqual(sb["dns"]["strategy"], "ipv4_only")
            v6_out = next(o for o in sb["outbounds"] if o.get("server") == "v6.example.com")
            self.assertEqual(v6_out["domain_resolver"], {"server": "local", "strategy": "ipv6_only"})
            auto_out = next(o for o in sb["outbounds"] if o["type"] == "urltest")
            self.assertEqual(auto_out["tag"], "auto")
            sel = next(o for o in sb["outbounds"] if o["type"] == "selector" and o["tag"] == "select")
            self.assertEqual(sel["default"], "auto")
            self.assertEqual(sb["route"]["final"], "select")
            self.assertIn({"domain": ["example.com", "node.example.com", "v6.example.com"], "outbound": "direct"}, sb["route"]["rules"])
            self.assertIn({"rule_set": ["geosite-ads"], "action": "reject"}, sb["route"]["rules"])

            sr_rules = app.shadowrocket_rules()
            self.assertIn("DOMAIN,v6.example.com,DIRECT", sr_rules)
            self.assertIn("\nipv6 = true\n", sr_rules)
            self.assertIn("\nprefer-ipv6 = false\n", sr_rules)

            injected = app.client_export.inject_site_direct_rules(
                "[General]\nipv6 = false\nbypass-system = true\n[Rule]\n"
                "# Managed site direct rules (keep panel & subscription updates independent of proxy)\n"
                "DOMAIN,example.com,DIRECT\nDOMAIN,node.example.com,DIRECT\nFINAL,PROXY\n"
            )
            self.assertIn("ipv6 = true\nprefer-ipv6 = false", injected)
            self.assertNotIn("\nipv6 = false", injected)
            self.assertIn("DOMAIN,v6.example.com,DIRECT", injected)
            self.assertEqual(injected.count("# Managed site direct rules"), 1)


class ConsoleIPv6Tests(unittest.TestCase):
    def test_probe_distinguishes_entry_failures_and_checks_actual_numeric_routes(self):
        node = dict(state(), endpoint='node.example.com', ipv6_endpoint='v6.example.com',
                    public_ipv4='8.8.8.8', public_ipv6='2606:4700:4700::1111')
        def check(n):
            if n['endpoint'] == node['ipv6_endpoint']:
                raise RuntimeError('private diagnostic details')
            return {'exit_ip': node['public_ipv6'] if ':' in n['endpoint'] else '8.8.8.8'}
        with patch.object(app,'host_by_id', return_value={'id':'a','host':node['public_ipv4']}), \
             patch.object(app,'ssh_run',return_value={'node':node}), \
             patch.object(app,'probe',side_effect=check) as test, \
             patch.dict(app.os.environ, VPS_CONTROL_ORIGIN='https://example.com'):
            result = app.action({'action':'probe','host_id':'a'})
        self.assertEqual({c.args[0]['endpoint'] for c in test.call_args_list},
                         {node[k] for k in ('endpoint','ipv6_endpoint','public_ipv4','public_ipv6')})
        self.assertIs(result['exit_matches'], True)
        self.assertEqual([p['ok'] for p in result['paths']], [True,False,True,True])
        self.assertNotIn('private diagnostic',json.dumps(result))

    def test_probe_matches_canonical_ipv6_but_not_unusable_alternate_exits(self):
        node = dict(state(), public_ipv6='2606:4700:4700::1111')
        with patch.object(app, 'probe', return_value={'exit_ip': '2606:4700:4700:0:0:0:0:1111', 'exit_matches': False}):
            self.assertTrue(app.probe_entries(node, node['endpoint'])['ok'])
        for invalid in ('::1', 'fd00::1', '::ffff:8.8.8.8', '8.8.8.8'):
            with patch.object(app, 'probe', return_value={'exit_ip': invalid, 'exit_matches': True}):
                self.assertFalse(app.probe_entries(dict(node, public_ipv6=invalid), node['endpoint'])['ok'])

    def test_endpoint_validation(self):
        for address in ("::1", "192.0.2.1", "node.example.org:443", "v6..example.org",
                        "node.example.org", "fe80::1", "2001:db8::1"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                remote.validate(dict(state(), endpoint="node.example.org", ipv6_endpoint=address))
        for address in ("v6.example.org", "2606:4700:4700::1111"):
            self.assertEqual(remote.validate(dict(state(), ipv6_endpoint=address))["ipv6_endpoint"], address)
        self.assertNotIn("ipv6_endpoint", remote.validate(dict(state(), ipv6_endpoint=" ")))

    def test_export_includes_ipv6_entry(self):
        node = dict(state(), ipv6_endpoint="v6.example.org")
        with patch.object(app, "host_by_id", return_value={"id": "a"}), \
             patch.object(app, "is_hosted_mode", return_value=False), \
             patch.object(app, "ssh_run", return_value={"node": node}):
            result = app.action({"action": "export", "host_id": "a", "args": {"user_id": node["users"][0]["id"]}})
        self.assertEqual(result["node"]["ipv6_endpoint"], node["ipv6_endpoint"])
        self.assertIn("DOMAIN,v6.example.org,DIRECT", result["rules"])

    def test_aaaa_preview_and_confirm_require_stable_target(self):
        cfg = dict(domain="example.org", secret_id="test", secret_key="test", endpoint="api")
        request = dict(op="preview_aaaa", host_id="a")
        addr = "2606:4700:4700::1111"
        status = dict(services_active=True, public_ipv6=addr)
        with patch.object(app.dnspod, "load_config", return_value=cfg), \
             patch.object(app, "host_by_id", return_value={"id": "a"}), \
             patch.object(app, "ssh_run", return_value=status), \
             patch.object(app.dnspod, "switch_aaaa_record") as switch:
            preview = app.manage_dnspod(request)
            self.assertEqual(preview, {"fqdn": "v6.example.org", "target_ipv6": addr})
            apply = dict(request, op="switch_aaaa", **preview)
            for bad in (dict(target_ipv6=""), dict(fqdn="node.example.org"), dict(target_ipv6="::1")):
                with self.assertRaises(ValueError):
                    app.manage_dnspod({**apply, **bad})
            status["public_ipv6"] = ""
            with self.assertRaises(ValueError):
                app.manage_dnspod(apply)
            status["public_ipv6"] = addr
            switch.assert_not_called()
            app.manage_dnspod(apply)
            switch.assert_called_once_with("test", "test", addr, domain="example.org", endpoint="api")

    def test_hosted_panel_cannot_manage_aaaa(self):
        with patch("runtime_env.is_hosted_mode", return_value=True), \
             patch.object(app.dnspod, "load_config") as load:
            with self.assertRaises(ValueError):
                app.manage_dnspod({"op": "switch_aaaa"})
            load.assert_not_called()

    def test_real_peer_records_measurement(self):
        from contextlib import nullcontext

        ssh = Mock(return_value={"node": state(), "network": {"congestion_control": "bbr"}})
        transfer = Mock(return_value={"bytes": 100, "seconds": 1, "ttfb_ms": 10, "complete": True})
        with tempfile.TemporaryDirectory() as folder, \
             patch("runtime_env.is_hosted_mode", return_value=False), \
             patch("socket.create_connection") as connect:
            connect.return_value.__enter__.return_value.getpeername.return_value = ("192.0.2.1", 443)
            result = app.client_export.speed_measurement(
                {"id": "a"}, ssh_run_fn=ssh, data_dir=Path(folder), proxy_client_fn=lambda node: nullcontext(1),
                proxy_trace_fn=lambda port: {"exit_ip": "192.0.2.1"}, transfer_fn=transfer)
            self.assertEqual(result["bytes_used"], 600)
            self.assertEqual(json.loads((Path(folder) / "measurements.json").read_text())[0]["host_id"], "a")

    def test_fake_ip_stops_before_proxy_and_history(self):
        client = Mock()
        ssh = Mock(return_value={"node": state()})
        with tempfile.TemporaryDirectory() as folder, \
             patch("runtime_env.is_hosted_mode", return_value=False), \
             patch("socket.create_connection") as connect:
            for ip in ("198.18.0.1", "198.19.255.254", "::ffff:198.18.0.2"):
                connect.return_value.__enter__.return_value.getpeername.return_value = (ip, 443)
                with self.assertRaisesRegex(ValueError, "Fake-IP"):
                    app.client_export.speed_measurement({}, ssh_run_fn=ssh, data_dir=Path(folder), proxy_client_fn=client)
            client.assert_not_called()
            self.assertFalse((Path(folder) / "measurements.json").exists())

    def test_transfer_marks_http_200_short_response_incomplete(self):
        # HTTP 200 with exit code 0 but only 8 KB downloaded (target is 4 MiB) must NOT be complete=True
        short_down = unittest.mock.Mock(returncode=0, stdout=b"200\t8192\t0.25\t0.10", stderr=b"")
        with patch.object(app.subprocess, "run", return_value=short_down):
            m = app.transfer(12345, upload=False)
        self.assertFalse(m["complete"])
        self.assertEqual(m["bytes"], 8192)
        self.assertEqual(m["target_bytes"], 4 * 1024 ** 2)

        full_down = unittest.mock.Mock(returncode=0, stdout=f"200\t{4 * 1024 ** 2}\t1.2\t0.15".encode(), stderr=b"")
        with patch.object(app.subprocess, "run", return_value=full_down):
            m_ok = app.transfer(12345, upload=False)
        self.assertTrue(m_ok["complete"])

        short_up = unittest.mock.Mock(returncode=0, stdout=b"200\t8192\t0.20\t0.10", stderr=b"")
        with patch.object(app.subprocess, "run", return_value=short_up):
            m_up = app.transfer(12345, upload=True)
        self.assertFalse(m_up["complete"])
        self.assertEqual(m_up["target_bytes"], 2 * 1024 ** 2)

    def test_speed_measurement_aborts_on_exit_mismatch_without_transfer_or_history(self):
        from contextlib import nullcontext

        node = dict(state(), public_ipv4="198.51.100.157", public_ipv6="2001:db8::1")
        ssh = Mock(return_value={"node": node, "network": {"congestion_control": "bbr"}})
        transfer = Mock(return_value={"bytes": 4 * 1024 ** 2, "target_bytes": 4 * 1024 ** 2,
                                      "seconds": 1, "ttfb_ms": 10, "complete": True})
        with tempfile.TemporaryDirectory() as folder, \
             patch("runtime_env.is_hosted_mode", return_value=True), \
             patch("socket.create_connection") as connect:
            connect.return_value.__enter__.return_value.getpeername.return_value = ("198.51.100.157", 443)
            with self.assertRaisesRegex(ValueError, "出口"):
                app.client_export.speed_measurement(
                    {"id": "primaryvps", "host": "198.51.100.157"},
                    ssh_run_fn=ssh, data_dir=Path(folder),
                    proxy_client_fn=lambda n: nullcontext(1),
                    proxy_trace_fn=lambda port: {"exit_ip": "1.1.1.1"},
                    transfer_fn=transfer,
                )
            transfer.assert_not_called()
            self.assertFalse((Path(folder) / "measurements.json").exists())

    def test_speed_measurement_tracks_source_incomplete_parts_and_dual_stack(self):
        from contextlib import nullcontext

        node = dict(
            state(),
            endpoint="node.example.com",
            ipv6_endpoint="v6.example.com",
            public_ipv4="8.8.8.8",
            public_ipv6="2606:4700:4700::1111",
        )
        ssh = Mock(return_value={"node": node, "network": {"congestion_control": "bbr"}})
        calls = []

        def fake_transfer(port, upload=False):
            calls.append((port, upload))
            # Make upload short to verify incomplete_parts tagging
            if upload:
                return {"bytes": 8192, "target_bytes": 2 * 1024 ** 2, "seconds": 0.5, "ttfb_ms": 20, "complete": False}
            return {"bytes": 4 * 1024 ** 2, "target_bytes": 4 * 1024 ** 2, "seconds": 1.0, "ttfb_ms": 30, "complete": True}

        def fake_connect(addr, timeout=8):
            cm = unittest.mock.MagicMock()
            ep = addr[0]
            peer = ("2606:4700:4700::1111", 443, 0, 0) if (":" in ep or ep == "v6.example.com") else ("8.8.8.8", 443)
            cm.__enter__.return_value.getpeername.return_value = peer
            return cm

        with tempfile.TemporaryDirectory() as folder, \
             patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}), \
             patch("runtime_env.is_hosted_mode", return_value=True), \
             patch("socket.create_connection", side_effect=fake_connect):
            res = app.client_export.speed_measurement(
                {"id": "primaryvps", "host": "8.8.8.8"},
                ssh_run_fn=ssh, data_dir=Path(folder),
                proxy_client_fn=lambda n: nullcontext(1080 if ":" not in n["endpoint"] else 1086),
                proxy_trace_fn=lambda port: {"exit_ip": "8.8.8.8" if port == 1080 else "2606:4700:4700::1111"},
                transfer_fn=fake_transfer,
                stack="dual",
            )
            self.assertTrue(res["dual_stack"])
            self.assertEqual(res["source"], "server")
            self.assertFalse(res["complete"])
            self.assertIn("上传", res["incomplete_parts"])
            self.assertEqual(res["stacks"]["ipv4"]["entry_family"], "ipv4")
            self.assertEqual(res["stacks"]["ipv6"]["entry_family"], "ipv6")
            self.assertEqual(res["stacks"]["ipv6"]["exit_family"], "ipv6")
            saved = json.loads((Path(folder) / "measurements.json").read_text())
            self.assertEqual([row["entry_family"] for row in saved], ["ipv4", "ipv6"])
            self.assertEqual(saved[0]["source"], "server")

    def test_mihomo_profile_avoids_group_name_collisions(self):
        for colliding in ("⚡ 自动优选", "🤖 AI 服务", "代理", "DIRECT", "REJECT", "GLOBAL"):
            with self.subTest(name=colliding):
                node = dict(state(), subscription_name=colliding, ipv6_endpoint="v6.example.test")
                user = dict(node["users"][0], name="u1")
                profile = json.loads(app.mihomo_profile(node, user))
                proxy_names = [p["name"] for p in profile["proxies"]]
                group_names = [g["name"] for g in profile["proxy-groups"]]
                # No proxy may collide with any proxy-group or reserved keyword
                self.assertEqual(len(proxy_names), len(set(proxy_names)))
                self.assertEqual(set(proxy_names) & set(group_names), set())
                self.assertEqual(
                    {n.upper() for n in proxy_names} & {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"},
                    set(),
                )
                # Every group references valid proxy/group names
                valid_targets = set(proxy_names) | set(group_names)
                for g in profile["proxy-groups"]:
                    for target in g["proxies"]:
                        self.assertIn(target, valid_targets)

    def test_collect_usage_treats_idle_user_after_restart_as_sample_ok_but_flags_partial_or_dropped_baseline(self):
        uid_active = "11111111-1111-1111-1111-111111111111"
        uid_idle = "22222222-2222-2222-2222-222222222222"
        s = {
            "monitor_enabled": True,
            "users": [
                {"id": uid_active, "name": "active", "enabled": True, "monitor": True},
                {"id": uid_idle, "name": "idle", "enabled": True, "monitor": True},
            ],
        }
        # Fresh restart: last_snapshot is empty; uid_idle has no traffic yet so Xray omits it from statsquery
        usage_data = {"users": {uid_idle: {"uplink": 500, "downlink": 1000, "last_seen": 100}},
                      "last_snapshot": {}, "hourly": {}, "daily": {}, "reset_at": 1}
        with patch.object(remote, "query_xray_stats", return_value={uid_active: {"uplink": 10, "downlink": 20}}), \
                patch.object(remote, "query_user_online", side_effect=lambda uid: 1 if uid == uid_active else 0):
            res = remote.collect_usage(s, persist=False, data=usage_data)
        self.assertTrue(res[uid_active]["sample_ok"])
        self.assertTrue(res[uid_idle]["sample_ok"])
        self.assertEqual(res[uid_idle]["uplink"], 500)
        self.assertEqual(res[uid_idle]["downlink"], 1000)

        # If uid_idle had a non-zero live snapshot in this cycle and suddenly vanishes -> incomplete sample
        usage_data["last_snapshot"][uid_idle] = {"uplink": 100, "downlink": 200}
        with patch.object(remote, "query_xray_stats", return_value={uid_active: {"uplink": 10, "downlink": 20}}), \
                patch.object(remote, "query_user_online", return_value=0):
            res2 = remote.collect_usage(s, persist=False, data=usage_data)
        self.assertFalse(res2[uid_idle]["sample_ok"])

        # Partial one-sided counter is still flagged incomplete
        usage_data["last_snapshot"].pop(uid_idle, None)
        with patch.object(remote, "query_xray_stats", return_value={uid_active: {"uplink": 10, "downlink": 20}, uid_idle: {"uplink": 5}}), \
                patch.object(remote, "query_user_online", return_value=0):
            res3 = remote.collect_usage(s, persist=False, data=usage_data)
        self.assertFalse(res3[uid_idle]["sample_ok"])

    def test_terminal_session_caps_buffer_and_tracks_sliding_offset(self):
        import terminal_session
        prev = dict(terminal_session.TERMINAL)
        try:
            with patch.object(terminal_session, "MAX_BUFFER_CHARS", 10):
                with terminal_session.TERMINAL_LOCK:
                    terminal_session.TERMINAL.update(proc=None, master=None, buffer="0123456789", base_offset=5, alive=True)
                r1 = terminal_session.terminal_poll(0)
                self.assertEqual(r1["output"], "0123456789")
                self.assertEqual(r1["offset"], 15)
                r2 = terminal_session.terminal_poll(12)
                self.assertEqual(r2["output"], "789")
                self.assertEqual(r2["offset"], 15)
        finally:
            with terminal_session.TERMINAL_LOCK:
                terminal_session.TERMINAL.clear()
                terminal_session.TERMINAL.update(prev)

    def test_remote_inspect_infra_containers_and_summary(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            compose = td_path / "docker-compose.yml"
            caddyfile = td_path / "Caddyfile"
            vault_conf = td_path / "vault.conf"
            vault_acme = td_path / "vault-acme.conf"

            # When /opt/infra/docker-compose.yml is absent, infra_summary gracefully returns None
            with patch.object(remote, "INFRA_COMPOSE_FILE", compose), \
                    patch.object(remote, "INFRA_CADDYFILE", caddyfile), \
                    patch.object(remote, "INFRA_VAULT_NGINX_CONF", vault_conf), \
                    patch.object(remote, "INFRA_VAULT_ACME_CONF", vault_acme):
                self.assertIsNone(remote.infra_summary())

            # 1) Unified zero-Caddy mode (Nginx + Certbot + pure infra-vaultwarden)
            compose.write_text(
                "services:\n  vaultwarden:\n    container_name: infra-vaultwarden\n    ports:\n      - '127.0.0.1:18000:80'\n",
                encoding="utf-8",
            )
            vault_conf.write_text("server {\n    listen 127.0.0.1:8443 ssl;\n    server_name vault.example.com;\n}\n", encoding="utf-8")

            def run_nginx_mode_healthy(cmd, **kw):
                if cmd[:2] == ["systemctl", "is-active"]:
                    return remote.subprocess.CompletedProcess(cmd, 0, "active\n", "")
                if cmd[:2] == ["docker", "inspect"]:
                    self.assertEqual(cmd[-1], "infra-vaultwarden")
                    return remote.subprocess.CompletedProcess(cmd, 0, "running|healthy\n", "")
                raise AssertionError(cmd)

            with patch.object(remote, "INFRA_COMPOSE_FILE", compose), \
                    patch.object(remote, "INFRA_CADDYFILE", caddyfile), \
                    patch.object(remote, "INFRA_VAULT_NGINX_CONF", vault_conf), \
                    patch.object(remote, "INFRA_VAULT_ACME_CONF", vault_acme), \
                    patch.object(remote.subprocess, "run", side_effect=run_nginx_mode_healthy), \
                    patch.object(remote, "_cert_summary_from_file", return_value={"days_left": 71.2, "not_after_utc": "2027-03-01T00:00:00+00:00", "source": "certbot"}):
                summary_ng = remote.infra_summary()
            self.assertIsNotNone(summary_ng)
            self.assertEqual(summary_ng["mode"], "nginx")
            self.assertTrue(summary_ng["active"])
            self.assertEqual([c["name"] for c in summary_ng["containers"]], ["infra-vaultwarden"])
            self.assertEqual(summary_ng["vault_domain"], "vault.example.com")
            self.assertEqual(summary_ng["vault_cert"]["days_left"], 71.2)
            self.assertEqual(summary_ng["vault_cert"]["source"], "certbot")
            self.assertTrue(summary_ng["backup_timer_active"])

            # 2) Transitional legacy Caddy mode compatibility (fallback to 18443 TLS)
            vault_conf.unlink()
            compose.write_text(
                "services:\n  caddy:\n    container_name: infra-caddy\n  vaultwarden:\n    container_name: infra-vaultwarden\n",
                encoding="utf-8",
            )
            caddyfile.write_text("vault.example.com {\n  reverse_proxy vaultwarden:80\n}\n", encoding="utf-8")

            def run_all_healthy(cmd, **kw):
                if cmd[:2] == ["systemctl", "is-active"]:
                    return remote.subprocess.CompletedProcess(cmd, 0, "active\n", "")
                if cmd[:2] == ["docker", "inspect"]:
                    name = cmd[-1]
                    out = "running|none\n" if name == "infra-caddy" else "running|healthy\n"
                    return remote.subprocess.CompletedProcess(cmd, 0, out, "")
                raise AssertionError(cmd)

            with patch.object(remote, "INFRA_COMPOSE_FILE", compose), \
                    patch.object(remote, "INFRA_CADDYFILE", caddyfile), \
                    patch.object(remote, "INFRA_VAULT_NGINX_CONF", vault_conf), \
                    patch.object(remote, "INFRA_VAULT_ACME_CONF", vault_acme), \
                    patch.object(remote.subprocess, "run", side_effect=run_all_healthy), \
                    patch.object(remote, "_cert_summary_from_file", return_value=None), \
                    patch.object(remote, "_local_tls_cert_summary", return_value={"days_left": 82.5, "not_after_utc": "2027-03-18T18:05:04+00:00", "source": "caddy"}):
                summary = remote.infra_summary()
            self.assertIsNotNone(summary)
            self.assertEqual(summary["mode"], "caddy")
            self.assertTrue(summary["active"])
            self.assertTrue(summary["containers_ok"])
            self.assertEqual(summary["vault_domain"], "vault.example.com")
            self.assertEqual(summary["vault_cert"]["days_left"], 82.5)
            self.assertTrue(summary["backup_timer_active"])

            # 3) Docker active, but infra-vaultwarden exited/unhealthy -> infra_active MUST be False
            for bad_out in ("exited|none\n", "running|unhealthy\n"):
                def run_degraded(cmd, **kw):
                    if cmd[:2] == ["systemctl", "is-active"]:
                        return remote.subprocess.CompletedProcess(cmd, 0, "active\n", "")
                    if cmd[:2] == ["docker", "inspect"]:
                        name = cmd[-1]
                        out = "running|none\n" if name == "infra-caddy" else bad_out
                        return remote.subprocess.CompletedProcess(cmd, 0, out, "")
                    raise AssertionError(cmd)

                with patch.object(remote, "INFRA_COMPOSE_FILE", compose), \
                        patch.object(remote.subprocess, "run", side_effect=run_degraded):
                    info = remote.inspect_infra_containers()
                self.assertTrue(info["docker_active"])
                self.assertFalse(info["containers_ok"])
                self.assertFalse(info["active"])

    def test_multi_app_infra_summary_home_analytics_toggle_and_client_direct_rules(self):
        import hosted
        import client_export as ce
        import os

        # 1) remote.infra_summary discovers multiple containers & multiple app domain certificates
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            compose = root / "docker-compose.yml"
            compose.write_text(
                "services:\n"
                "  vaultwarden:\n    container_name: infra-vaultwarden\n"
                "  ntfy:\n    container_name: infra-ntfy\n"
                "  goatcounter:\n    container_name: infra-goatcounter\n",
                encoding="utf-8",
            )
            conf_d = root / "conf.d"
            conf_d.mkdir()
            (conf_d / "vault.conf").write_text("server { server_name vault.example.com; }\n", encoding="utf-8")
            (conf_d / "apps-notify.conf").write_text("server { server_name notify.example.com; }\n", encoding="utf-8")
            (conf_d / "apps-stats.conf").write_text("server { server_name stats.example.com; }\n", encoding="utf-8")

            self.assertEqual(remote._discover_infra_subdomains(conf_dir=conf_d), ["vault", "notify", "stats"])
            # P2-6: multi-level subdomain extraction matches backup_offsite.py suffix stripping
            (conf_d / "apps-multi.conf").write_text("server { server_name a.b.example.com; }\n", encoding="utf-8")
            self.assertEqual(
                remote._discover_infra_subdomains(conf_dir=conf_d, base_domain="example.com"),
                ["vault", "a.b", "notify", "stats"],
            )
            (conf_d / "apps-multi.conf").unlink()
            with patch.object(remote, "INFRA_VAULT_NGINX_CONF", conf_d / "vault.conf"), \
                    patch.object(remote, "_vault_cert_summary", return_value={"days_left": 70.0, "source": "certbot"}), \
                    patch.object(remote, "_cert_summary_from_file", return_value={"days_left": 85.0, "source": "certbot"}):
                doms = remote._discover_infra_domains(mode="nginx", active=True, conf_dir=conf_d)
            self.assertEqual([d["domain"] for d in doms], ["vault.example.com", "notify.example.com", "stats.example.com"])
            self.assertEqual(doms[1]["cert"]["days_left"], 85.0)
            self.assertEqual(doms[2]["cert"]["days_left"], 85.0)

            parsed = remote.parse_infra_compose(compose)
            self.assertEqual(parsed["containers"], ("infra-vaultwarden", "infra-ntfy", "infra-goatcounter"))

        # 2) hosted.render_home_html: OFF by default (byte-identical, zero external CSP), ON injects GoatCounter only on /
        disk_home = (app.BASE / "web" / "home.html").read_bytes()
        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": ""}):
            raw_off, hdrs_off = hosted.render_home_html()
        self.assertEqual(raw_off, disk_home)
        self.assertEqual(hdrs_off, {})
        self.assertNotIn(b"goatcounter", raw_off)

        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": "https://stats.example.com"}):
            raw_on, hdrs_on = hosted.render_home_html()
        self.assertIn(b'data-goatcounter="https://stats.example.com/count"', raw_on)
        self.assertIn(b'src="https://stats.example.com/count.js"', raw_on)
        self.assertIn("script-src 'self' https://stats.example.com", hdrs_on["Content-Security-Policy"])
        self.assertIn("connect-src 'self' https://stats.example.com", hdrs_on["Content-Security-Policy"])
        # Invalid/unsafe analytics origin is ignored fail-closed
        with patch.dict(os.environ, {"VPS_HOME_ANALYTICS_ORIGIN": "http://evil.com; script-src *"}):
            raw_bad, hdrs_bad = hosted.render_home_html()
        self.assertEqual(raw_bad, disk_home)
        self.assertEqual(hdrs_bad, {})

        # 3) Client 4-format rules cover notify.example.com & stats.example.com via example.com direct suffix (zero proxy loopback)
        node = {
            "name": "PrimaryVPS", "endpoint": "node.example.com", "port": 443,
            "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef",
            "public_ipv4": "198.51.100.10",
        }
        user = {"id": "11111111-1111-4111-8111-111111111111", "name": "u1", "enabled": True}
        sr = ce.shadowrocket_rules(node)
        self.assertIn("DOMAIN-SUFFIX,example.com,DIRECT", sr)
        mihomo = json.loads(ce.mihomo_profile(node, user))
        self.assertIn("DOMAIN-SUFFIX,example.com,DIRECT", mihomo["rules"])
        self.assertIn("*.example.com", mihomo["dns"]["fake-ip-filter"])
        self.assertIn("+.example.com", mihomo["dns"]["nameserver-policy"])
        singbox = json.loads(ce.singbox_profile(node, user))
        self.assertTrue(
            any(r.get("outbound") == "direct" and "example.com" in (r.get("domain_suffix") or []) for r in singbox["route"]["rules"])
        )


class P1FeaturesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)
        p = patch.object(app, "DATA", self.data)
        p.start()
        self.addCleanup(p.stop)

    def test_prefs_defaults_backward_compat_and_atomic_persistence(self):
        import panel_prefs
        # Missing file returns safe backward-compatible defaults
        d = panel_prefs.load_prefs(self.data)
        self.assertEqual(d["routing_prefs"], {"direct_domains": [], "block_ads": False})
        self.assertTrue(d["subscription_ui"]["show_clash"])
        self.assertTrue(d["subscription_ui"]["show_qrcode"])
        self.assertEqual(d["billing_plans"], {})
        self.assertEqual(d["sni_candidates"], list(panel_prefs.DEFAULT_SNI_CANDIDATES))

        # Save subscription_ui with control chars stripped and verify 0o600 mode
        saved = app.manage_prefs({
            "op": "save_subscription_ui",
            "subscription_ui": {
                "brand_title": "  My\x00Net\n ",
                "invite_note": "欢迎使用\x07\r\n第二行",
                "sub_note": "<script>alert(1)</script>",
                "support_note": "联系管理员",
                "show_clash": False,
                "show_shadowrocket": True,
                "show_singbox": False,
                "show_raw_uri": True,
                "show_qrcode": False,
            },
        })
        self.assertEqual(saved["subscription_ui"]["brand_title"], "MyNet")
        self.assertEqual(saved["subscription_ui"]["invite_note"], "欢迎使用\n第二行")
        self.assertFalse(saved["subscription_ui"]["show_clash"])
        self.assertFalse(saved["subscription_ui"]["show_qrcode"])
        prefs_file = self.data / panel_prefs.PREFS_FILENAME
        self.assertTrue(prefs_file.is_file())
        self.assertEqual(prefs_file.stat().st_mode & 0o777, 0o600)

        # Reject unknown fields, over-length text, and non-bool toggles
        with self.assertRaises(ValueError):
            panel_prefs.validate_subscription_ui({"unknown": 1})
        with self.assertRaises(ValueError):
            panel_prefs.validate_subscription_ui({"brand_title": "a" * 41})
        with self.assertRaises(ValueError):
            panel_prefs.validate_subscription_ui({"show_clash": "yes"})

    def test_routing_prefs_validation_and_three_client_priority(self):
        import client_export as ce
        import panel_prefs

        rp = panel_prefs.validate_routing_prefs({
            "direct_domains": ["  MyBank.Example.CN. ", "*.Corp.Example.Org", "mybank.example.cn", "doubleclick.net"],
            "block_ads": True,
        })
        self.assertEqual(rp["direct_domains"], ["mybank.example.cn", "*.corp.example.org", "doubleclick.net"])
        self.assertTrue(rp["block_ads"])

        # Reject invalid/injection inputs
        for bad in (
            "bad domain.com",
            "foo.com\nDOMAIN,evil.com,DIRECT",
            "*.com",
            "203.0.113.4",
            "foo.com,DIRECT",
            "foo.com:443",
            "*.*.example.com",
            "http://example.com",
        ):
            with self.assertRaises(ValueError, msg=f"应拒绝非法域名: {bad!r}"):
                panel_prefs.validate_routing_prefs({"direct_domains": [bad], "block_ads": False})
        with self.assertRaises(ValueError):
            panel_prefs.validate_routing_prefs({"direct_domains": [f"d{i}.example.com" for i in range(201)], "block_ads": False})

        node = {
            "name": "主节点", "endpoint": "node.example.com", "port": 443,
            "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef",
            "public_ipv4": "198.51.100.10",
        }
        user = {"id": "11111111-1111-4111-8111-111111111111", "name": "u1", "enabled": True}

        # Mihomo: custom direct rules come BEFORE offline ad-block & RULE-SET,ads,REJECT
        mh = json.loads(ce.mihomo_profile(node, user, routing_prefs=rp))
        rules = mh["rules"]
        idx_exact = rules.index("DOMAIN,mybank.example.cn,DIRECT")
        idx_suffix = rules.index("DOMAIN-SUFFIX,corp.example.org,DIRECT")
        idx_override = rules.index("DOMAIN,doubleclick.net,DIRECT")
        idx_ad_reject = rules.index("DOMAIN-SUFFIX,doubleclick.net,REJECT")
        idx_ruleset_ads = rules.index("RULE-SET,ads,REJECT")
        self.assertLess(idx_exact, idx_ad_reject)
        self.assertLess(idx_suffix, idx_ad_reject)
        self.assertLess(idx_override, idx_ad_reject)
        self.assertLess(idx_ad_reject, idx_ruleset_ads)
        self.assertIn("+.corp.example.org", mh["dns"]["fake-ip-filter"])
        self.assertNotIn("*.corp.example.org", mh["dns"]["fake-ip-filter"])
        self.assertIn("+.corp.example.org", mh["dns"]["nameserver-policy"])

        # P1-1: custom direct cloudflare.com / *.cloudflare.com overrides builtin PROXY & overseas DoH across all 3 clients
        rp_cf = {"direct_domains": ["cloudflare.com", "*.cloudflare.com", "*.corp.example.org"], "block_ads": True}
        mh_cf = json.loads(ce.mihomo_profile(node, user, routing_prefs=rp_cf))
        self.assertEqual(mh_cf["dns"]["nameserver-policy"]["+.cloudflare.com"][0], "https://doh.pub/dns-query")
        self.assertEqual(mh_cf["dns"]["nameserver-policy"]["cloudflare.com"][0], "https://doh.pub/dns-query")
        self.assertIn("+.corp.example.org", mh_cf["dns"]["fake-ip-filter"])
        self.assertLess(mh_cf["rules"].index("DOMAIN,cloudflare.com,DIRECT"), mh_cf["rules"].index("DOMAIN-SUFFIX,cloudflare.com,代理"))

        sb_cf = json.loads(ce.singbox_profile(node, user, routing_prefs=rp_cf))
        sb_cf_rules = sb_cf["route"]["rules"]
        idx_sb_cf_dir = next(i for i, r in enumerate(sb_cf_rules) if r.get("outbound") == "direct" and "cloudflare.com" in (r.get("domain") or []))
        idx_sb_cf_prx = next(i for i, r in enumerate(sb_cf_rules) if r.get("outbound") != "direct" and "cloudflare.com" in (r.get("domain_suffix") or []))
        self.assertLess(idx_sb_cf_dir, idx_sb_cf_prx)

        sr_cf = ce.shadowrocket_rules(node, routing_prefs=rp_cf)
        self.assertLess(sr_cf.index("DOMAIN,cloudflare.com,DIRECT"), sr_cf.index("DOMAIN-SUFFIX,cloudflare.com,PROXY"))
        injected_cf = ce.inject_site_direct_rules(ce.shadowrocket_rules(node), routing_prefs=rp_cf)
        self.assertLess(injected_cf.index("DOMAIN,cloudflare.com,DIRECT"), injected_cf.index("DOMAIN-SUFFIX,cloudflare.com,PROXY"))

        # Sing-box: custom direct rules come BEFORE offline ad-block & geosite-ads
        sb = json.loads(ce.singbox_profile(node, user, routing_prefs=rp))
        sb_rules = sb["route"]["rules"]
        idx_sb_exact = next(i for i, r in enumerate(sb_rules) if r.get("outbound") == "direct" and "mybank.example.cn" in (r.get("domain") or []))
        idx_sb_suffix = next(i for i, r in enumerate(sb_rules) if r.get("outbound") == "direct" and "corp.example.org" in (r.get("domain_suffix") or []))
        idx_sb_ad = next(i for i, r in enumerate(sb_rules) if r.get("action") == "reject" and "doubleclick.net" in (r.get("domain_suffix") or []))
        idx_sb_geosite_ad = next(i for i, r in enumerate(sb_rules) if r == {"rule_set": ["geosite-ads"], "action": "reject"})
        self.assertLess(idx_sb_exact, idx_sb_ad)
        self.assertLess(idx_sb_suffix, idx_sb_ad)
        self.assertLess(idx_sb_ad, idx_sb_geosite_ad)

        # Shadowrocket builtin & payload cache respect routing_prefs
        sr_default = ce.shadowrocket_rules(node)
        self.assertNotIn("DOMAIN-SUFFIX,doubleclick.net,REJECT", sr_default)
        sr_custom = ce.shadowrocket_rules(node, routing_prefs=rp)
        self.assertIn("DOMAIN,mybank.example.cn,DIRECT", sr_custom)
        self.assertIn("DOMAIN-SUFFIX,corp.example.org,DIRECT", sr_custom)
        self.assertIn("DOMAIN-SUFFIX,doubleclick.net,REJECT", sr_custom)
        self.assertLess(sr_custom.index("DOMAIN,doubleclick.net,DIRECT"), sr_custom.index("DOMAIN-SUFFIX,doubleclick.net,REJECT"))

        # P0-1: anonymous payload defaults to NOT injecting custom direct whitelist; token-authed passes include_custom_prefs=True
        payload1, _ = ce.get_shadowrocket_rules_payload(self.data, allow_fetch=False)
        self.assertNotIn("DOMAIN,mybank.example.cn,DIRECT", payload1)
        app.manage_prefs({"op": "save_routing_prefs", "routing_prefs": rp})
        payload_anon, _ = ce.get_shadowrocket_rules_payload(self.data, allow_fetch=False)
        self.assertNotIn("DOMAIN,mybank.example.cn,DIRECT", payload_anon)
        self.assertNotIn("DOMAIN-SUFFIX,doubleclick.net,REJECT", payload_anon)
        payload2, _ = ce.get_shadowrocket_rules_payload(self.data, allow_fetch=False, include_custom_prefs=True)
        self.assertIn("DOMAIN,mybank.example.cn,DIRECT", payload2)
        self.assertIn("DOMAIN-SUFFIX,doubleclick.net,REJECT", payload2)

        # Johnshall upstream merge: deduplicates overlapping ad/site/IP-CIDR(no-resolve) rules & guarantees custom DIRECT wins first-match
        johnshall_like = (
            "# build time: 2026-12-25\n"
            "[General]\nipv6 = false\nbypass-system = true\n"
            "[Rule]\n"
            "IP-CIDR,1.1.1.1/32,PROXY\n"
            "IP-CIDR,10.0.0.0/8,DIRECT\n"
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
            "DOMAIN-SUFFIX, doubleclick.net, REJECT\n"
            "DOMAIN-SUFFIX,example-ad.test,REJECT\n"
            "DOMAIN-SUFFIX,upstream-proxy.test,PROXY\n"
            "FINAL,PROXY\n"
        )
        rp_overlap = {
            "direct_domains": ["example.com", "*.baidu.com", "example-ad.test", "*.upstream-proxy.test", "doubleclick.net"],
            "block_ads": True,
        }
        merged = ce.inject_site_direct_rules(johnshall_like, routing_prefs=rp_overlap)
        merged_lines = [line.strip() for line in merged.splitlines()]
        self.assertEqual(merged_lines.count("DOMAIN,example.com,DIRECT"), 1)
        self.assertEqual(merged_lines.count("IP-CIDR,1.1.1.1/32,PROXY,no-resolve"), 1)
        self.assertEqual(merged_lines.count("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"), 1)
        self.assertEqual(
            sum(1 for l in merged_lines if l.replace(" ", "").casefold() == "domain-suffix,doubleclick.net,reject"),
            1,
        )
        self.assertLess(merged_lines.index("DOMAIN,example-ad.test,DIRECT"), merged_lines.index("DOMAIN-SUFFIX,example-ad.test,REJECT"))
        self.assertLess(merged_lines.index("DOMAIN-SUFFIX,upstream-proxy.test,DIRECT"), merged_lines.index("DOMAIN-SUFFIX,upstream-proxy.test,PROXY"))
        self.assertLess(merged_lines.index("DOMAIN,doubleclick.net,DIRECT"), merged_lines.index("DOMAIN-SUFFIX,doubleclick.net,REJECT"))
        # Strict idempotency even when upstream omits ,no-resolve on IP-CIDR rules
        self.assertEqual(ce.inject_site_direct_rules(merged, routing_prefs=rp_overlap), merged)
        # Fallback builtin Shadowrocket rules also deduplicate site direct, custom domestic overlap (*.baidu.com), and ad/domestic overlap
        sr_fallback = ce.shadowrocket_rules(node, routing_prefs=rp_overlap)
        fb_lines = [line.strip() for line in sr_fallback.splitlines()]
        self.assertEqual(fb_lines.count("DOMAIN,example.com,DIRECT"), 1)
        self.assertEqual(fb_lines.count("DOMAIN-SUFFIX,baidu.com,DIRECT"), 1)
        self.assertIn("DOMAIN-SUFFIX,tanx.com,REJECT", fb_lines)
        self.assertNotIn("DOMAIN-SUFFIX,tanx.com,DIRECT", fb_lines)
        self.assertIn("DOMAIN-SUFFIX,mmstat.com,REJECT", fb_lines)
        self.assertNotIn("DOMAIN-SUFFIX,mmstat.com,DIRECT", fb_lines)
        # Mihomo & Sing-box deduplicate site domain and filter overlapping ad domains (tanx.com/mmstat.com) out of fallback DOMESTIC when block_ads=True
        mh_overlap = json.loads(ce.mihomo_profile(node, user, routing_prefs=rp_overlap))
        self.assertEqual(mh_overlap["rules"].count("DOMAIN,example.com,DIRECT"), 1)
        self.assertEqual(mh_overlap["rules"].count("DOMAIN-SUFFIX,baidu.com,DIRECT"), 1)
        self.assertIn("DOMAIN-SUFFIX,tanx.com,REJECT", mh_overlap["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,tanx.com,DIRECT", mh_overlap["rules"])
        self.assertIn("DOMAIN-SUFFIX,mmstat.com,REJECT", mh_overlap["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,mmstat.com,DIRECT", mh_overlap["rules"])
        sb_overlap = json.loads(ce.singbox_profile(node, user, routing_prefs=rp_overlap))
        self.assertEqual(sum(1 for r in sb_overlap["route"]["rules"] if "example.com" in (r.get("domain") or [])), 1)
        sb_domestic_rule = next(
            r for r in sb_overlap["route"]["rules"]
            if r.get("outbound") == "direct" and "baidu.com" in (r.get("domain_suffix") or []) and "cn" in (r.get("domain_suffix") or [])
        )
        self.assertNotIn("tanx.com", sb_domestic_rule["domain_suffix"])
        self.assertNotIn("mmstat.com", sb_domestic_rule["domain_suffix"])
        # When block_ads=False, DOMESTIC retains tanx.com/mmstat.com for backward compatibility
        mh_default = json.loads(ce.mihomo_profile(node, user, routing_prefs={"direct_domains": [], "block_ads": False}))
        self.assertIn("DOMAIN-SUFFIX,tanx.com,DIRECT", mh_default["rules"])
        sb_default = json.loads(ce.singbox_profile(node, user, routing_prefs={"direct_domains": [], "block_ads": False}))
        sb_def_dom = next(r for r in sb_default["route"]["rules"] if r.get("outbound") == "direct" and "cn" in (r.get("domain_suffix") or []))
        self.assertIn("tanx.com", sb_def_dom["domain_suffix"])

    def test_billing_plan_sni_candidates_and_speed_history_management(self):
        import panel_prefs

        # Billing plan CRUD + validation
        saved = app.manage_prefs({
            "op": "save_billing_plan",
            "host_id": "host_a",
            "billing_plan": {
                "reset_day": 31,
                "monthly_quota_gb": 1000,
                "monthly_cost": 9.99,
                "currency": "USD",
                "warn_percent": 80,
                "note": "LAX Pro",
            },
        })
        self.assertEqual(saved["billing_plans"]["host_a"]["reset_day"], 31)
        with self.assertRaises(ValueError):
            panel_prefs.validate_billing_plan({"reset_day": 32})
        with self.assertRaises(ValueError):
            panel_prefs.validate_billing_plan({"currency": "BTC"})
        with self.assertRaises(ValueError):
            panel_prefs.validate_billing_plan({"warn_percent": 5})
        deleted = app.manage_prefs({"op": "delete_billing_plan", "host_id": "host_a"})
        self.assertNotIn("host_a", deleted["billing_plans"])

        # SNI candidate list validation, dedup, cap <= 20
        sni_saved = app.manage_prefs({
            "op": "save_sni_candidates",
            "sni_candidates": ["WWW.Apple.com.", "www.apple.com", "itunes.apple.com"],
        })
        self.assertEqual(sni_saved["sni_candidates"], ["www.apple.com", "itunes.apple.com"])
        with self.assertRaises(ValueError):
            panel_prefs.validate_sni_candidates(["*.apple.com"])
        with self.assertRaises(ValueError):
            panel_prefs.validate_sni_candidates(["1.1.1.1"])
        with self.assertRaises(ValueError):
            panel_prefs.validate_sni_candidates([f"s{i}.example.com" for i in range(21)])

        # Speedtest history bounded at 50 per host, supports single delete and host-isolated clear
        host_a = {"id": "host_a", "name": "Node A", "host": "198.51.100.10", "port": 22, "user": "root"}
        host_b = {"id": "host_b", "name": "Node B", "host": "198.51.100.20", "port": 22, "user": "root"}
        app.save_hosts({"hosts": [host_a, host_b]})
        items = [
            {"id": f"rec-a-{i}", "host_id": "host_a", "host_name": "Node A", "sni": "www.apple.com",
             "tested_at": 1700000000 + i, "tcp_connect_ms": 20 + i}
            for i in range(55)
        ] + [
            {"id": "rec-b-1", "host_id": "host_b", "host_name": "Node B", "sni": "www.microsoft.com",
             "tested_at": 1700001000, "tcp_connect_ms": 30}
        ]
        (self.data / "measurements.json").write_text(json.dumps(items), encoding="utf-8")
        got_a = app.action({"host_id": "host_a", "action": "measurements"})
        self.assertEqual(len(got_a["measurements"]), 50)
        self.assertEqual(got_a["measurements"][0]["id"], "rec-a-5")
        self.assertEqual(got_a["measurements"][-1]["id"], "rec-a-54")

        after_del = app.action({"host_id": "host_a", "action": "delete_measurement", "args": {"measurement_id": "rec-a-54"}})
        self.assertFalse(any(m["id"] == "rec-a-54" for m in after_del["measurements"]))
        after_clear = app.action({"host_id": "host_a", "action": "clear_measurements"})
        self.assertEqual(after_clear["measurements"], [])
        got_b = app.action({"host_id": "host_b", "action": "measurements"})
        self.assertEqual(len(got_b["measurements"]), 1)
        self.assertEqual(got_b["measurements"][0]["id"], "rec-b-1")

    def test_frontend_billing_cycle_unit_switch_and_csv_formula_protection(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js unavailable")
        script = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const usageSrc = fs.readFileSync(process.argv[1], 'utf8');
const prefsSrc = fs.readFileSync(process.argv[2], 'utf8');
const ctx = {
  Date, Number, Object, Array, Math, String, Boolean,
  location: {origin: 'https://example.com'},
  panelPrefs: null,
  $: () => null,
  sampleFailed: () => false,
  formatBytes: (n, unit) => {
    if (unit === 'gib') return (n / (1024 ** 3)).toFixed(2) + ' GiB';
    if (unit === 'gb') return (n / 1e9).toFixed(2) + ' GB';
    return String(n);
  },
};
vm.createContext(ctx);
vm.runInContext(usageSrc.slice(usageSrc.indexOf('const ISO_DATE_RE'), usageSrc.indexOf('function renderUsageDashboard(')), ctx);
vm.runInContext(prefsSrc.slice(0, prefsSrc.indexOf('function readSubUiForm(')), ctx);

// 1) Billing cycle short-month & leap-year boundaries
assert.deepEqual(ctx.computeBillingCycle('2026-02-28', 31), {start: '2026-02-28', end: '2026-03-30', nextReset: '2026-03-31'});
assert.deepEqual(ctx.computeBillingCycle('2026-02-15', 31), {start: '2026-01-31', end: '2026-02-27', nextReset: '2026-02-28'});
assert.deepEqual(ctx.computeBillingCycle('2024-02-28', 31), {start: '2024-01-31', end: '2024-02-28', nextReset: '2024-02-29'});
assert.deepEqual(ctx.computeBillingCycle('2024-02-29', 31), {start: '2024-02-29', end: '2024-03-30', nextReset: '2024-03-31'});
assert.deepEqual(ctx.computeBillingCycle('2026-01-05', 15), {start: '2025-12-15', end: '2026-01-14', nextReset: '2026-01-15'});
assert.deepEqual(ctx.computeBillingCycle('2026-12-20', 15), {start: '2026-12-15', end: '2027-01-14', nextReset: '2027-01-15'});

// 2) CSV formula injection protection (incl. leading ZWSP, BOM, LF) & UTF-8 BOM + RFC 4180 escaping
for (const payload of ['=1+1', '+cmd|calc', '-2+3', '@SUM(A1)', '  =HYPERLINK("x")', '\t=1+1', '\r=1+1', '\n=1+1', '\u200b=1+1', '\ufeff+cmd']) {
  const safe = ctx.csvSafeCell(payload);
  const unquoted = safe.startsWith('"') && safe.endsWith('"') ? safe.slice(1, -1).replace(/""/g, '"') : safe;
  assert(unquoted.startsWith("'"), `Formula payload not neutralized: ${JSON.stringify(payload)} -> ${safe}`);
}
assert.strictEqual(ctx.csvSafeCell('hello, "world"'), '"hello, ""world""' + '"');
const csv = ctx.buildUsageCsv([
  {key: '2026-03-01', uplink: 100, downlink: 200, total: 300, display: '300', incomplete: false, uncertain: false},
  {key: '2026-03-02', uplink: 0, downlink: 50, total: 50, display: '≥ 50', incomplete: true, uncertain: false},
  {key: '2026-03-03', uplink: 10, downlink: 10, total: 20, display: '归属不确定', incomplete: false, uncertain: true},
], {hostScope: '=EVIL_HOST', userScope: '+USER,1'});
assert(csv.startsWith('\uFEFF'));
assert(csv.includes("'=EVIL_HOST"));
assert(csv.includes('"\'+USER,1"'));
assert(csv.includes(',精确\r\n'));
assert(csv.includes(',估算\r\n'));
assert(csv.includes(',归属待定\r\n'));

// 3) Invite text customization respects brand, invite_note, support_note & toggles (incl. all-off convergence)
const invite = ctx.buildWechatInviteText('iPhone', 'https://example.com/sub/abc', {
  brand_title: '家宽网络',
  invite_note: '仅限家人使用',
  support_note: '问题找张三',
  show_shadowrocket: false,
  show_clash: true,
  show_singbox: false,
});
assert(invite.includes('【家宽网络】'));
assert(invite.includes('仅限家人使用'));
assert(invite.includes('问题找张三'));
assert(!invite.includes('Shadowrocket'));
assert(invite.includes('Clash Verge Rev / FlClash'));
assert(!invite.includes('Sing-box'));

const inviteAllOff = ctx.buildWechatInviteText('Phone', 'https://example.com/sub/abc', {
  show_shadowrocket: false,
  show_clash: false,
  show_singbox: false,
  show_raw_uri: false,
});
assert(!inviteAllOff.includes('Shadowrocket'));
assert(!inviteAllOff.includes('Clash'));
assert(!inviteAllOff.includes('Sing-box'));
assert(!inviteAllOff.includes('备用地址'));
"""
        res = subprocess.run(
            [node, "-e", script, str(app.BASE / "web" / "ui-usage.js"), str(app.BASE / "web" / "ui-prefs.js")],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_measurements_store_resilience_stable_legacy_id_and_symlink_rejection(self):
        import measurements_store as ms

        # Corrupt JSON & non-dict elements tolerated cleanly
        mpath = self.data / ms.MEASUREMENTS_FILENAME
        mpath.write_text("{not valid json", encoding="utf-8")
        self.assertEqual(ms.list_measurements(self.data, "h1")["measurements"], [])

        mpath.write_text(json.dumps([
            "bad-str",
            123,
            None,
            {"host_id": "h1", "tested_at": 1700000001, "entry_family": "ipv4", "tcp_connect_ms": 15},
            {"host_id": "h1", "tested_at": 1700000002, "entry_family": "ipv6", "tcp_connect_ms": 22},
        ]), encoding="utf-8")
        listed1 = ms.list_measurements(self.data, "h1")["measurements"]
        self.assertEqual(len(listed1), 2)
        id0, id1 = listed1[0]["id"], listed1[1]["id"]
        self.assertTrue(id0.startswith("legacy-") and id1.startswith("legacy-") and id0 != id1)

        # Delete first record; second record's stable content-hash legacy ID must NOT drift
        after_del = ms.delete_measurement(self.data, "h1", id0)["measurements"]
        self.assertEqual(len(after_del), 1)
        self.assertEqual(after_del[0]["id"], id1)
        after_del2 = ms.delete_measurement(self.data, "h1", id1)["measurements"]
        self.assertEqual(after_del2, [])

        # Symlink target rejected
        real_target = self.data / "other.json"
        real_target.write_text("[]", encoding="utf-8")
        mpath.unlink(missing_ok=True)
        mpath.symlink_to(real_target)
        with self.assertRaisesRegex(ValueError, "路径异常"):
            ms.list_measurements(self.data, "h1")
        with self.assertRaisesRegex(ValueError, "路径异常"):
            ms.append_measurement(self.data, "h1", {"tested_at": 1})
        mpath.unlink()

    def test_billing_plan_cap_explicit_error_and_host_delete_cleanup(self):
        import panel_prefs
        import retirement

        # Fill up to MAX_BILLING_PLANS (128) and verify 129th raises ValueError instead of silent truncation
        prefs = panel_prefs.default_prefs()
        prefs["billing_plans"] = {
            f"host_{i:03d}": panel_prefs.validate_billing_plan({"reset_day": 1, "monthly_quota_gb": 100})
            for i in range(panel_prefs.MAX_BILLING_PLANS)
        }
        panel_prefs.save_prefs(self.data, prefs)
        with self.assertRaisesRegex(ValueError, "最多保存"):
            app.manage_prefs({
                "op": "save_billing_plan",
                "host_id": "host_overflow",
                "billing_plan": {"reset_day": 1, "monthly_quota_gb": 100},
            })
        # Updating an existing host plan at cap is allowed
        updated = app.manage_prefs({
            "op": "save_billing_plan",
            "host_id": "host_000",
            "billing_plan": {"reset_day": 15, "monthly_quota_gb": 500},
        })
        self.assertEqual(updated["billing_plans"]["host_000"]["reset_day"], 15)

        # Retiring a host removes its orphaned billing plan from panel-prefs.json
        target = {"id": "host_000", "name": "Old Node", "host": "198.51.100.88", "port": 22, "user": "root"}
        keep = {"id": "host_001", "name": "Keep Node", "host": "198.51.100.89", "port": 22, "user": "root"}
        app.save_hosts({"hosts": [target, keep]})
        with patch.object(app, "ssh_run", return_value={"presence": "absent"}):
            retirement.retire(app, app.load_hosts(), {"op": "delete", "host_id": "host_000"})
        after_prefs = panel_prefs.load_prefs(self.data)
        self.assertNotIn("host_000", after_prefs["billing_plans"])
        self.assertIn("host_001", after_prefs["billing_plans"])

    def test_alert_config_mock_transport_and_home_ui_validation(self):
        import alert_config
        import home_ui

        alert_config.save_alert_config(self.data, {
            "enabled": True,
            "server_url": "https://notify.example.com/",
            "topic": "ops_alert-1",
            "auth_token": "secret-token-xyz9",
            "priority": 4,
            "cooldown_minutes": 20,
        })
        captured = []
        def mock_transport(url, headers, body):
            captured.append((url, headers, body))
            return {"status": 200}

        res = alert_config.simulate_alert(self.data, "quota_warn", transport=mock_transport)
        self.assertTrue(res["mock_transport_called"])
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0][0], "https://notify.example.com/ops_alert-1")
        self.assertEqual(captured[0][1]["Authorization"], "Bearer secret-token-xyz9")
        # Public return dict still redacts token
        self.assertEqual(res["headers"]["Authorization"], "Bearer ****xyz9")
        self.assertNotIn("secret-token-xyz9", json.dumps(res))

        # home_ui enforces custom_links <= 8 and rejects unsafe schemes, empty userinfo, bad ports & obfuscated banned terms
        with self.assertRaises(ValueError):
            home_ui.validate_home_ui({"custom_links": [{"label": f"L{i}", "url": f"https://example.com/{i}"} for i in range(9)]})
        for bad in (
            "javascript:alert(1)",
            "data:text/html,hi",
            "vbscript:x",
            "http://example.com",
            "//evil.com",
            "https://:@example.com",
            "https://@example.com",
            "https://example.com:99999",
            "https://example.com:abc",
            "https://example.com:0",
            "https://example.com/\\bad",
            "https://example.com/\u200bhidden",
            "https://example.com/" + bytes.fromhex("7275737425363465736b").decode(),
            "https://example.com/" + bytes.fromhex("72757374253235363465736b").decode(),
            "https://example.com/" + bytes.fromhex("7670735f726573746f636b").decode(),
            "https://example.com/" + bytes.fromhex("727573742d6465736b").decode(),
        ):
            with self.assertRaises(ValueError, msg=f"Should reject home_ui URL: {bad!r}"):
                home_ui.validate_public_url(bad)
        self.assertEqual(home_ui.validate_public_url("/panel/"), "/panel/")
        self.assertEqual(home_ui.validate_public_url("https://docs.example.com/a"), "https://docs.example.com/a")
        self.assertEqual(home_ui.validate_public_url("HTTPS://Docs.Example.COM/Guide?x=1"), "https://docs.example.com/Guide?x=1")

        # P0-1: alert_config rejects hex/octal/mixed-radix IPv4 SSRF bypasses, empty userinfo, and invalid ports
        for ssrf_url in (
            "https://0x7f.0x0.0x0.0x1",
            "https://127.0.0.0x1",
            "https://0x7f.0x1",
            "https://0177.0.0.0x1",
            "https://169.254.169.0xfe",
            "https://:@notify.example.com",
            "https://@notify.example.com",
            "https://notify.example.com:99999",
            "https://notify.example.com:abc",
            "https://notify.example.com:0",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject SSRF/bad alert URL: {ssrf_url!r}") as caught:
                alert_config.validate_ntfy_server_url(ssrf_url)
            # Ensure unified Chinese error message (no raw Python internal port errors)
            self.assertNotIn("Port could not be cast", str(caught.exception))
            self.assertNotIn("Port out of range", str(caught.exception))
        # Valid punycode TLD & standard port accepted
        self.assertEqual(alert_config.validate_ntfy_server_url("https://notify.xn--fiqs8s:8443/"), "https://notify.xn--fiqs8s:8443")

        # P2-1: mutually exclusive clear_token + non-empty auth_token raises ValueError
        with self.assertRaisesRegex(ValueError, "不能同时填写新鉴权令牌与勾选清空密钥"):
            alert_config.save_alert_config(self.data, {
                "auth_token": "new-secret-token",
                "clear_token": True,
            })

    def test_retirement_concurrent_prefs_update_and_dirty_measurements_resilience(self):
        import panel_prefs
        import retirement

        target = {"id": "ret_old", "name": "Old Node", "host": "198.51.100.71", "port": 22, "user": "root"}
        keep = {"id": "ret_keep", "name": "Keep Node", "host": "198.51.100.72", "port": 22, "user": "root"}
        app.save_hosts({"hosts": [target, keep]})
        app.manage_prefs({
            "op": "save_billing_plan",
            "host_id": "ret_old",
            "billing_plan": {"reset_day": 1, "monthly_quota_gb": 500},
        })
        app.manage_prefs({
            "op": "save_billing_plan",
            "host_id": "ret_keep",
            "billing_plan": {"reset_day": 10, "monthly_quota_gb": 1000},
        })
        # Dirty measurements & device-measurements rows (non-dict and missing host_id)
        (self.data / "measurements.json").write_text(json.dumps([
            "bad-entry",
            None,
            {"no_host_id": True},
            {"id": "m-old", "host_id": "ret_old", "tested_at": 1700000001},
            {"id": "m-keep", "host_id": "ret_keep", "tested_at": 1700000002},
        ]), encoding="utf-8")
        (self.data / "device-measurements.json").write_text(json.dumps([
            123,
            {"orphan": True},
            {"host_id": "ret_old", "tested_at": 1700000001},
            {"host_id": "ret_keep", "tested_at": 1700000002},
        ]), encoding="utf-8")

        def ssh_with_concurrent_prefs_write(host, req):
            # Simulate a concurrent fast-local prefs write arriving during the slow SSH window
            with app.PREFS_LOCK:
                app.manage_prefs({
                    "op": "save_sni_candidates",
                    "sni_candidates": ["www.microsoft.com", "concurrent.example.com"],
                })
            return {"presence": "absent"}

        with patch.object(app, "ssh_run", side_effect=ssh_with_concurrent_prefs_write):
            res = retirement.retire(app, app.load_hosts(), {"op": "delete", "host_id": "ret_old"})
        self.assertEqual([h["id"] for h in res["hosts"]], ["ret_keep"])
        # Concurrent prefs update must NOT be lost, while retired host billing plan is cleaned up
        after_prefs = panel_prefs.load_prefs(self.data)
        self.assertIn("concurrent.example.com", after_prefs["sni_candidates"])
        self.assertNotIn("ret_old", after_prefs["billing_plans"])
        self.assertIn("ret_keep", after_prefs["billing_plans"])
        # Measurements files cleaned without KeyError/TypeError, keeping surviving host records
        m_rows = json.loads((self.data / "measurements.json").read_text(encoding="utf-8"))
        self.assertEqual([r.get("host_id") for r in m_rows if r.get("host_id")], ["ret_keep"])
        d_rows = json.loads((self.data / "device-measurements.json").read_text(encoding="utf-8"))
        self.assertEqual([r.get("host_id") for r in d_rows if r.get("host_id")], ["ret_keep"])

    def test_frontend_csv_24h_per_user_sample_failed_detection(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js unavailable")
        script = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const usageSrc = fs.readFileSync(process.argv[1], 'utf8');
let lastCsv = '';
const ctx = {
  Date, Number, Object, Array, Math, String, Boolean, Map, Set,
  usageRange: '24h',
  usageHostFilter: 'all',
  usageUserFilter: 'u1',
  hosted: false,
  selected: 'h1',
  hosts: [{id: 'h1', name: 'HostA'}],
  current: {
    installed: true,
    node: {
      monitor_enabled: true,
      users: [
        {id: 'u1', name: 'Alice', enabled: true, usage: {sample_ok: false, uplink: 10, downlink: 20, series_24h: [{key: '2026-03-01 10:00', uplink: 10, downlink: 20, total: 30}]}},
        {id: 'u2', name: 'Bob', enabled: true, usage: {sample_ok: true, uplink: 5, downlink: 15, series_24h: [{key: '2026-03-01 10:00', uplink: 5, downlink: 15, total: 20}]}},
      ],
    },
    usage_summary: {
      sample_ok: true,
      series_24h: [{key: '2026-03-01 10:00', uplink: 15, downlink: 35, total: 50}],
      daily_retention: {max_date: '2026-03-01'},
    },
  },
  Blob: class { constructor(parts) { lastCsv = parts.join(''); } },
  URL: { createObjectURL: () => 'blob:mock', revokeObjectURL: () => {} },
  document: {
    createElement: () => ({ click() {}, remove() {} }),
    body: { appendChild() {} },
  },
  setTimeout: () => {},
  notice: () => {},
  $: (id) => ({ value: id === 'usage-date-preset' ? '7' : '' }),
  configurationStatus: () => ctx.current,
  formatTrafficBytes: n => `${n} B`,
  formatBytes: n => `${n} B`,
};
vm.createContext(ctx);
vm.runInContext(usageSrc.slice(0, usageSrc.indexOf('// The dashboard is initially hidden')), ctx);

// 1) Filtering by failing user u1 -> must mark as 估算 (never 精确)
ctx.usageUserFilter = 'u1';
ctx.exportUsageCsv();
assert(lastCsv.includes(',估算\r\n'), `Expected 估算 for failing user u1: ${lastCsv}`);
assert(!lastCsv.includes(',精确\r\n'), `Must not mark 精确 for failing user u1: ${lastCsv}`);

// 2) Filtering by all when u1 failed (even though host summary sample_ok === true) -> must mark as 估算
ctx.usageUserFilter = 'all';
ctx.exportUsageCsv();
assert(lastCsv.includes(',估算\r\n'), `Expected 估算 for all when u1 failed: ${lastCsv}`);
assert(!lastCsv.includes(',精确\r\n'), `Must not mark 精确 for all when u1 failed: ${lastCsv}`);

// 3) Filtering by healthy user u2 -> marks as 精确
ctx.usageUserFilter = 'u2';
ctx.exportUsageCsv();
assert(lastCsv.includes(',精确\r\n'), `Expected 精确 for healthy user u2: ${lastCsv}`);
"""
        res = subprocess.run([node, "-e", script, str(app.BASE / "web" / "ui-usage.js")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)


class Phase1ChassisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        app.invalidate_host_caches()

    def tearDown(self):
        app.invalidate_host_caches()
        self.tmp.cleanup()

    def _make_state(self, **overrides):
        s = state()
        s["monitor_enabled"] = True
        s["auto_enforce_limits"] = False
        s["monthly_auto_reset"] = False
        s["monthly_reset_day"] = 1
        s.update(overrides)
        return s

    def test_render_always_enables_handler_service_and_filters_enforced_suspended(self):
        s = self._make_state(monitor_enabled=False)
        uid_ok = s["users"][0]["id"]
        uid_susp = "11111111-1111-4111-8111-111111111111"
        s["users"].append({
            "name": "超额用户", "id": uid_susp, "enabled": True,
            "enforced_suspended": True, "enforced_reason": "quota",
            "note": "", "monitor": True, "quota_gb": 10, "expires_at": None,
        })
        with patch.object(remote, "listener", return_value={"listen": "127.0.0.1", "port": 443}):
            cfg_off = remote.render(remote.validate(copy.deepcopy(s)))
            self.assertEqual(cfg_off["api"], {"tag": "api", "listen": remote.API_ADDR, "services": ["HandlerService"]})
            self.assertEqual(cfg_off["routing"]["rules"][0], {"type": "field", "inboundTag": ["api"], "outboundTag": "api"})
            self.assertEqual(cfg_off["inbounds"][0]["tag"], remote.INBOUND_TAG)
            rendered_users = cfg_off["inbounds"][0]["settings"]["users"]
            self.assertEqual([u["id"] for u in rendered_users], [uid_ok])
            self.assertEqual(rendered_users[0]["email"], uid_ok)

            s["monitor_enabled"] = True
            cfg_on = remote.render(remote.validate(copy.deepcopy(s)))
            self.assertEqual(cfg_on["api"]["services"], ["HandlerService", "StatsService"])
            self.assertEqual([u["id"] for u in cfg_on["inbounds"][0]["settings"]["users"]], [uid_ok])

    def test_hot_add_remove_toggle_delete_without_systemctl_restart(self):
        s = self._make_state(monitor_enabled=True)
        uid1 = s["users"][0]["id"]
        remote.atomic(self.root / "state.json", s)
        remote.atomic(self.root / "usage.json", {
            "users": {uid1: {"uplink": 100, "downlink": 200, "last_seen": 10}},
            "last_snapshot": {uid1: {"uplink": 100, "downlink": 200}},
            "reset_at": 10, "hourly": {}, "daily": {},
        })

        commands_run = []
        adu_payloads = []
        adu_paths = []

        def fake_command(args, timeout=60):
            commands_run.append(list(args))
            if len(args) >= 4 and args[1:3] == ["api", "adu"]:
                p = Path(args[-1])
                adu_paths.append(p)
                adu_payloads.append(json.loads(p.read_text(encoding="utf-8")))
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                return "Added 1 user(s) in total."
            if len(args) >= 4 and args[1:3] == ["api", "rmu"]:
                return "Removed 1 user(s) in total."
            return ""

        fake_active = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "CONFIG", self.root / "xray.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                patch.object(remote.subprocess, "run", return_value=fake_active), \
                patch.object(remote, "command", side_effect=fake_command), \
                patch.object(remote, "query_xray_stats", return_value={uid1: {"uplink": 150, "downlink": 250}}), \
                patch.object(remote, "query_all_online_counts", return_value={uid1: 1}), \
                patch.object(remote, "status", side_effect=lambda: {"installed": True, "node": json.loads((self.root / "state.json").read_text())}):
            # 1) add_user -> hot adu with valid port & listen, zero systemctl restart
            res_add = remote.run({"action": "add_user", "name": "热增用户", "note": "Mac", "monitor": True})
            self.assertTrue(res_add["hot_reloaded"])
            uid2 = res_add["node"]["users"][1]["id"]
            self.assertEqual(len(adu_payloads), 1)
            inb0 = adu_payloads[0]["inbounds"][0]
            self.assertEqual(inb0["tag"], remote.INBOUND_TAG)
            self.assertEqual(inb0["listen"], "127.0.0.1")
            self.assertIs(type(inb0["port"]), int)
            self.assertEqual(inb0["port"], 443)
            self.assertEqual(inb0["protocol"], "vless")
            self.assertEqual(inb0["settings"]["decryption"], "none")
            self.assertEqual(inb0["settings"]["clients"][0]["id"], uid2)
            self.assertFalse(adu_paths[0].exists(), "临时 adu JSON 文件必须在 finally 中立即清理")
            self.assertFalse((self.root / "candidate.json").exists(), "不应使用固定路径 candidate.json")
            # Other user's live last_snapshot is preserved on hot reload (Xray was not restarted)
            self.assertEqual(remote.load_usage()["last_snapshot"][uid1]["uplink"], 100)

            # 2) toggle_user off -> hot rmu, tail usage collected before removal
            res_off = remote.run({"action": "toggle_user", "user_id": uid2})
            self.assertTrue(res_off["hot_reloaded"])
            self.assertTrue(any(c[1:3] == ["api", "rmu"] and c[-2:] == [remote.INBOUND_TAG, uid2] or (c[1:3] == ["api", "rmu"] and "-tag" in c and c[-1] == uid2) for c in commands_run))
            self.assertEqual(remote.load_usage()["users"][uid1]["uplink"], 150)

            # 3) toggle_user on -> hot adu
            res_on = remote.run({"action": "toggle_user", "user_id": uid2})
            self.assertTrue(res_on["hot_reloaded"])

            # 4) delete_user -> hot rmu
            res_del = remote.run({"action": "delete_user", "user_id": uid2})
            self.assertTrue(res_del["hot_reloaded"])
            self.assertEqual(len(res_del["node"]["users"]), 1)

            # Verify zero systemctl restart calls during all hot user operations
            self.assertFalse(any(c[:2] == ["systemctl", "restart"] for c in commands_run), commands_run)

            # 5) Changing per-user monitor toggle when monitor_enabled=True still triggers full apply() restart
            with patch.object(remote.time, "sleep"), patch.object(remote.socket, "create_connection"):
                res_mon = remote.run({"action": "update_user", "user_id": uid1, "name": "我", "monitor": False})
            self.assertFalse(res_mon["hot_reloaded"])
            self.assertTrue(any(c[:2] == ["systemctl", "restart"] for c in commands_run))

    def test_hot_delta_fail_safe_fallback_to_full_apply_restart(self):
        s = self._make_state(monitor_enabled=True)
        remote.atomic(self.root / "state.json", s)
        commands_run = []

        def fake_command(args, timeout=60):
            commands_run.append(list(args))
            if len(args) >= 3 and args[1:3] == ["api", "adu"]:
                raise RuntimeError("unknown service xray.app.proxyman.command.HandlerService")
            return ""

        fake_active = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "CONFIG", self.root / "xray.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                patch.object(remote.time, "sleep"), \
                patch.object(remote.socket, "create_connection"), \
                patch.object(remote.subprocess, "run", return_value=fake_active), \
                patch.object(remote, "command", side_effect=fake_command), \
                patch.object(remote, "status", side_effect=lambda: {"installed": True, "node": json.loads((self.root / "state.json").read_text())}):
            res = remote.run({"action": "add_user", "name": "降级用户"})
            self.assertFalse(res["hot_reloaded"])
            self.assertTrue(any(c[:2] == ["systemctl", "restart"] for c in commands_run))
            disk_cfg = json.loads((self.root / "xray.json").read_text(encoding="utf-8"))
            self.assertEqual(len(disk_cfg["inbounds"][0]["settings"]["users"]), 2)
            disk_state = json.loads((self.root / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(len(disk_state["users"]), 2)

    def test_hot_api_exit_zero_with_zero_users_or_rpc_error_falls_back_to_restart(self):
        # P0-2: Xray CLI exits with code 0 even when AlterInbound fails (e.g. legacy process without HandlerService)
        for scenario, stdout_msg, op in (
            ("adu_zero", "rpc error: code = Unimplemented desc = unknown service HandlerService\nAdded 0 user(s) in total.", {"action": "add_user", "name": "静默失败测试"}),
            ("rmu_zero", "failed to remove user\nRemoved 0 user(s) in total.", {"action": "toggle_user", "user_id": None}),
        ):
            with self.subTest(scenario=scenario):
                s = self._make_state(monitor_enabled=True)
                remote.atomic(self.root / "state.json", s)
                req = dict(op)
                if req["action"] == "toggle_user":
                    req["user_id"] = s["users"][0]["id"]
                commands_run = []

                def fake_command(args, timeout=60):
                    commands_run.append(list(args))
                    if len(args) >= 3 and args[1] == "api" and args[2] in ("adu", "rmu"):
                        # Simulate exit code 0 with failure stdout!
                        return stdout_msg
                    return ""

                fake_active = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
                with patch.object(remote, "ROOT", self.root), \
                        patch.object(remote, "STATE", self.root / "state.json"), \
                        patch.object(remote, "CONFIG", self.root / "xray.json"), \
                        patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                        patch.object(remote.os, "geteuid", return_value=0), \
                        patch.object(remote.os, "chown"), \
                        patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                        patch.object(remote.time, "sleep"), \
                        patch.object(remote.socket, "create_connection"), \
                        patch.object(remote.subprocess, "run", return_value=fake_active), \
                        patch.object(remote, "command", side_effect=fake_command), \
                        patch.object(remote, "status", side_effect=lambda: {"installed": True, "node": json.loads((self.root / "state.json").read_text())}):
                    res = remote.run(req)
                self.assertFalse(res["hot_reloaded"])
                self.assertTrue(any(c[:2] == ["systemctl", "restart"] for c in commands_run), commands_run)

    def test_reset_usage_rejects_suspended_user_when_stats_unavailable_and_preserves_snapshot(self):
        # P0-3: suspended user still holds 100GB counter in live Xray memory; must reject reset when stats fail
        uid = "11111111-1111-4111-8111-111111111111"
        s = self._make_state(
            monitor_enabled=True,
            auto_enforce_limits=True,
            users=[{
                "name": "熔断用户", "id": uid, "enabled": True, "note": "", "monitor": True,
                "quota_gb": 100, "expires_at": None, "enforced_suspended": True, "enforced_reason": "quota",
            }],
        )
        hundred_gb = 100 * 1024 ** 3
        remote.atomic(self.root / "state.json", s)
        remote.atomic(self.root / "usage.json", {
            "users": {uid: {"uplink": 0, "downlink": hundred_gb, "last_seen": 1000}},
            "last_snapshot": {uid: {"uplink": 0, "downlink": hundred_gb}},
            "reset_at": 100, "hourly": {}, "daily": {},
        })
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote, "query_xray_stats", return_value=None):
            with self.assertRaisesRegex(ValueError, "无法获取完整实时计数"):
                remote.reset_usage_data(s, uid)
            # last_snapshot must stay intact so future sampling never double-counts 100GB
            self.assertEqual(remote.load_usage()["last_snapshot"][uid]["downlink"], hundred_gb)

    def test_query_all_online_counts_batch_and_fallback(self):
        uids = [f"00000000-0000-4000-8000-{i:012d}" for i in range(15)]

        # Path 1a: statsgetallonlineusers reports idle (empty users list) -> 0 statsonline calls
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout='{"users":[]}', stderr="")) as mock_run, \
                patch.object(remote, "query_user_online") as mock_single:
            out_idle = remote.query_all_online_counts(uids)
        self.assertEqual(mock_run.call_count, 1)
        self.assertEqual(mock_run.call_args.args[0][1:3], ["api", "statsgetallonlineusers"])
        mock_single.assert_not_called()
        self.assertTrue(all(v == 0 for v in out_idle.values()))

        # Path 1b: statsgetallonlineusers returns 2 online users -> only those 2 queried via statsonline
        online_json = json.dumps({"users": [f"user>>>{uids[0]}>>>online", f"user>>>{uids[4]}>>>online"]})
        queried_online = []
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=online_json, stderr="")) as mock_run2, \
                patch.object(remote, "query_user_online", side_effect=lambda u: (queried_online.append(u), 3 if u == uids[0] else 1)[1]):
            out_some = remote.query_all_online_counts(uids)
        self.assertEqual(mock_run2.call_count, 1)
        self.assertEqual(set(queried_online), {uids[0], uids[4]})
        self.assertEqual(out_some[uids[0]], 3)
        self.assertEqual(out_some[uids[4]], 1)
        self.assertEqual(out_some[uids[1]], 0)

        # Path 2: legacy Xray without statsgetallonlineusers -> full safe fallback across all 15 users (no omission)
        queried_fb = []
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="unknown command")), \
                patch.object(remote, "query_user_online", side_effect=lambda u: (queried_fb.append(u), 1 if u == uids[14] else 0)[1]):
            out_fb = remote.query_all_online_counts(uids, active_uids={uids[0]})
        self.assertEqual(set(queried_fb), set(uids))
        self.assertEqual(out_fb[uids[14]], 1)

    def test_ssh_mux_short_path_permissions_disable_and_retirement_cleanup(self):
        key_file = self.root / "id_mux"
        key_file.write_text("k1")
        host = {
            "id": "h-mux", "name": "MuxHost", "host": "198.51.100.77",
            "port": 2222, "user": "root", "identity": str(key_file),
            "host_key_alias": "vps-ed25519-" + "a" * 64,
        }
        host_store = app.host_store
        with patch.dict(os.environ, {"VPS_CONTROL_SSH_MUX": "1"}):
            sock = host_store.ssh_mux_socket_path(host, data_dir=self.root)
            self.assertIsNotNone(sock)
            self.assertLess(len(str(sock).encode("utf-8")), host_store.SSH_MUX_MAX_PATH_BYTES)
            self.assertLessEqual(len(str(sock).encode("utf-8")) + 17, 103)
            self.assertEqual(sock.parent.stat().st_mode & 0o777, 0o700)
            self.assertFalse(sock.parent.is_symlink())

            # macOS long TMPDIR (/var/folders/.../T) must fall back to short /tmp/vcm-<uid>
            # so sock path + OpenSSH 17-byte atomic suffix stays well under 104-byte sun_path limit.
            with patch.object(host_store.tempfile, "gettempdir", return_value="/var/folders/ab/0123456789abcdef0123456789abcd/T"):
                sock_macos = host_store.ssh_mux_socket_path(host, data_dir=self.root)
                self.assertIsNotNone(sock_macos)
                self.assertEqual(sock_macos.parent, Path("/tmp") / f"vcm-{os.getuid()}")
                self.assertLess(len(str(sock_macos).encode("utf-8")), host_store.SSH_MUX_MAX_PATH_BYTES)
                self.assertLessEqual(len(str(sock_macos).encode("utf-8")) + 17, 103)

            # P1-5: Different data_dir or replaced identity file produces isolated ControlPath
            sock_other_data = host_store.ssh_mux_socket_path(host, data_dir=self.root / "other-data")
            self.assertNotEqual(sock, sock_other_data)
            key_file.unlink()
            key_file.write_text("k2-replaced")
            os.utime(key_file, ns=(key_file.stat().st_atime_ns, key_file.stat().st_mtime_ns + 1_000_000))
            sock_new_key = host_store.ssh_mux_socket_path(host, data_dir=self.root)
            self.assertNotEqual(sock, sock_new_key)

            # P1-5: Reject symlink mux directory and symlink socket file
            sym_dir = self.root / "sym-mux"
            real_dir = self.root / "real-mux"
            real_dir.mkdir()
            sym_dir.symlink_to(real_dir)
            self.assertIsNone(host_store._ensure_private_mux_dir(sym_dir))

            with patch.object(app, "DATA", self.root):
                cmd = app.ssh_command(host)
            self.assertIn("ControlMaster=auto", cmd)
            self.assertIn("ControlPersist=60", cmd)
            self.assertIn(f"ControlPath={sock_new_key}", cmd)

            # close_ssh_mux with force=False respects active in-flight concurrency
            sock_new_key.write_text("")
            calls = []
            ctx = SimpleNamespace(DATA=self.root, subprocess=SimpleNamespace(
                run=lambda args, **kw: (calls.append(args), SimpleNamespace(returncode=0, stdout="", stderr=""))[1],
                SubprocessError=app.subprocess.SubprocessError,
            ))
            with host_store._track_ssh_mux(sock_new_key):
                self.assertFalse(host_store.close_ssh_mux(ctx, host, force=False))
                self.assertEqual(calls, [])
            self.assertTrue(host_store.close_ssh_mux(ctx, host, force=False))
            self.assertEqual(calls[0][:4], ["ssh", "-O", "exit", "-S"])
            self.assertEqual(calls[0][4], str(sock_new_key))
            self.assertFalse(sock_new_key.exists())

            # ssh_run auth failure cleans mux, while generic timeout/network 255 does NOT kill mux
            with patch.object(host_store, "close_ssh_mux") as mock_close:
                net_fail_ctx = SimpleNamespace(
                    BASE=app.BASE, DATA=self.root,
                    ssh_command=lambda h: ["ssh", "root@198.51.100.77"],
                    subprocess=SimpleNamespace(
                        run=lambda *a, **kw: SimpleNamespace(returncode=255, stdout="", stderr="Connection timed out"),
                        SubprocessError=app.subprocess.SubprocessError,
                    ),
                )
                with self.assertRaises(RuntimeError):
                    host_store.ssh_run(net_fail_ctx, host, {"action": "status"})
                mock_close.assert_not_called()

                auth_fail_ctx = SimpleNamespace(
                    BASE=app.BASE, DATA=self.root,
                    ssh_command=lambda h: ["ssh", "root@198.51.100.77"],
                    subprocess=SimpleNamespace(
                        run=lambda *a, **kw: SimpleNamespace(returncode=255, stdout="", stderr="Permission denied (publickey)."),
                        SubprocessError=app.subprocess.SubprocessError,
                    ),
                )
                with self.assertRaises(RuntimeError):
                    host_store.ssh_run(auth_fail_ctx, host, {"action": "status"})
                mock_close.assert_called_once()

            # web_access.execute and revoke_public_key explicitly disable ControlMaster
            import web_access
            seen_cmds = []
            with patch.object(app, "DATA", self.root), \
                    patch.object(web_access.subprocess, "run", side_effect=lambda c, **kw: (seen_cmds.append(c), SimpleNamespace(returncode=0, stdout="{}", stderr=""))[1]):
                web_access.execute(host, "print('{}')")
            self.assertIn("ControlMaster=no", seen_cmds[0])
            self.assertIn("ControlPath=none", seen_cmds[0])

            # retirement.retire automatically closes SSH mux (including independent verifier) on host deletion
            with patch.object(app, "DATA", self.root), \
                    patch.object(app, "is_hosted_mode", return_value=False), \
                    patch.object(app, "ssh_run", return_value={"presence": "absent"}), \
                    patch.object(host_store, "close_ssh_mux") as mock_retire_close:
                ext_key = self.root / "ext_id"
                ext_key.write_text("k")
                ext_host = dict(host, identity=str(ext_key))
                app.save_hosts({"hosts": [ext_host]})
                app.retirement.retire(app._CTX, app.load_hosts(), {"op": "delete", "host_id": ext_host["id"]})
                mock_retire_close.assert_called()

        with patch.dict(os.environ, {"VPS_CONTROL_SSH_MUX": "0"}):
            self.assertFalse(host_store.ssh_mux_enabled())
            cmd_off = app.ssh_command(host)
            self.assertNotIn("ControlMaster=auto", cmd_off)

    def test_auto_enforce_limits_suspend_and_auto_restore_without_touching_manual_disable(self):
        uid_quota = "11111111-1111-4111-8111-111111111111"
        uid_exp = "22222222-2222-4222-8222-222222222222"
        uid_manual = "33333333-3333-4333-8333-333333333333"
        now_ts = int(app.time.time())
        s = self._make_state(
            monitor_enabled=True,
            auto_enforce_limits=True,
            users=[
                {"name": "配额用户", "id": uid_quota, "enabled": True, "note": "", "monitor": True, "quota_gb": 1, "expires_at": None},
                {"name": "到期用户", "id": uid_exp, "enabled": True, "note": "", "monitor": True, "quota_gb": 0, "expires_at": now_ts - 60},
                {"name": "手动停用", "id": uid_manual, "enabled": False, "note": "", "monitor": True, "quota_gb": 0, "expires_at": None},
            ],
        )
        remote.atomic(self.root / "state.json", s)
        # Seed quota user with 1 GiB + 100 bytes
        remote.atomic(self.root / "usage.json", {
            "users": {uid_quota: {"uplink": 512 * 1024 ** 2, "downlink": 512 * 1024 ** 2 + 100, "last_seen": now_ts}},
            "last_snapshot": {uid_quota: {"uplink": 512 * 1024 ** 2, "downlink": 512 * 1024 ** 2 + 100}},
            "reset_at": now_ts - 3600, "hourly": {}, "daily": {}, "allocation_version": 1,
        })

        hot_events = []

        def fake_command(args, timeout=60):
            if len(args) >= 3 and args[1] == "api" and args[2] in ("adu", "rmu"):
                if args[2] == "adu":
                    payload = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
                    hot_events.append(("adu", payload["inbounds"][0]["settings"]["clients"][0]["id"]))
                    return "Added 1 user(s) in total."
                else:
                    hot_events.append(("rmu", args[-1]))
                    return "Removed 1 user(s) in total."
            return ""

        fake_active = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "CONFIG", self.root / "xray.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                patch.object(remote.subprocess, "run", return_value=fake_active), \
                patch.object(remote, "command", side_effect=fake_command), \
                patch.object(remote, "query_xray_stats", return_value={
                    uid_quota: {"uplink": 512 * 1024 ** 2, "downlink": 512 * 1024 ** 2 + 100},
                }), \
                patch.object(remote, "query_all_online_counts", return_value={uid_quota: 0, uid_exp: 0}), \
                patch.object(remote, "status", side_effect=lambda: {"installed": True, "node": json.loads((self.root / "state.json").read_text())}):
            # 1) collect_usage triggers hot rmu for both quota-exceeded and expired users; manual-disabled untouched
            remote.collect_usage(s, persist=True)
            saved = json.loads((self.root / "state.json").read_text())
            by_id = {u["id"]: u for u in saved["users"]}
            self.assertTrue(by_id[uid_quota].get("enforced_suspended"))
            self.assertEqual(by_id[uid_quota].get("enforced_reason"), "quota")
            self.assertTrue(by_id[uid_quota]["enabled"])
            self.assertTrue(by_id[uid_exp].get("enforced_suspended"))
            self.assertEqual(by_id[uid_exp].get("enforced_reason"), "expired")
            self.assertFalse(by_id[uid_manual]["enabled"])
            self.assertNotIn("enforced_suspended", by_id[uid_manual])
            self.assertEqual(set(hot_events), {("rmu", uid_quota), ("rmu", uid_exp)})
            # Rendered xray.json excludes both suspended users
            disk_cfg = json.loads((self.root / "xray.json").read_text())
            self.assertEqual(disk_cfg["inbounds"][0]["settings"]["users"], [])

            # 2) Raising quota for uid_quota & extending expiry for uid_exp auto-restores via hot adu
            hot_events.clear()
            res_q = remote.run({"action": "update_user", "user_id": uid_quota, "name": "配额用户", "quota_gb": 10})
            self.assertTrue(res_q["hot_reloaded"])
            self.assertEqual(hot_events, [("adu", uid_quota)])
            saved = json.loads((self.root / "state.json").read_text())
            self.assertNotIn("enforced_suspended", next(u for u in saved["users"] if u["id"] == uid_quota))

            hot_events.clear()
            res_e = remote.run({"action": "update_user", "user_id": uid_exp, "name": "到期用户", "expires_at": now_ts + 86400 * 30})
            self.assertTrue(res_e["hot_reloaded"])
            self.assertEqual(hot_events, [("adu", uid_exp)])

            # 3) Manual disabled user is NEVER auto-restored on subsequent collect_usage or policy toggle
            hot_events.clear()
            remote.collect_usage(json.loads((self.root / "state.json").read_text()), persist=True)
            self.assertEqual(hot_events, [])
            saved = json.loads((self.root / "state.json").read_text())
            self.assertFalse(next(u for u in saved["users"] if u["id"] == uid_manual)["enabled"])

            # 4) Lowering quota below used triggers immediate hot suspend; reset_usage auto-restores via hot adu
            res_tight = remote.run({"action": "update_user", "user_id": uid_quota, "name": "配额用户", "quota_gb": 0.5})
            self.assertTrue(res_tight["hot_reloaded"])
            self.assertEqual(hot_events, [("rmu", uid_quota)])
            hot_events.clear()
            res_rst = remote.run({"action": "reset_usage", "user_id": uid_quota})
            self.assertTrue(res_rst["hot_reloaded"])
            self.assertEqual(hot_events, [("adu", uid_quota)])

            # 5) Turning off auto_enforce_limits restores any suspended enabled user
            remote.run({"action": "update_user", "user_id": uid_exp, "name": "到期用户", "expires_at": now_ts - 10})
            hot_events.clear()
            res_pol = remote.run({"action": "set_automation_policy", "auto_enforce_limits": False})
            self.assertTrue(res_pol["hot_reloaded"])
            self.assertEqual(hot_events, [("adu", uid_exp)])

            # 6) P2-1: add_user with already-expired timestamp under auto_enforce_limits skips needless adu
            remote.run({"action": "set_automation_policy", "auto_enforce_limits": True})
            hot_events.clear()
            res_exp_new = remote.run({"action": "add_user", "name": "已过期新户", "expires_at": now_ts - 60})
            self.assertEqual(hot_events, [])
            self.assertTrue(res_exp_new["node"]["users"][-1].get("enforced_suspended"))
            self.assertEqual(res_exp_new["node"]["users"][-1].get("enforced_reason"), "expired")

            # 7) P1-6: set_automation_policy updates enforced_reason from quota -> expired in place
            s_cur = json.loads((self.root / "state.json").read_text())
            q_user = next(u for u in s_cur["users"] if u["id"] == uid_quota)
            q_user["enforced_suspended"] = True
            q_user["enforced_reason"] = "quota"
            q_user["expires_at"] = now_ts - 100
            remote.atomic(self.root / "state.json", s_cur)
            remote.run({"action": "set_automation_policy", "auto_enforce_limits": True})
            saved_reason = next(u for u in json.loads((self.root / "state.json").read_text())["users"] if u["id"] == uid_quota)
            self.assertEqual(saved_reason.get("enforced_reason"), "expired")

            # 8) P1-7a: import_subscription_user strips source enforced_suspended/enforced_reason
            remote.run({"action": "set_automation_policy", "auto_enforce_limits": False})
            hot_events.clear()
            imp_uid = "66666666-6666-4666-8666-666666666666"
            remote.run({
                "action": "import_subscription_user",
                "user": {
                    "name": "跨机迁入", "id": imp_uid, "enabled": True, "note": "",
                    "monitor": True, "quota_gb": 10, "expires_at": None,
                    "subscription_token": "z" * 43,
                    "enforced_suspended": True, "enforced_reason": "quota",
                },
            })
            self.assertEqual(hot_events, [("adu", imp_uid)])
            imp_saved = next(u for u in json.loads((self.root / "state.json").read_text())["users"] if u["id"] == imp_uid)
            self.assertNotIn("enforced_suspended", imp_saved)

    def test_monthly_auto_reset_idempotent_feb_clamp_preserves_history_and_lifts_quota_suspend(self):
        uid = "44444444-4444-4444-8444-444444444444"
        s = self._make_state(
            monitor_enabled=True,
            auto_enforce_limits=True,
            monthly_auto_reset=True,
            monthly_reset_day=31,
            users=[{
                "name": "月度用户", "id": uid, "enabled": True, "note": "", "monitor": True,
                "quota_gb": 1, "expires_at": None, "enforced_suspended": True, "enforced_reason": "quota",
            }],
        )
        remote.atomic(self.root / "state.json", s)
        ts_feb27 = int(datetime.datetime(2026, 2, 27, 23, 50, tzinfo=remote.CST).timestamp())
        ts_feb28 = int(datetime.datetime(2026, 2, 28, 0, 5, tzinfo=remote.CST).timestamp())
        ts_mar30 = int(datetime.datetime(2026, 3, 30, 12, 0, tzinfo=remote.CST).timestamp())
        ts_mar31 = int(datetime.datetime(2026, 3, 31, 0, 10, tzinfo=remote.CST).timestamp())

        remote.atomic(self.root / "usage.json", {
            "users": {uid: {"uplink": 600 * 1024 ** 2, "downlink": 600 * 1024 ** 2, "last_seen": ts_feb27 - 60}},
            "last_snapshot": {uid: {"uplink": 600 * 1024 ** 2, "downlink": 600 * 1024 ** 2}},
            "reset_at": ts_feb27 - 86400,
            "hourly": {"2026-02-27 22": {uid: {"uplink": 1000, "downlink": 2000}}},
            "daily": {"2026-02-20": {uid: {"uplink": 12345, "downlink": 67890}}},
            "coverage_intervals": [[ts_feb27 - 7200, ts_feb27 - 3600]],
            "coverage_last": ts_feb27 - 3600,
            "allocation_version": 1,
        })

        hot_events = []

        def fake_command(args, timeout=60):
            if len(args) >= 3 and args[1] == "api" and args[2] == "adu":
                payload = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
                hot_events.append(("adu", payload["inbounds"][0]["settings"]["clients"][0]["id"]))
                return "Added 1 user(s) in total."
            return ""

        fake_active = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "CONFIG", self.root / "xray.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                patch.object(remote.subprocess, "run", return_value=fake_active), \
                patch.object(remote, "command", side_effect=fake_command), \
                patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 600 * 1024 ** 2, "downlink": 600 * 1024 ** 2}}), \
                patch.object(remote, "query_all_online_counts", return_value={uid: 0}):
            # Feb 27: before clamped reset day (28), must NOT reset
            with patch.object(remote.time, "time", return_value=ts_feb27):
                remote.collect_usage(s, persist=True)
            u_feb27 = remote.load_usage()
            self.assertEqual(u_feb27["users"][uid]["uplink"], 600 * 1024 ** 2)
            self.assertIsNone(u_feb27.get("last_auto_reset_cycle"))

            # Feb 28 (31 clamped to 28): resets cycle counter, preserves daily/hourly/coverage, hot-restores user!
            with patch.object(remote.time, "time", return_value=ts_feb28):
                remote.collect_usage(s, persist=True)
            u_feb28 = remote.load_usage()
            self.assertEqual(u_feb28["users"][uid]["uplink"], 0)
            self.assertEqual(u_feb28["users"][uid]["downlink"], 0)
            self.assertEqual(u_feb28["last_auto_reset_cycle"], "2026-02")
            self.assertIn("2026-02-20", u_feb28["daily"])
            self.assertEqual(u_feb28["daily"]["2026-02-20"][uid]["downlink"], 67890)
            self.assertIn("2026-02-27 22", u_feb28["hourly"])
            self.assertTrue(u_feb28["coverage_intervals"])
            self.assertEqual(hot_events, [("adu", uid)])
            saved_feb28 = json.loads((self.root / "state.json").read_text())
            self.assertNotIn("enforced_suspended", saved_feb28["users"][0])

            # Same cycle (Feb 28 later) with new traffic: idempotent, does NOT reset again
            with patch.object(remote.time, "time", return_value=ts_feb28 + 300), \
                    patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 600 * 1024 ** 2 + 500, "downlink": 600 * 1024 ** 2 + 800}}):
                remote.collect_usage(saved_feb28, persist=True)
            u_same = remote.load_usage()
            self.assertEqual((u_same["users"][uid]["uplink"], u_same["users"][uid]["downlink"]), (500, 800))

            # March 30 (March has 31 days): must NOT reset yet
            with patch.object(remote.time, "time", return_value=ts_mar30), \
                    patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 600 * 1024 ** 2 + 500, "downlink": 600 * 1024 ** 2 + 800}}):
                remote.collect_usage(saved_feb28, persist=True)
            self.assertEqual(remote.load_usage()["last_auto_reset_cycle"], "2026-02")

            # March 31: triggers new cycle 2026-03 reset while still preserving 365d daily history
            with patch.object(remote.time, "time", return_value=ts_mar31), \
                    patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 600 * 1024 ** 2 + 500, "downlink": 600 * 1024 ** 2 + 800}}):
                remote.collect_usage(saved_feb28, persist=True)
            u_mar31 = remote.load_usage()
            self.assertEqual(u_mar31["last_auto_reset_cycle"], "2026-03")
            self.assertEqual((u_mar31["users"][uid]["uplink"], u_mar31["users"][uid]["downlink"]), (0, 0))
            self.assertIn("2026-02-20", u_mar31["daily"])

            # Verify backup sanitize preserves last_auto_reset_cycle and validate preserves monthly fields
            sanitized = remote.sanitize_usage_snapshot(u_mar31, [uid])
            self.assertEqual(sanitized.get("last_auto_reset_cycle"), "2026-03")
            validated = remote.validate(copy.deepcopy(saved_feb28))
            self.assertTrue(validated["monthly_auto_reset"])
            self.assertEqual(validated["monthly_reset_day"], 31)

            # P1-6: Enabling monthly_auto_reset mid-cycle (today >= reset_day) anchors current cycle, does NOT wipe usage
            s_mid = self._make_state(monitor_enabled=True, monthly_auto_reset=False, monthly_reset_day=1)
            uid_m = s_mid["users"][0]["id"]
            remote.atomic(self.root / "state.json", s_mid)
            remote.atomic(self.root / "usage.json", {
                "users": {uid_m: {"uplink": 5000, "downlink": 9000, "last_seen": ts_mar31}},
                "last_snapshot": {uid_m: {"uplink": 5000, "downlink": 9000}},
                "reset_at": ts_mar30, "hourly": {}, "daily": {}, "allocation_version": 1,
            })
            with patch.object(remote.os, "geteuid", return_value=0), \
                    patch.object(remote.time, "time", return_value=ts_mar31), \
                    patch.object(remote, "query_xray_stats", return_value={uid_m: {"uplink": 5000, "downlink": 9000}}), \
                    patch.object(remote, "query_all_online_counts", return_value={uid_m: 0}), \
                    patch.object(remote, "status", side_effect=lambda: {"installed": True, "node": json.loads((self.root / "state.json").read_text())}):
                remote.run({"action": "set_automation_policy", "monthly_auto_reset": True, "monthly_reset_day": 1})
            u_anchored = remote.load_usage()
            self.assertEqual(u_anchored.get("last_auto_reset_cycle"), "2026-03")
            self.assertEqual((u_anchored["users"][uid_m]["uplink"], u_anchored["users"][uid_m]["downlink"]), (5000, 9000))

            # P1-6: Failed stats sample (counters=None) must NOT trigger monthly auto reset
            ts_apr02 = int(datetime.datetime(2026, 4, 2, 10, 0, tzinfo=remote.CST).timestamp())
            with patch.object(remote.time, "time", return_value=ts_apr02), \
                    patch.object(remote, "query_xray_stats", return_value=None):
                remote.collect_usage(json.loads((self.root / "state.json").read_text()), persist=True)
            u_fail = remote.load_usage()
            self.assertEqual(u_fail.get("last_auto_reset_cycle"), "2026-03")
            self.assertEqual((u_fail["users"][uid_m]["uplink"], u_fail["users"][uid_m]["downlink"]), (5000, 9000))

    def test_hot_suspend_and_cross_day_restore_does_not_pollute_allocation_spans(self):
        # P1-3: Deactivating/suspending on day 1 and hot-restoring on day 5 must clear stale snapshot_times
        uid = "77777777-7777-4777-8777-777777777777"
        uid_keep = "88888888-8888-4888-8888-888888888888"
        s = self._make_state(
            monitor_enabled=True,
            users=[
                {"name": "主用户", "id": uid_keep, "enabled": True, "note": "", "monitor": True, "quota_gb": 0, "expires_at": None},
                {"name": "停用再启用", "id": uid, "enabled": True, "note": "", "monitor": True, "quota_gb": 0, "expires_at": None},
            ],
        )
        ts_day1 = int(datetime.datetime(2026, 5, 1, 12, 0, tzinfo=remote.CST).timestamp())
        ts_day5 = int(datetime.datetime(2026, 5, 5, 12, 0, tzinfo=remote.CST).timestamp())
        remote.atomic(self.root / "state.json", s)
        remote.atomic(self.root / "usage.json", {
            "users": {uid: {"uplink": 100, "downlink": 200, "last_seen": ts_day1}},
            "last_snapshot": {uid: {"uplink": 100, "downlink": 200}},
            "snapshot_times": {uid: ts_day1, uid_keep: ts_day1},
            "allocation_spans": {},
            "allocation_known_from": "2026-05-01",
            "coverage_intervals": [[ts_day1, ts_day1]],
            "coverage_last": ts_day1,
            "allocation_version": 1,
            "reset_at": ts_day1, "hourly": {}, "daily": {},
        })

        def fake_command(args, timeout=60):
            if len(args) >= 3 and args[1:3] == ["api", "adu"]:
                return "Added 1 user(s) in total."
            if len(args) >= 3 and args[1:3] == ["api", "rmu"]:
                return "Removed 1 user(s) in total."
            return ""

        fake_active = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
        with patch.object(remote, "ROOT", self.root), \
                patch.object(remote, "STATE", self.root / "state.json"), \
                patch.object(remote, "CONFIG", self.root / "xray.json"), \
                patch.object(remote, "USAGE_FILE", self.root / "usage.json"), \
                patch.object(remote.os, "geteuid", return_value=0), \
                patch.object(remote.os, "chown"), \
                patch.object(remote.pwd, "getpwnam", return_value=SimpleNamespace(pw_gid=0)), \
                patch.object(remote.subprocess, "run", return_value=fake_active), \
                patch.object(remote, "command", side_effect=fake_command), \
                patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 100, "downlink": 200}}), \
                patch.object(remote, "query_all_online_counts", return_value={uid: 0, uid_keep: 0}), \
                patch.object(remote, "status", side_effect=lambda: {"installed": True, "node": json.loads((self.root / "state.json").read_text())}):
            with patch.object(remote.time, "time", return_value=ts_day1 + 60):
                remote.run({"action": "toggle_user", "user_id": uid})
            u_off = remote.load_usage()
            self.assertNotIn(uid, u_off.get("snapshot_times", {}))
            self.assertEqual(u_off["last_snapshot"][uid]["downlink"], 200)

            # Day 5: hot restore refreshes snapshot_times[uid] to ts_day5
            with patch.object(remote.time, "time", return_value=ts_day5):
                remote.run({"action": "toggle_user", "user_id": uid})
            u_on = remote.load_usage()
            self.assertEqual(u_on["snapshot_times"][uid], ts_day5)

            # First new traffic on day 5 must NOT mark [2026-05-01, 2026-05-05] as ambiguous span
            with patch.object(remote.time, "time", return_value=ts_day5 + 120), \
                    patch.object(remote, "query_xray_stats", return_value={uid: {"uplink": 150, "downlink": 300}, uid_keep: {"uplink": 0, "downlink": 0}}):
                remote.collect_usage(json.loads((self.root / "state.json").read_text()), persist=True)
            spans = remote.load_usage().get("allocation_spans", {}).get(uid, [])
            self.assertEqual(spans, [], f"跨日热恢复不应污染 allocation_spans: {spans}")


class Phase2SecurityObsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_totp_rfc6238_vectors_window_anti_replay_and_recovery_codes(self):
        import totp_auth

        # RFC 6238 Appendix B SHA-1 test secret ("12345678901234567890" -> Base32)
        rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        vectors = (
            (59, "287082"),
            (1111111109, "081804"),
            (1234567890, "005924"),
            (2000000000, "279037"),
        )
        for ts, expected_6 in vectors:
            with self.subTest(ts=ts):
                self.assertEqual(totp_auth.totp_code(rfc_secret, now=ts), expected_6)
                ok, step = totp_auth.verify_totp(rfc_secret, expected_6, now=ts)
                self.assertTrue(ok)
                self.assertEqual(step, ts // 30)

        # ±1 step tolerance and strict monotonic anti-replay
        base_ts = 1700000100
        base_step = base_ts // 30
        prev_code = totp_auth.totp_code(rfc_secret, step=base_step - 1)
        curr_code = totp_auth.totp_code(rfc_secret, step=base_step)
        next_code = totp_auth.totp_code(rfc_secret, step=base_step + 1)
        too_old = totp_auth.totp_code(rfc_secret, step=base_step - 2)

        self.assertEqual(totp_auth.verify_totp(rfc_secret, prev_code, now=base_ts, window=1), (True, base_step - 1))
        self.assertEqual(totp_auth.verify_totp(rfc_secret, next_code, now=base_ts, window=1), (True, base_step + 1))
        self.assertEqual(totp_auth.verify_totp(rfc_secret, too_old, now=base_ts, window=1), (False, None))
        # Replay at same step or older step must be rejected
        self.assertEqual(totp_auth.verify_totp(rfc_secret, curr_code, now=base_ts, last_used_step=base_step), (False, None))
        self.assertEqual(totp_auth.verify_totp(rfc_secret, prev_code, now=base_ts, last_used_step=base_step), (False, None))
        self.assertEqual(totp_auth.verify_totp(rfc_secret, next_code, now=base_ts, last_used_step=base_step), (True, base_step + 1))

        # Full state machine: setup -> enable (one-time recovery codes) -> verify -> replay blocked -> recovery single-use -> disable
        setup = totp_auth.begin_setup(self.root, account="admin", issuer="example.com", now=base_ts)
        self.assertTrue(setup["otpauth_uri"].startswith("otpauth://totp/example.com:admin?"))
        self.assertFalse(totp_auth.is_enabled(self.root))
        st_pending = totp_auth.get_status(self.root)
        self.assertFalse(st_pending["enabled"])
        self.assertTrue(st_pending["pending"])
        self.assertNotIn("secret", st_pending)
        self.assertNotIn("pending_secret", st_pending)

        enable_code = totp_auth.totp_code(setup["secret"], step=base_step)
        enabled = totp_auth.confirm_enable(self.root, enable_code, now=base_ts)
        self.assertTrue(enabled["enabled"])
        self.assertEqual(len(enabled["recovery_codes"]), 8)
        self.assertEqual((self.root / "totp.json").stat().st_mode & 0o777, 0o600)
        # Same-step replay right after enable must fail; next step succeeds
        self.assertEqual(totp_auth.verify_login_code(self.root, enable_code, now=base_ts), (False, None))
        step_next_code = totp_auth.totp_code(setup["secret"], step=base_step + 1)
        self.assertEqual(totp_auth.verify_login_code(self.root, step_next_code, now=base_ts), (True, "totp"))

        # Recovery code works once (case/hyphen insensitive), second use fails
        rc0 = enabled["recovery_codes"][0]
        self.assertEqual(totp_auth.verify_login_code(self.root, rc0.lower().replace("-", " "), now=base_ts), (True, "recovery"))
        self.assertEqual(totp_auth.get_status(self.root)["remaining_recovery_codes"], 7)
        self.assertEqual(totp_auth.verify_login_code(self.root, rc0, now=base_ts), (False, None))

        # Regenerate recovery codes rotates all hashes
        regen = totp_auth.regenerate_recovery_codes(self.root, enabled["recovery_codes"][1], now=base_ts)
        self.assertEqual(len(regen["recovery_codes"]), 8)
        self.assertEqual(totp_auth.verify_login_code(self.root, enabled["recovery_codes"][2], now=base_ts), (False, None))

        # Disable using a fresh recovery code
        dis = totp_auth.disable(self.root, regen["recovery_codes"][0], now=base_ts)
        self.assertFalse(dis["enabled"])
        self.assertEqual(dis["remaining_recovery_codes"], 0)

        # P2-3: Base32 padding normalization & unpadded otpauth URI
        self.assertEqual(totp_auth.totp_code(rfc_secret + "====", now=59), "287082")
        uri_unpadded = totp_auth.build_otpauth_uri("GEZDGNBVGY3TQOJQ====", account="admin", issuer="example.com")
        self.assertIn("secret=GEZDGNBVGY3TQOJQ&", uri_unpadded)

        # Symlink target rejected with TotpConfigError (fail-closed)
        sym = self.root / "symdir"
        sym.symlink_to(self.root)
        with self.assertRaisesRegex(totp_auth.TotpConfigError, "路径异常"):
            totp_auth.get_status(sym)

        # P0-1: Existing corrupt / invalid / non-file totp.json MUST fail-closed (TotpConfigError), never enabled=False
        for label, payload in (
            ("corrupt_json", "{CORRUPT JSON"),
            ("non_dict", "[1, 2, 3]"),
            ("non_bool_enabled", json.dumps({"enabled": "yes", "secret": rfc_secret})),
            ("enabled_empty_secret", json.dumps({"enabled": True, "secret": ""})),
            ("enabled_bad_b32", json.dumps({"enabled": True, "secret": "!!!INVALID!!!"})),
            ("bad_recovery_list", json.dumps({"enabled": True, "secret": rfc_secret, "recovery_codes": "corrupt"})),
        ):
            with self.subTest(corrupt=label):
                corrupt_dir = self.root / f"corrupt_{label}"
                corrupt_dir.mkdir()
                (corrupt_dir / "totp.json").write_text(payload, encoding="utf-8")
                with self.assertRaises(totp_auth.TotpConfigError):
                    totp_auth.is_enabled(corrupt_dir)
                with self.assertRaises(totp_auth.TotpConfigError):
                    totp_auth.verify_login_code(corrupt_dir, "000000")
                with self.assertRaises(totp_auth.TotpConfigError):
                    totp_auth.get_status(corrupt_dir)

        dir_as_file = self.root / "totp_is_dir"
        (dir_as_file / "totp.json").mkdir(parents=True)
        with self.assertRaises(totp_auth.TotpConfigError):
            totp_auth.is_enabled(dir_as_file)

    def test_audit_log_bounded_500_symlink_guard_redaction_and_query(self):
        import audit_log

        # Secret redaction guard (unquoted, quoted values, and JSON key-value pairs)
        rec = audit_log.append_event(
            self.root,
            "login.fail",
            actor="admin",
            ip="198.51.100.5",
            target="admin",
            ok=False,
            detail=(
                'password=MySecret123 password="QuotedSecret456" token=\'SingleQuoted789\' '
                '{"password": "JsonSecret000", "auth_token": "tok_json_999"} '
                'Bearer supersecret999 otpauth://totp/x?secret=ABC __Host-vps_session=tok123'
            ),
            ts=1700000001,
        )
        for leak in ("MySecret123", "QuotedSecret456", "SingleQuoted789", "JsonSecret000", "tok_json_999", "supersecret999", "otpauth://", "tok123"):
            self.assertNotIn(leak, rec["detail"], f"审计脱敏遗漏: {leak} in {rec['detail']}")
        self.assertEqual((self.root / "audit.log.jsonl").stat().st_mode & 0o777, 0o600)

        # Rolling cap at MAX_AUDIT_ENTRIES (500)
        with patch.object(audit_log, "MAX_AUDIT_ENTRIES", 12):
            for i in range(20):
                audit_log.append_event(
                    self.root,
                    "user.add" if i % 2 == 0 else "totp.enable",
                    actor="admin",
                    ip="198.51.100.8",
                    target=f"u-{i}",
                    ok=True,
                    detail=f"entry-{i}",
                    ts=1700001000 + i,
                )
        rows_all = audit_log.query_events(self.root, limit=200)
        self.assertEqual(len(rows_all), 12)
        self.assertEqual(rows_all[0]["target"], "u-19")
        self.assertEqual(rows_all[-1]["target"], "u-8")

        rows_totp = audit_log.query_events(self.root, event_prefix="totp", q="entry-19")
        self.assertEqual(len(rows_totp), 1)
        self.assertEqual(rows_totp[0]["event"], "totp.enable")

        # Reject symlink audit log file
        sym_root = self.root / "audit_sym"
        sym_root.mkdir()
        (sym_root / "audit.log.jsonl").symlink_to(self.root / "audit.log.jsonl")
        with self.assertRaisesRegex(ValueError, "路径异常"):
            audit_log.append_event(sym_root, "login.ok")

    def test_remote_online_ips_dict_list_legacy_fallback_and_max_online_ips_validation(self):
        s = state()
        s["monitor_enabled"] = True
        uid = s["users"][0]["id"]
        s["users"][0]["max_online_ips"] = 2
        self.assertEqual(remote.validate(copy.deepcopy(s))["users"][0]["max_online_ips"], 2)
        for bad in (-1, 21, True, "2"):
            bad_s = copy.deepcopy(s)
            bad_s["users"][0]["max_online_ips"] = bad
            with self.assertRaisesRegex(ValueError, "在线 IP 提醒上限"):
                remote.validate(bad_s)

        # Format 1: dict {"ips": {"ip": ts}} triggering sharing_warning (> 2)
        dict_out = json.dumps({"ips": {"203.0.113.1": 1700000010, "198.51.100.2": 1700000005, "2001:db8::9": 1700000020}})
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=dict_out, stderr="")):
            res_dict = remote.online_ips_snapshot(s, uid)
        self.assertTrue(res_dict["supported"])
        row = res_dict["users"][0]
        self.assertEqual(row["online_ip_count"], 3)
        self.assertTrue(row["sharing_warning"])
        self.assertEqual([x["ip"] for x in row["ips"]], ["2001:db8::9", "203.0.113.1", "198.51.100.2"])

        # Format 2: list {"ips": ["203.0.113.1", "198.51.100.2"]} within limit (<= 2)
        list_out = json.dumps({"ips": ["203.0.113.1", "198.51.100.2"]})
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=list_out, stderr="")):
            res_list = remote.online_ips_snapshot(s, uid)
        self.assertTrue(res_list["supported"])
        self.assertEqual(res_list["users"][0]["online_ip_count"], 2)
        self.assertFalse(res_list["users"][0]["sharing_warning"])

        # Format 2b (P2-4): list with dict elements {"ips": [{"ip": "203.0.113.5", "last_seen": 1700000050}]}
        list_dict_out = json.dumps({"ips": [{"ip": "203.0.113.5", "last_seen": 1700000050}]})
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=list_dict_out, stderr="")):
            res_ld = remote.online_ips_snapshot(s, uid)
        self.assertTrue(res_ld["supported"])
        self.assertEqual(res_ld["users"][0]["ips"], [{"ip": "203.0.113.5", "last_seen": 1700000050}])

        # Legacy Xray without statsonlineiplist -> structured supported=False, no exception
        with patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="unknown command statsonlineiplist")):
            res_old = remote.online_ips_snapshot(s, uid)
        self.assertFalse(res_old["supported"])
        self.assertEqual(res_old["users"], [])

        # Monitor disabled -> supported=False
        s_off = copy.deepcopy(s)
        s_off["monitor_enabled"] = False
        res_off = remote.online_ips_snapshot(s_off, uid)
        self.assertFalse(res_off["supported"])

    def test_alert_event_bus_default_offline_guard_cooldown_and_mock_transport(self):
        import alert_config

        alert_config.save_alert_config(self.root, {
            "enabled": True,
            "server_url": "https://notify.example.com",
            "topic": "ops-sec",
            "auth_token": "secret-token-xyz-9999",
            "priority": 3,
            "cooldown_minutes": 10,
            "on_login_fail": True,
        })
        self.assertTrue(alert_config.load_alert_config(self.root)["on_login_fail"])

        # 1) Default guard: VPS_CONTROL_ALLOW_LIVE_ALERTS unset -> NEVER hits network
        with patch.dict(os.environ, {}, clear=False), \
                patch.object(alert_config.urllib.request, "urlopen", side_effect=AssertionError("must not hit network")):
            os.environ.pop("VPS_CONTROL_ALLOW_LIVE_ALERTS", None)
            r1 = alert_config.dispatch_alert_event(
                self.root, "login_fail", "登录失败", "来源 IP 198.51.100.9 连续失败", now=1700000000
            )
        self.assertTrue(r1["dispatched"])
        self.assertFalse(r1["sent_to_network"])
        self.assertEqual(r1["suppressed_reason"], "live_delivery_disabled")
        self.assertNotIn("secret-token-xyz-9999", json.dumps(r1))

        # 2) Cooldown deduplication suppresses within 10 minutes
        r2 = alert_config.dispatch_alert_event(
            self.root, "login_fail", "登录失败", "重复触发", now=1700000000 + 120
        )
        self.assertFalse(r2["dispatched"])
        self.assertEqual(r2["suppressed_reason"], "cooldown_active")

        # 3) After cooldown expires, explicit mock transport delivers UTF-8 JSON with ASCII headers & off-lock I/O
        sent = []
        lock_free_during_io = []

        def mock_transport(url, headers, body):
            # P1-6: _ALERT_LOCK must NOT be held while executing network/transport I/O
            acquired = alert_config._ALERT_LOCK.acquire(blocking=False)
            if acquired:
                alert_config._ALERT_LOCK.release()
            lock_free_during_io.append(acquired)
            sent.append((url, headers, body))
            return {"status": 200}

        r3 = alert_config.dispatch_alert_event(
            self.root, "login_fail", "管理员登录连续失败告警", "冷却期后触发", severity="critical",
            transport=mock_transport, now=1700000000 + 700,
        )
        self.assertTrue(r3["dispatched"])
        self.assertTrue(r3["sent_to_network"])
        self.assertEqual(lock_free_during_io, [True])
        self.assertEqual(sent[0][0], "https://notify.example.com/")
        self.assertEqual(sent[0][1]["Authorization"], "Bearer secret-token-xyz-9999")
        self.assertTrue(all(str(k).isascii() and str(v).isascii() for k, v in sent[0][1].items()))
        sent_body = json.loads(sent[0][2].decode("utf-8"))
        self.assertEqual(sent_body["topic"], "ops-sec")
        self.assertEqual(sent_body["title"], "管理员登录连续失败告警")
        self.assertEqual(sent_body["priority"], 4)
        self.assertNotIn("secret-token-xyz-9999", json.dumps(r3))

        # 4) P0-2: Live delivery blocks DNS resolving to private/loopback/link-local IPs
        for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
            with self.subTest(bad_ip=bad_ip):
                r_dns = alert_config.dispatch_alert_event(
                    self.root, "node_down", "节点离线", "test",
                    live_allowed=True,
                    resolver=lambda h, p, ip=bad_ip: [ip],
                    now=1700000000 + 900,
                )
                self.assertFalse(r_dns["dispatched"])
                self.assertEqual(r_dns["suppressed_reason"], "delivery_error")
                self.assertIn("非公网", r_dns["error"])

        # 5) P0-2 + P0-3: Real http.client / loopback ThreadingHTTPServer verifies:
        #    (a) Chinese title & message encode cleanly over real HTTP without UnicodeEncodeError
        #    (b) HTTP 302 redirect is strictly rejected by _NoRedirectHandler and never followed
        import http.server
        import threading as _th

        received = []
        redirect_followed = []

        class _MockNtfyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if self.headers.get("X-Test-Mode") == "redirect" or b"TRIGGER_REDIRECT" in raw:
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/evil")
                    self.end_headers()
                    return
                received.append((self.path, dict(self.headers), json.loads(raw.decode("utf-8"))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"id":"ok"}')
            def do_GET(self):
                redirect_followed.append(self.path)
                self.send_response(200)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockNtfyHandler)
        t_srv = _th.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            loop_dir = self.root / "loop_alert"
            loop_dir.mkdir()
            alert_config.save_alert_config(loop_dir, {
                "enabled": True, "server_url": "https://notify.example.com", "topic": "ops-sec",
                "auth_token": "secret-token-xyz-9999", "priority": 3, "cooldown_minutes": 10,
            })
            loop_url = f"http://127.0.0.1:{srv.server_port}"
            with patch.object(alert_config, "validate_ntfy_server_url", return_value=loop_url):
                r_zh = alert_config.dispatch_alert_event(
                    loop_dir, "quota_warn", "中文告警标题：管理员登录连续失败告警", "中文正文内容：198.51.100.1",
                    live_allowed=True,
                    resolver=lambda h, p: ["8.8.8.8"],
                    now=1700000000 + 2000,
                )
                self.assertTrue(r_zh["dispatched"], r_zh)
                self.assertTrue(r_zh["sent_to_network"])
                self.assertEqual(r_zh["http_status"], 200)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0][2]["title"], "中文告警标题：管理员登录连续失败告警")
                self.assertEqual(received[0][2]["topic"], "ops-sec")

                r_redir = alert_config.dispatch_alert_event(
                    loop_dir, "cert_expiry", "证书临期", "TRIGGER_REDIRECT",
                    live_allowed=True,
                    resolver=lambda h, p: ["8.8.8.8"],
                    now=1700000000 + 2100,
                )
                self.assertFalse(r_redir["dispatched"])
                self.assertEqual(r_redir["suppressed_reason"], "delivery_error")
                self.assertIn("重定向", r_redir["error"])
                self.assertEqual(redirect_followed, [])
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=5)

        # Transport error must scrub auth_token
        def failing_transport(url, headers, body):
            raise RuntimeError("boom secret-token-xyz-9999")

        r4 = alert_config.dispatch_alert_event(
            self.root, "backup_fail", "备份失败", "test", transport=failing_transport, now=1700000000 + 800
        )
        self.assertFalse(r4["dispatched"])
        self.assertEqual(r4["suppressed_reason"], "delivery_error")
        self.assertNotIn("secret-token-xyz-9999", r4["error"])
        self.assertIn("[REDACTED]", r4["error"])

    def test_retirement_closes_ssh_mux_before_deleting_key_file(self):
        root = self.root.resolve()
        keys_dir = root / "keys"
        keys_dir.mkdir(exist_ok=True)
        key_path = keys_dir / "key-retire"
        key_path.write_text("private-key-material", encoding="utf-8")
        key_path.with_suffix(".pub").write_text("ssh-ed25519 AAAA", encoding="utf-8")
        host = {
            "id": "ret-1", "name": "OldHost", "host": "198.51.100.44",
            "port": 22, "user": "root", "identity": str(key_path), "managed_identity": True,
        }
        key_existed_at_close = []

        def record_close(ctx, target, *, force=True, data_dir=None):
            if target.get("id") == "ret-1":
                key_existed_at_close.append(key_path.exists())
            return True

        with patch.object(app, "DATA", root), \
                patch.object(app, "is_hosted_mode", return_value=False), \
                patch.object(app, "ssh_run", return_value={"presence": "absent"}), \
                patch.object(app, "revoke_managed_key"), \
                patch.object(app.host_store, "close_ssh_mux", side_effect=record_close):
            app.save_hosts({"hosts": [host]})
            app.retirement.retire(app._CTX, app.load_hosts(), {"op": "delete", "host_id": "ret-1"})
        self.assertTrue(key_existed_at_close, "close_ssh_mux 必须被调用")
        self.assertTrue(key_existed_at_close[0], "close_ssh_mux 必须在删除私钥文件之前执行以命中原始密钥指纹")
        self.assertFalse(key_path.exists())


class Phase3OpsToolsTests(unittest.TestCase):
    """Offline unit tests for Phase 3: Xray safe upgrade/rollback, outbound routing/WARP, and log filtering."""

    @staticmethod
    def _fake_elf(machine=62, size=64):
        buf = bytearray(size)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2  # 64-bit
        buf[5] = 1  # little-endian
        buf[18:20] = int(machine).to_bytes(2, "little")
        return bytes(buf)

    @staticmethod
    def _build_zip(entries):
        import zipfile
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in entries:
                if isinstance(item, tuple) and len(item) == 3:
                    name, data, ext_attr = item
                    zi = zipfile.ZipInfo(name)
                    zi.external_attr = ext_attr
                    zf.writestr(zi, data)
                else:
                    name, data = item
                    zf.writestr(name, data)
        return bio.getvalue()

    def test_github_https_url_and_redirect_allowlist(self):
        self.assertEqual(
            remote._validate_github_https_url("https://api.github.com/repos/XTLS/Xray-core/releases/latest"),
            "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
        )
        for bad in (
            "",
            "http://github.com/XTLS/Xray-core/releases/download/v26.1.1/Xray-linux-64.zip",
            "https://github.com:8443/XTLS/Xray-core/releases/download/v26.1.1/Xray-linux-64.zip",
            "https://user:pass@github.com/XTLS/Xray-core",
            "https://evil.example.com/Xray-linux-64.zip",
            "https://127.0.0.1/Xray-linux-64.zip",
            "https://github.com/XTLS/Xray-core\r\nX-Inject: 1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                remote._validate_github_https_url(bad)

        handler = remote._GitHubSafeRedirectHandler()
        req = remote.urllib.request.Request("https://github.com/XTLS/Xray-core/releases/download/v26.1.1/Xray-linux-64.zip")
        for allowed_redir in (
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/Xray-linux-64.zip",
            "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/Xray-linux-64.zip",
        ):
            r_req = handler.redirect_request(req, None, 302, "Found", {}, allowed_redir)
            self.assertEqual(r_req.full_url, allowed_redir)
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/payload.zip")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://objects.githubusercontent.com/payload.zip")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://objects.githubusercontent.com:8443/payload.zip")

    def test_xray_version_info_and_latest_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xray_bin = root / "xray"
            prev_bin = root / "xray.prev"
            xray_bin.write_bytes(self._fake_elf(62))
            xray_bin.chmod(0o755)
            prev_bin.write_bytes(self._fake_elf(62))
            prev_bin.chmod(0o755)

            def fake_subproc(args, **kwargs):
                if str(args[0]).endswith("xray.prev"):
                    return SimpleNamespace(returncode=0, stdout="Xray 25.12.1 (Xray, Penetrates Everything.)\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="Xray 26.1.1 (Xray, Penetrates Everything.)\n", stderr="")

            release_payload = json.dumps({
                "tag_name": "v26.2.0",
                "published_at": "2026-06-01T12:00:00Z",
            }).encode("utf-8")

            with patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote, "STATE", root / "state.json"), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote.subprocess, "run", side_effect=fake_subproc), \
                    patch.object(remote, "_safe_https_fetch", return_value=release_payload) as mock_fetch:
                info_local = remote.xray_version_info(check_latest=False)
                mock_fetch.assert_not_called()
                self.assertEqual(info_local["current_version"], "v26.1.1")
                self.assertTrue(info_local["has_backup"])
                self.assertEqual(info_local["backup_version"], "v25.12.1")
                self.assertEqual(info_local["latest_version"], "")

                info_latest = remote.xray_version_info(check_latest=True)
                mock_fetch.assert_called_once()
                self.assertEqual(info_latest["latest_version"], "v26.2.0")
                self.assertTrue(info_latest["update_available"])
                self.assertEqual(info_latest["check_error"], "")

            with patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote, "STATE", root / "state.json"), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote.subprocess, "run", side_effect=fake_subproc), \
                    patch.object(remote, "_safe_https_fetch", side_effect=OSError("offline")):
                info_err = remote.xray_version_info(check_latest=True)
                self.assertIn("无法查询最新版本", info_err["check_error"])
                self.assertFalse(info_err["update_available"])

    def test_upgrade_xray_happy_path_and_rollback_xray(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            etc = root / "etc"
            etc.mkdir()
            xray_bin = root / "xray"
            prev_bin = root / "xray.prev"
            old_elf = self._fake_elf(62, 64) + b"OLD_XRAY_V26_1_1"
            new_elf = self._fake_elf(62, 64) + b"NEW_XRAY_V26_2_0"
            xray_bin.write_bytes(old_elf)
            xray_bin.chmod(0o755)
            st = state()
            st["version"] = "v26.1.1"
            (etc / "state.json").write_text(json.dumps(st))
            (etc / "xray.json").write_text(json.dumps(remote.render(st)))

            zip_bytes = self._build_zip([("xray", new_elf), ("geoip.dat", b"geo")])
            sha = hashlib.sha256(zip_bytes).hexdigest()
            dgst_bytes = f"SHA2-256 (Xray-linux-64.zip) = {sha}\n".encode("utf-8")

            def fake_fetch(url, **kwargs):
                if url.endswith(".dgst"):
                    return dgst_bytes
                if url.endswith(".zip"):
                    return zip_bytes
                raise AssertionError(f"unexpected url: {url}")

            def fake_subproc(args, **kwargs):
                if len(args) >= 2 and args[1] == "version":
                    raw = Path(args[0]).read_bytes()
                    ver = "26.2.0" if b"NEW_XRAY" in raw else "26.1.1"
                    return SimpleNamespace(returncode=0, stdout=f"Xray {ver} (Xray)\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="Configuration OK.\n", stderr="")

            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "CONFIG", etc / "xray.json"), \
                    patch.object(remote, "USAGE_FILE", etc / "usage.json"), \
                    patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote, "_safe_https_fetch", side_effect=fake_fetch), \
                    patch.object(remote.subprocess, "run", side_effect=fake_subproc), \
                    patch.object(remote, "_restart_and_verify_xray") as mock_restart, \
                    patch.object(remote, "status", return_value={"installed": True, "node": {"version": "v26.2.0"}}):
                res = remote.upgrade_xray("v26.2.0")
                self.assertTrue(res["upgraded"], res)
                self.assertFalse(res["rolled_back"])
                self.assertEqual(res["previous_version"], "v26.1.1")
                self.assertEqual(res["current_version"], "v26.2.0")
                self.assertEqual(res["sha256"], sha)
                self.assertTrue(res["has_backup"])
                self.assertEqual(res["backup_version"], "v26.1.1")
                self.assertEqual(xray_bin.read_bytes(), new_elf)
                self.assertEqual(prev_bin.read_bytes(), old_elf)
                self.assertEqual(prev_bin.stat().st_mode & 0o777, 0o755)
                self.assertEqual(json.loads((etc / "state.json").read_text())["version"], "v26.2.0")
                mock_restart.assert_called_once()

                # P1-2: Same-version upgrade short-circuits and preserves xray.prev untouched
                same = remote.upgrade_xray("v26.2.0")
                self.assertFalse(same["upgraded"], same)
                self.assertTrue(same["already_current"], same)
                self.assertEqual(same["current_version"], "v26.2.0")
                self.assertTrue(same["has_backup"])
                self.assertEqual(same["backup_version"], "v26.1.1")
                self.assertEqual(prev_bin.read_bytes(), old_elf)

                # P1-2: rollback swaps previous running binary into xray.prev (bidirectional toggle)
                rb = remote.rollback_xray()
                self.assertTrue(rb["rolled_back"], rb)
                self.assertEqual(rb["previous_version"], "v26.2.0")
                self.assertEqual(rb["current_version"], "v26.1.1")
                self.assertTrue(rb["has_backup"])
                self.assertEqual(rb["backup_version"], "v26.2.0")
                self.assertEqual(xray_bin.read_bytes(), old_elf)
                self.assertEqual(prev_bin.read_bytes(), new_elf)
                self.assertEqual(json.loads((etc / "state.json").read_text())["version"], "v26.1.1")

                # If xray.prev holds the same version as xray, rollback removes redundant self-pointing backup
                prev_bin.write_bytes(old_elf)
                prev_bin.chmod(0o755)
                rb_same = remote.rollback_xray()
                self.assertTrue(rb_same["rolled_back"], rb_same)
                self.assertFalse(rb_same["has_backup"])
                self.assertEqual(rb_same["backup_version"], "")
                self.assertFalse(prev_bin.exists())

                # Missing backup rejected
                with self.assertRaisesRegex(ValueError, "xray.prev"):
                    remote.rollback_xray()

                # Symlink backup rejected
                prev_bin.symlink_to(xray_bin)
                with self.assertRaisesRegex(ValueError, "符号链接"):
                    remote.rollback_xray()

    def test_upgrade_and_rollback_cross_v26_11_9_rerenders_xray_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            etc = root / "etc"
            etc.mkdir()
            xray_bin = root / "xray"
            prev_bin = root / "xray.prev"
            old_elf = self._fake_elf(62, 64) + b"OLD_V26_1_1"
            new_elf = self._fake_elf(62, 64) + b"NEW_V26_11_9"
            orig_bak_elf = self._fake_elf(62, 64) + b"ORIG_V25_12_1"
            xray_bin.write_bytes(old_elf)
            xray_bin.chmod(0o755)
            prev_bin.write_bytes(orig_bak_elf)
            prev_bin.chmod(0o755)

            st = state()
            st["version"] = "v26.1.1"
            (etc / "state.json").write_text(json.dumps(st))
            (etc / "xray.json").write_text(json.dumps(remote.render(st)))
            (etc / "usage.json").write_text(json.dumps({
                "users": {}, "last_snapshot": {"u1": {"uplink": 10, "downlink": 20}},
                "snapshot_times": {"u1": 1700000000}, "reset_at": 1700000000, "hourly": {}, "daily": {},
            }))

            zip_bytes = self._build_zip([("xray", new_elf)])
            dgst_bytes = f"SHA2-256 = {hashlib.sha256(zip_bytes).hexdigest()}\n".encode()
            tested_configs = []

            def fake_subproc(args, **kwargs):
                if len(args) >= 2 and args[1] == "version":
                    raw = Path(args[0]).read_bytes()
                    ver = "26.11.9" if b"NEW_V26_11_9" in raw else ("25.12.1" if b"ORIG_V25_12_1" in raw else "26.1.1")
                    return SimpleNamespace(returncode=0, stdout=f"Xray {ver}\n", stderr="")
                if len(args) >= 5 and args[1] == "run" and args[2] == "-test":
                    tested_configs.append(json.loads(Path(args[4]).read_text()))
                    return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            # 1) Restart failure auto-rolls back binary, xray.json, original xray.prev, and resets usage snapshots
            calls = {"n": 0}

            def fail_once(s_arg=None):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise RuntimeError("startup failed")

            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "CONFIG", etc / "xray.json"), \
                    patch.object(remote, "USAGE_FILE", etc / "usage.json"), \
                    patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote, "_safe_https_fetch", side_effect=[zip_bytes, dgst_bytes]), \
                    patch.object(remote.subprocess, "run", side_effect=fake_subproc), \
                    patch.object(remote, "_restart_and_verify_xray", side_effect=fail_once):
                res_fail = remote.upgrade_xray("v26.11.9")
            self.assertFalse(res_fail["upgraded"])
            self.assertTrue(res_fail["rolled_back"])
            self.assertTrue(res_fail["has_backup"])
            self.assertEqual(res_fail["backup_version"], "v25.12.1")
            self.assertEqual(prev_bin.read_bytes(), orig_bak_elf)
            # Preflight tested the NEW v26.11.9 schema (streamSettings.sockopt)
            self.assertIn("streamSettings", tested_configs[-1]["outbounds"][0])
            # After auto-rollback, active xray.json is restored to pre-v26.11.9 schema (settings.domainStrategy)
            restored_cfg = json.loads((etc / "xray.json").read_text())
            self.assertIn("settings", restored_cfg["outbounds"][0])
            self.assertNotIn("streamSettings", restored_cfg["outbounds"][0])
            # P2-3: snapshots reset after auto-rollback restart
            usage_after_rb = json.loads((etc / "usage.json").read_text())
            self.assertEqual(usage_after_rb["last_snapshot"], {})

            # 2) Successful upgrade crossing v26.11.9 commits new schema; rollback restores legacy schema
            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "CONFIG", etc / "xray.json"), \
                    patch.object(remote, "USAGE_FILE", etc / "usage.json"), \
                    patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote, "_safe_https_fetch", side_effect=[zip_bytes, dgst_bytes]), \
                    patch.object(remote.subprocess, "run", side_effect=fake_subproc), \
                    patch.object(remote, "_restart_and_verify_xray"), \
                    patch.object(remote, "status", return_value={"installed": True, "node": {"version": "v26.11.9"}}):
                res_ok = remote.upgrade_xray("v26.11.9")
                self.assertTrue(res_ok["upgraded"])
                upgraded_cfg = json.loads((etc / "xray.json").read_text())
                self.assertEqual(upgraded_cfg["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4v6")
                self.assertNotIn("settings", upgraded_cfg["outbounds"][0])

                rb_ok = remote.rollback_xray()
                self.assertTrue(rb_ok["rolled_back"])
                self.assertEqual(rb_ok["current_version"], "v26.1.1")
                self.assertEqual(rb_ok["backup_version"], "v26.11.9")
                rolled_cfg = json.loads((etc / "xray.json").read_text())
                self.assertEqual(rolled_cfg["outbounds"][0]["settings"]["domainStrategy"], "UseIPv4v6")
                self.assertNotIn("streamSettings", rolled_cfg["outbounds"][0])

    def test_upgrade_xray_security_rejections_and_auto_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            etc = root / "etc"
            etc.mkdir()
            xray_bin = root / "xray"
            old_elf = self._fake_elf(62, 64) + b"OLD_ELF"
            new_elf = self._fake_elf(62, 64) + b"NEW_ELF"
            arm_elf = self._fake_elf(183, 64) + b"ARM_ELF"
            xray_bin.write_bytes(old_elf)
            xray_bin.chmod(0o755)
            st = state()
            st["version"] = "v26.1.1"
            (etc / "state.json").write_text(json.dumps(st))
            (etc / "xray.json").write_text(json.dumps(remote.render(st)))

            # 1) Tampered SHA-256 rejected
            good_zip = self._build_zip([("xray", new_elf)])
            bad_dgst = b"SHA2-256= " + (b"0" * 64) + b"\n"
            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "CONFIG", etc / "xray.json"), \
                    patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote, "_safe_https_fetch", side_effect=[good_zip, bad_dgst]):
                with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                    remote.upgrade_xray("v26.2.0")
            self.assertEqual(xray_bin.read_bytes(), old_elf)

            # 2) ZipSlip, backslash traversal, symlink member, zip-bomb, non-ELF, wrong arch rejected
            for bad_entries, err_re in (
                ([("../evil", b"x"), ("xray", new_elf)], "ZipSlip"),
                ([("dir\\..\\evil", b"x"), ("xray", new_elf)], "ZipSlip"),
                ([("link", b"/etc/passwd", 0o120777 << 16), ("xray", new_elf)], "符号链接"),
            ):
                z = self._build_zip(bad_entries)
                with self.assertRaisesRegex(ValueError, err_re):
                    remote._extract_xray_from_zip(z)

            z_big = self._build_zip([("xray", b"A" * 1024)])
            with self.assertRaisesRegex(ValueError, "安全上限"):
                remote._extract_xray_from_zip(z_big, max_bytes=128)

            with self.assertRaisesRegex(ValueError, "ELF"):
                remote._verify_elf_for_arch(b"#!/bin/sh\necho hi\n" + b" " * 32, machine="x86_64")
            with self.assertRaisesRegex(ValueError, "架构不匹配"):
                remote._verify_elf_for_arch(arm_elf, machine="x86_64")

            # 3) run -test preflight failure aborts before touching xray
            sha_good = hashlib.sha256(good_zip).hexdigest()
            dgst_good = f"SHA256= {sha_good}\n".encode()

            def fail_run_test(args, **kwargs):
                if len(args) >= 3 and args[1] == "run" and args[2] == "-test":
                    return SimpleNamespace(returncode=1, stdout="", stderr="invalid config")
                raw = Path(args[0]).read_bytes()
                ver = "26.2.0" if b"NEW_ELF" in raw else "26.1.1"
                return SimpleNamespace(returncode=0, stdout=f"Xray {ver}\n", stderr="")

            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "CONFIG", etc / "xray.json"), \
                    patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote, "_safe_https_fetch", side_effect=[good_zip, dgst_good]), \
                    patch.object(remote.subprocess, "run", side_effect=fail_run_test):
                with self.assertRaisesRegex(RuntimeError, "invalid config"):
                    remote.upgrade_xray("v26.2.0")
            self.assertEqual(xray_bin.read_bytes(), old_elf)

            # 4) Restart verification failure automatically rolls back xray.prev -> xray
            restart_calls = {"n": 0}

            def fail_first_restart(s_arg=None):
                restart_calls["n"] += 1
                if restart_calls["n"] == 1:
                    raise RuntimeError("port 443 not listening")

            def ok_subproc(args, **kwargs):
                if len(args) >= 2 and args[1] == "version":
                    raw = Path(args[0]).read_bytes()
                    ver = "26.2.0" if b"NEW_ELF" in raw else "26.1.1"
                    return SimpleNamespace(returncode=0, stdout=f"Xray {ver}\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")

            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "CONFIG", etc / "xray.json"), \
                    patch.object(remote, "USAGE_FILE", etc / "usage.json"), \
                    patch.object(remote, "XRAY", str(xray_bin)), \
                    patch.object(remote.platform, "machine", return_value="x86_64"), \
                    patch.object(remote, "_safe_https_fetch", side_effect=[good_zip, dgst_good]), \
                    patch.object(remote.subprocess, "run", side_effect=ok_subproc), \
                    patch.object(remote, "_restart_and_verify_xray", side_effect=fail_first_restart):
                res = remote.upgrade_xray("v26.2.0")
            self.assertFalse(res["upgraded"], res)
            self.assertTrue(res["rolled_back"], res)
            self.assertEqual(res["current_version"], "v26.1.1")
            self.assertEqual(restart_calls["n"], 2)
            self.assertEqual(xray_bin.read_bytes(), old_elf)
            self.assertEqual(json.loads((etc / "state.json").read_text())["version"], "v26.1.1")

    def test_outbound_routing_backward_compat_warp_render_and_redaction(self):
        legacy = state()
        legacy_copy = copy.deepcopy(legacy)
        remote.validate(legacy)
        self.assertNotIn("outbound_routing", legacy)
        self.assertEqual(legacy["users"][0]["id"], legacy_copy["users"][0]["id"])
        cfg_legacy = remote.render(legacy)
        direct_v4_rules = [r for r in cfg_legacy["routing"]["rules"] if r.get("outboundTag") == "direct-v4"]
        self.assertEqual(len(direct_v4_rules), 1)
        self.assertEqual(direct_v4_rules[0]["domain"], ["domain:" + d for d in remote.DEFAULT_IPV4_DOMAINS])
        self.assertFalse(any(o.get("tag") == "warp" for o in cfg_legacy["outbounds"]))

        wg_priv = app.base64.b64encode(bytes(range(1, 33))).decode("ascii")
        wg_pub = remote.DEFAULT_WARP_PEER_PUBLIC_KEY
        st_warp = state()
        st_warp["outbound_routing"] = remote.validate_outbound_routing({
            "ipv4_domains": ["openai.com", "chatgpt.com", "openai.com"],
            "warp": {
                "enabled": True,
                "endpoint": "engage.cloudflareclient.com:2408",
                "private_key": wg_priv,
                "peer_public_key": wg_pub,
                "addresses": ["172.16.0.2/32", "2001:db8:110::2/128"],
                "reserved": [12, 34, 56],
                "mtu": 1280,
                "domains": ["netflix.com", "openai.com"],
            },
        })
        remote.validate(st_warp)
        cfg_warp = remote.render(st_warp)
        warp_out = next((o for o in cfg_warp["outbounds"] if o.get("tag") == "warp"), None)
        self.assertIsNotNone(warp_out)
        self.assertEqual(warp_out["protocol"], "wireguard")
        self.assertEqual(warp_out["settings"]["secretKey"], wg_priv)
        self.assertEqual(warp_out["settings"]["address"], ["172.16.0.2/32", "2001:db8:110::2/128"])
        self.assertEqual(warp_out["settings"]["reserved"], [12, 34, 56])
        self.assertEqual(warp_out["settings"]["peers"][0]["publicKey"], wg_pub)
        self.assertEqual(warp_out["settings"]["domainStrategy"], "ForceIPv4v6")
        self.assertEqual(warp_out["settings"]["peers"][0]["allowedIPs"], ["0.0.0.0/0", "::/0"])
        self.assertIs(warp_out["settings"]["noKernelTun"], True)

        # P0-3: single-stack IPv4 and single-stack IPv6 WireGuard rendering
        st_v4_only = copy.deepcopy(st_warp)
        st_v4_only["outbound_routing"]["warp"]["addresses"] = ["172.16.0.2/32"]
        cfg_v4 = remote.render(st_v4_only)
        w4 = next(o for o in cfg_v4["outbounds"] if o.get("tag") == "warp")
        self.assertEqual(w4["settings"]["domainStrategy"], "ForceIPv4")
        self.assertEqual(w4["settings"]["peers"][0]["allowedIPs"], ["0.0.0.0/0"])
        self.assertIs(w4["settings"]["noKernelTun"], True)

        st_v6_only = copy.deepcopy(st_warp)
        st_v6_only["outbound_routing"]["warp"]["addresses"] = ["2001:db8:110::2/128"]
        cfg_v6 = remote.render(st_v6_only)
        w6 = next(o for o in cfg_v6["outbounds"] if o.get("tag") == "warp")
        self.assertEqual(w6["settings"]["domainStrategy"], "ForceIPv6")
        self.assertEqual(w6["settings"]["peers"][0]["allowedIPs"], ["::/0"])
        self.assertIs(w6["settings"]["noKernelTun"], True)

        # Routing order: block private/UDP443 -> warp -> direct-v4
        tags = [r.get("outboundTag") for r in cfg_warp["routing"]["rules"]]
        self.assertLess(tags.index("block"), tags.index("warp"))
        self.assertLess(tags.index("warp"), tags.index("direct-v4"))

        # Empty ipv4_domains omits direct-v4 rule
        st_empty_v4 = copy.deepcopy(st_warp)
        st_empty_v4["outbound_routing"]["ipv4_domains"] = []
        cfg_empty_v4 = remote.render(st_empty_v4)
        self.assertFalse(any(r.get("outboundTag") == "direct-v4" for r in cfg_empty_v4["routing"]["rules"]))

        # Invalid inputs rejected
        for bad_cfg in (
            {"warp": {"enabled": True, "private_key": "not-base64!", "addresses": ["172.16.0.2/32"], "domains": ["example.com"]}},
            {"warp": {"enabled": True, "private_key": app.base64.b64encode(b"short").decode(), "addresses": ["172.16.0.2/32"], "domains": ["example.com"]}},
            {"warp": {"enabled": False, "endpoint": "127.0.0.1:2408"}},
            {"warp": {"enabled": False, "endpoint": "10.0.0.1:2408"}},
            {"warp": {"enabled": False, "endpoint": "localhost:2408"}},
            {"warp": {"enabled": False, "endpoint": 12345}},
            {"warp": {"enabled": False, "addresses": ["not-a-cidr"]}},
            {"warp": {"enabled": False, "addresses": ["0.0.0.0/0"]}},
            {"warp": {"enabled": False, "addresses": ["172.16.0.2/0"]}},
            {"warp": {"enabled": False, "addresses": ["127.0.0.1/32"]}},
            {"warp": {"enabled": False, "addresses": ["::1/128"]}},
            {"warp": {"enabled": False, "addresses": ["224.0.0.1/32"]}},
            {"warp": {"enabled": False, "addresses": ["ff02::1/128"]}},
            {"warp": {"enabled": False, "reserved": [1, 2]}},
            {"warp": {"enabled": False, "reserved": [1, 2, 256]}},
            {"warp": {"enabled": False, "mtu": 1600}},
            {"warp": {"enabled": True, "private_key": "", "addresses": ["172.16.0.2/32"], "domains": ["example.com"]}},
            {"warp": {"enabled": True, "private_key": wg_priv, "addresses": [], "domains": ["example.com"]}},
            {"warp": {"enabled": True, "private_key": wg_priv, "addresses": ["172.16.0.2/32"], "domains": []}},
            {"warp": {"enabled": False, "private_key": wg_priv, "clear_private_key": True}},
        ):
            with self.assertRaises(ValueError, msg=str(bad_cfg)):
                remote.validate_outbound_routing(bad_cfg)

        # Preserve existing private_key when omitted, clear when clear_private_key=True
        kept = remote.validate_outbound_routing(
            {"ipv4_domains": ["openai.com"], "warp": {"enabled": True, "addresses": ["172.16.0.2/32"], "domains": ["netflix.com"]}},
            existing=st_warp["outbound_routing"],
        )
        self.assertEqual(kept["warp"]["private_key"], wg_priv)
        cleared = remote.validate_outbound_routing(
            {"warp": {"enabled": False, "clear_private_key": True}},
            existing=st_warp["outbound_routing"],
        )
        self.assertEqual(cleared["warp"]["private_key"], "")

        # Strict one-way redaction in sanitize_outbound_routing, status(), and subscription_config
        san = remote.sanitize_outbound_routing(st_warp["outbound_routing"])
        self.assertNotIn("private_key", san["warp"])
        self.assertTrue(san["warp"]["private_key_configured"])
        self.assertEqual(san["warp"]["private_key_hint"], "****" + wg_priv[-4:])
        self.assertNotIn(wg_priv, json.dumps(san))

        with tempfile.TemporaryDirectory() as tmp:
            etc = Path(tmp)
            st_warp["users"][0]["subscription_token"] = "T" * 43
            (etc / "state.json").write_text(json.dumps(st_warp))
            orig_read_text = Path.read_text

            def side_rt(path_self, *a, **kw):
                if str(path_self) == "/proc/meminfo":
                    return "MemTotal: 1024 kB\nMemAvailable: 512 kB\n"
                if str(path_self) == "/proc/uptime":
                    return "100.0 50.0\n"
                return orig_read_text(path_self, *a, **kw)

            with patch.object(remote, "ROOT", etc), \
                    patch.object(remote, "STATE", etc / "state.json"), \
                    patch.object(remote, "USAGE_FILE", etc / "usage.json"), \
                    patch.object(remote, "XRAY", str(etc / "xray")), \
                    patch.object(remote.os, "geteuid", return_value=0), \
                    patch.object(remote.os, "getloadavg", return_value=(0.1, 0.1, 0.1)), \
                    patch.object(remote, "network_settings", return_value={"congestion_control": "bbr", "can_revert": False}), \
                    patch.object(remote, "cert_summary", return_value=None), \
                    patch.object(remote, "infra_summary", return_value=None), \
                    patch.object(remote, "public_node_addresses", return_value={"public_ipv4": "", "public_ipv6": ""}), \
                    patch.object(remote.platform, "freedesktop_os_release", return_value={"PRETTY_NAME": "Debian 13"}), \
                    patch.object(remote.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="active\n", stderr="")), \
                    patch.object(Path, "read_text", side_rt):
                st_out = remote.status(persist_usage=False)
                self.assertNotIn(wg_priv, json.dumps(st_out))
                self.assertEqual(st_out["node"]["outbound_routing"]["ipv4_domains"], ["openai.com", "chatgpt.com"])
                self.assertTrue(st_out["node"]["outbound_routing"]["warp"]["private_key_configured"])
                self.assertEqual(st_out["node"]["outbound_routing"]["warp"]["private_key_hint"], "****" + wg_priv[-4:])
                # P1-1: status() exposes local xray_backup without network calls
                self.assertEqual(st_out["xray_backup"], {"has_backup": False, "backup_version": None})

                prev_fake = etc / "xray.prev"
                prev_fake.write_bytes(self._fake_elf(62))
                prev_fake.chmod(0o755)
                with patch.object(remote, "_inspect_xray_binary", return_value=(True, "v25.12.1")):
                    st_out_bak = remote.status(persist_usage=False)
                self.assertEqual(st_out_bak["xray_backup"], {"has_backup": True, "backup_version": "v25.12.1"})

                sub_out = remote.run({"action": "subscription_config", "token": "T" * 43})
                self.assertNotIn(wg_priv, json.dumps(sub_out))
                self.assertNotIn("outbound_routing", sub_out)

    def test_http_action_backup_is_blocked_and_audit_redacts_wg_keys(self):
        # P0-1: Local HTTP /api/action must reject action="backup" with 400 and never call ssh_run
        import audit_log
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host = {"id": "loc1", "name": "LocalNode", "host": "198.51.100.2", "port": 22, "user": "root"}
            with patch.object(app, "DATA", root), \
                    patch.object(app, "ssh_run", side_effect=AssertionError("ssh_run must not be called for HTTP backup")):
                app.save_hosts({"hosts": [host]})
                srv = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
                    payload = json.dumps({"host_id": "loc1", "action": "backup"}).encode()
                    conn.request(
                        "POST", "/api/action", body=payload,
                        headers={
                            "Host": f"127.0.0.1:{srv.server_address[1]}",
                            "Authorization": "Bearer " + app.TOKEN,
                            "Content-Type": "application/json",
                            "Content-Length": str(len(payload)),
                        },
                    )
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 400, raw)
                    self.assertIn("不支持的操作", raw)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=5)

        # P2-2: audit_log redacts secretKey, privateKey, bare 44-char Base64 keys, and key=<b64> adjacent to '='
        wg_key = app.base64.b64encode(bytes(range(30, 62))).decode("ascii")
        cleaned = audit_log.sanitize_audit_text(
            f'secretKey="ABC123" privateKey=XYZ987 raw_key {wg_key} wgkey={wg_key}'
        )
        self.assertNotIn("ABC123", cleaned)
        self.assertNotIn("XYZ987", cleaned)
        self.assertNotIn(wg_key, cleaned)
        self.assertIn("wgkey=[REDACTED]", cleaned)

        # P2-3: _sync_hosted_xray_symlink creates versioned <bin_root>/<version>/xray symlink
        with tempfile.TemporaryDirectory() as tmp:
            bin_root = Path(tmp) / "bin"
            bin_root.mkdir()
            fake_bin = Path(tmp) / "xray"
            fake_bin.write_bytes(b"bin")
            with patch.object(remote, "XRAY", str(fake_bin)):
                remote._sync_hosted_xray_symlink("v26.11.9", bin_root=bin_root)
                remote._sync_hosted_xray_symlink("../bad", bin_root=bin_root)
            ver_link = bin_root / "v26.11.9" / "xray"
            self.assertTrue(ver_link.is_symlink())
            self.assertEqual(os.readlink(ver_link), str(fake_bin))
            self.assertFalse((bin_root / "bad").exists())

    def test_filter_sanitized_logs_clamping_levels_keyword_and_redaction(self):
        bare_wg_key = app.base64.b64encode(bytes(range(50, 82))).decode("ascii")
        bare_sub_tok = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"
        self.assertEqual(len(bare_wg_key), 44)
        self.assertEqual(len(bare_sub_tok), 43)
        sample_raw = "\n".join([
            "2026-12-26T06:00:01+08:00 vps xray[12345]: [Info] connected from 203.0.113.5:51234 tcp:example.com:443",
            "2026-12-26T06:00:02+08:00 vps xray[12345]: [Warning] slow handshake user bc488ec7-2350-459e-abcb-66c95349a021 token=SUPER_SECRET_TOK cookie=SID_999 shortId=0123456789abcdef publicKey=PUBKEY_RAW",
            f'2026-12-26T06:00:03+08:00 vps xray[12345]: [Error] failed auth Bearer MY_BEARER_TOKEN_12345 secretKey="WG_PRIVATE_KEY_RAW" authorization=Basic_XYZ {bare_wg_key} {bare_sub_tok}',
            "2026-12-26T06:00:04+08:00 vps xray[12345]: [Error] weird shell token ; rm -rf / from [2001:db8::1]:443 bare 2001:db8::1:54321 and 2001:db8::2",
        ])
        captured_cmds = []

        def fake_cmd(args, timeout=60):
            captured_cmds.append(list(args))
            return sample_raw

        with patch.object(remote, "command", side_effect=fake_cmd):
            # Line clamping (<20 -> 20, >200 -> 200)
            r_low = remote.filter_sanitized_logs(lines=5, level="all", keyword="")
            self.assertEqual(r_low["lines"], 20)
            self.assertIn("20", captured_cmds[-1])
            self.assertEqual(r_low["total_lines"], 4)
            self.assertEqual(r_low["matched_lines"], 4)

            r_high = remote.filter_sanitized_logs(lines=999, level="warn", keyword="")
            self.assertEqual(r_high["lines"], 200)
            self.assertIn("200", captured_cmds[-1])
            self.assertEqual(r_high["matched_lines"], 3)
            self.assertNotIn("[Info]", r_high["logs"])

            r_err = remote.filter_sanitized_logs(lines=50, level="error", keyword="")
            self.assertEqual(r_err["matched_lines"], 2)
            self.assertNotIn("[Warning]", r_err["logs"])

            # Shell metacharacter keyword stays strictly in Python memory (never in journalctl argv)
            r_kw = remote.filter_sanitized_logs(lines=50, level="all", keyword="; rm -rf /")
            self.assertEqual(r_kw["matched_lines"], 1)
            self.assertTrue(all("; rm -rf /" not in " ".join(cmd) for cmd in captured_cmds))

            # P0-2: xray[12345]: PID and ISO timestamps preserved intact
            self.assertIn("xray[12345]:", r_low["logs"])
            self.assertNotIn("xray<IPv6>", r_low["logs"])
            self.assertIn("2026-12-26T06:00:01+08:00", r_low["logs"])
            self.assertIn("2026-12-26T06:00:04+08:00", r_low["logs"])

            # Redaction assertions (IPv4, bracketed & bare IPv6, UUID, target, K/V secrets, bare Base64 & URL-safe tokens)
            for secret_tok in (
                "203.0.113.5", "2001:db8::1", "2001:db8::2", "54321",
                "bc488ec7-2350-459e-abcb-66c95349a021", "example.com:443",
                "SUPER_SECRET_TOK", "SID_999", "0123456789abcdef", "PUBKEY_RAW",
                "MY_BEARER_TOKEN_12345", "WG_PRIVATE_KEY_RAW", "Basic_XYZ",
                bare_wg_key, bare_sub_tok,
            ):
                self.assertNotIn(secret_tok, r_low["logs"], f"should be redacted: {secret_tok}")
            self.assertIn("<REDACTED>", r_low["logs"])

            # Invalid parameters rejected
            with self.assertRaises(ValueError):
                remote.filter_sanitized_logs(lines=True)
            with self.assertRaises(ValueError):
                remote.filter_sanitized_logs(level="debug")
            with self.assertRaises(ValueError):
                remote.filter_sanitized_logs(keyword=123)


class ZeroToHeroTests(unittest.TestCase):
    """Regression tests for Veilport external-user Zero-to-Hero capabilities."""

    def test_site_json_origin_precedence_and_empty_domain_exports(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "", "VPS_CONTROL_DATA": str(root)}):
                self.assertEqual(app.runtime_env.hosted_origin(data_dir=root), "")
                self.assertEqual(app.runtime_env.site_domain(data_dir=root), "")

                # Fallback to dnspod.json if site.json absent
                (root / "dnspod.json").write_text(json.dumps({"domain": "dns.example.net"}), encoding="utf-8")
                self.assertEqual(app.runtime_env.site_domain(data_dir=root), "dns.example.net")
                self.assertEqual(app.runtime_env.hosted_origin(data_dir=root), "https://dns.example.net")

                # Explicit site.json takes precedence over dnspod.json and enforces 0600 permissions
                saved = app.runtime_env.save_site_config(root, domain="ops.example.org")
                self.assertEqual(saved["domain"], "ops.example.org")
                self.assertEqual(saved["origin"], "https://ops.example.org")
                self.assertEqual((root / "site.json").stat().st_mode & 0o777, 0o600)
                self.assertEqual(app.runtime_env.site_domain(data_dir=root), "ops.example.org")
                self.assertEqual(app.runtime_env.site_node_domain(data_dir=root), "node.ops.example.org")

                # VPS_CONTROL_ORIGIN env var overrides site.json
                with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://env.example.com"}):
                    self.assertEqual(app.runtime_env.site_domain(data_dir=root), "env.example.com")
                    self.assertEqual(app.runtime_env.hosted_origin(data_dir=root), "https://env.example.com")

            # Empty domain + IP-only node produces valid Mihomo / sing-box / Shadowrocket configs (zero empty rules)
            ip_node = dict(state(), endpoint="8.8.8.8")
            with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "", "VPS_CONTROL_DATA": ""}):
                mh = json.loads(app.mihomo_profile(ip_node, ip_node["users"][0]))
                self.assertNotIn("DOMAIN-SUFFIX,,DIRECT", mh["rules"])
                self.assertNotIn("", mh["dns"]["nameserver-policy"])
                self.assertNotIn("+.", mh["dns"]["nameserver-policy"])
                sb = json.loads(app.singbox_profile(ip_node, ip_node["users"][0]))
                for rule in sb["route"]["rules"]:
                    self.assertNotEqual(rule.get("domain"), [])
                    self.assertNotEqual(rule.get("domain_suffix"), [""])
                sr = app.shadowrocket_rules(ip_node)
                self.assertNotIn("DOMAIN-SUFFIX,,DIRECT", sr)

    def test_universal_nginx_site_and_stream_autodetection_including_legacy_names(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            conf_d = root / "conf.d"
            streams = root / "streams-enabled"
            conf_d.mkdir()
            streams.mkdir()

            # Legacy custom filename (e.g., pre-Veilport production host) is detected by content
            legacy_site = conf_d / "custom-legacy.conf"
            legacy_site.write_text(
                "server {\n  listen 127.0.0.1:8443 ssl;\n  server_name ops.example.org;\n"
                "  location /panel/ { proxy_pass http://127.0.0.1:8080; }\n}\n",
                encoding="utf-8",
            )
            legacy_stream = streams / "custom-stream.conf"
            legacy_stream.write_text(
                "stream {\n  map $ssl_preread_server_name $b {\n    ops.example.org 127.0.0.1:8443;\n"
                "    default 127.0.0.1:9443;\n  }\n  server { listen 443; ssl_preread on; proxy_pass $b; }\n}\n",
                encoding="utf-8",
            )
            self.assertEqual(app.runtime_env.detect_site_nginx_conf(conf_d), legacy_site)
            self.assertEqual(app.runtime_env.detect_stream_nginx_conf(streams), legacy_stream)
            self.assertEqual(app.runtime_env.extract_nginx_domain(legacy_site.read_text(encoding="utf-8")), "ops.example.org")
            self.assertEqual(remote._detect_site_nginx_conf(str(conf_d)), legacy_site)
            self.assertEqual(remote._detect_stream_nginx_conf(str(streams)), legacy_stream)
            with patch.object(remote, "_detect_site_nginx_conf", return_value=legacy_site), \
                    patch.object(remote, "Path", side_effect=lambda p: root / "missing" if str(p) == "/var/lib/vps-web/site.json" else Path(p)):
                self.assertEqual(remote._detect_primary_domain(), "ops.example.org")

            # Canonical vps-site.conf / vps-stream.conf takes priority when present
            canonical_site = conf_d / "vps-site.conf"
            canonical_site.write_text(
                "server {\n  listen 127.0.0.1:8443 ssl;\n  server_name new.example.org;\n"
                "  location /panel/ { proxy_pass http://127.0.0.1:8080; }\n}\n",
                encoding="utf-8",
            )
            canonical_stream = streams / "vps-stream.conf"
            canonical_stream.write_text(
                "stream {\n  server { listen 443; ssl_preread on; proxy_pass 127.0.0.1:9443; }\n}\n",
                encoding="utf-8",
            )
            self.assertEqual(app.runtime_env.detect_site_nginx_conf(conf_d), canonical_site)
            self.assertEqual(app.runtime_env.detect_stream_nginx_conf(streams), canonical_stream)
            self.assertEqual(remote._detect_site_nginx_conf(str(conf_d)), canonical_site)

    def test_debian_12_and_13_compat_and_nginx_http2_version_adaptation(self):
        # Debian 12 (Bookworm) and Debian 13 (Trixie) both supported; Debian 11 / Ubuntu rejected
        self.assertTrue(app.runtime_env.is_supported_debian_release("ID=debian\nVERSION_ID=\"12\"\n"))
        self.assertTrue(app.runtime_env.is_supported_debian_release("ID=debian\nVERSION_ID=\"13\"\n"))
        self.assertFalse(app.runtime_env.is_supported_debian_release("ID=debian\nVERSION_ID=\"11\"\n"))
        self.assertFalse(app.runtime_env.is_supported_debian_release("ID=ubuntu\nVERSION_ID=\"24.04\"\n"))

        # Nginx HTTP/2 directive adaptation: >= 1.25.1 uses `http2 on;`, Debian 12 default 1.22.1 uses `listen ... ssl http2;`
        self.assertFalse(app.runtime_env.nginx_supports_http2_directive("nginx version: nginx/1.22.1"))
        self.assertFalse(app.runtime_env.nginx_supports_http2_directive("nginx version: nginx/1.24.0"))
        self.assertTrue(app.runtime_env.nginx_supports_http2_directive("nginx version: nginx/1.25.1"))
        self.assertTrue(app.runtime_env.nginx_supports_http2_directive("nginx version: nginx/1.26.3"))

        # Verify bootstrap_service.py & render_docker_app.py adapt to Nginx 1.22 (Debian 12) and 1.26 (Debian 13)
        bs_src = (Path(__file__).resolve().parents[1] / "vps-backup" / "bootstrap_service.py").read_text(encoding="utf-8")
        self.assertIn("listen 127.0.0.1:8443 ssl http2;", bs_src)
        self.assertIn("http2 on;", bs_src)
        infra_dir = str(Path(__file__).resolve().parents[1] / "vps-infra")
        if infra_dir not in sys.path:
            sys.path.insert(0, infra_dir)
        import render_docker_app
        conf_d12 = render_docker_app.render_nginx_site(
            name="ntfy", domain="notify.ops.example.org", port=18081, http2_directive=False
        )
        self.assertIn("listen 127.0.0.1:8443 ssl http2;", conf_d12)
        self.assertNotIn("http2 on;", conf_d12)
        conf_d13 = render_docker_app.render_nginx_site(
            name="ntfy", domain="notify.ops.example.org", port=18081, http2_directive=True
        )
        self.assertIn("listen 127.0.0.1:8443 ssl;", conf_d13)
        self.assertIn("http2 on;", conf_d13)

    def test_p1_2_p1_5_p2_5_site_json_precedence_over_dnspod_and_fallbacks(self):
        """P1-2 + P1-5 + P2-5: site.json takes priority over dnspod.json; manage_dnspod exposes site_domain; numeric_node/probe read site.json."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            app.runtime_env.save_site_config(root, domain="ops.example.org")
            (root / "dnspod.json").write_text(json.dumps({
                "secret_id": "sid", "secret_key": "skey", "domain": "legacy.example.net", "endpoint": "dnspod.tencentcloudapi.com"
            }), encoding="utf-8")

            # 1) P1-2: migration_ops.check_cutover_dns honors site.json over dnspod.json
            with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "", "VPS_CONTROL_DATA": str(root)}), \
                    patch.object(app, "DATA", root), \
                    patch.object(app.dnspod, "list_records", return_value={"records": []}), \
                    patch.object(app, "public_addresses", return_value={"198.51.100.10"}), \
                    patch.object(app, "ssh_run", return_value={"services_active": True}):
                res = app.check_cutover_dns({"id": "t1", "host": "198.51.100.10"})
            self.assertEqual(res["domain"], "ops.example.org")
            self.assertEqual(res["node_domain"], "node.ops.example.org")

            # 2) P1-2: app._resolve_active_site_id honors site.json over dnspod.json
            called_domains = []
            def fake_list(*a, **kw):
                called_domains.append(kw.get("domain"))
                return {"records": [{"subdomain": "@", "addresses": ["198.51.100.10"]}]}
            with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "", "VPS_CONTROL_DATA": str(root)}), \
                    patch.object(app, "DATA", root), \
                    patch.object(app.dnspod, "list_records", side_effect=fake_list):
                active_id = app._resolve_active_site_id(
                    [{"id": "h1", "host": "198.51.100.10"}], ["h1"]
                )
            self.assertEqual(active_id, "h1")
            self.assertEqual(called_domains, ["ops.example.org"])

            # 3) P1-5: manage_dnspod(status) returns site_domain even when dnspod.json is absent
            (root / "dnspod.json").unlink()
            with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "", "VPS_CONTROL_DATA": str(root)}), \
                    patch.object(app, "DATA", root):
                st = app.manage_dnspod({"op": "status"})
            self.assertFalse(st["configured"])
            self.assertEqual(st["site_domain"], "ops.example.org")

            # 4) P2-5: client_export.numeric_node & probe.resolve_target fall back to site.json
            with patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "", "VPS_CONTROL_DATA": ""}):
                num = app.client_export.numeric_node(
                    dict(state(), endpoint="node.ops.example.org", public_ipv4="8.8.8.8"),
                    data_dir=root,
                )
            self.assertEqual(num["endpoint"], "8.8.8.8")

            mon_dir = str(Path(__file__).resolve().parents[1] / "vps-monitor")
            if mon_dir not in sys.path:
                sys.path.insert(0, mon_dir)
            import probe as monitor_probe
            hosts_f = root / "hosts.json"
            hosts_f.write_text(json.dumps({"hosts": [{"id": "h1", "host": "198.51.100.10", "local": True}]}), encoding="utf-8")
            with patch.dict(os.environ, {"VPS_PROBE_WEB_HOST": "", "VPS_PROBE_NODE_HOST": "", "VPS_PROBE_V6_HOST": ""}):
                tgt = monitor_probe.resolve_target(hosts_file=hosts_f)
            self.assertEqual(tgt["web_host"], "ops.example.org")
            self.assertEqual(tgt["node_host"], "node.ops.example.org")
            self.assertEqual(tgt["v6_host"], "v6.ops.example.org")

    def test_p1_3_and_p1_4_migrate_caddy_and_tune_http2_legacy_conf_and_debian12(self):
        """P1-3 + P1-4: migrate_caddy auto-detects legacy stream & Debian 12 HTTP/2; tune_nginx_http2 rollback resolves legacy site conf."""
        import subprocess
        work_dir = str(Path(__file__).resolve().parents[2] / "work")
        if work_dir not in sys.path:
            sys.path.insert(0, work_dir)
        import migrate_caddy_to_nginx as mcn
        import tune_nginx_http2 as tnh

        # P1-3: Debian 12 (Nginx 1.22.1) + legacy stream filename auto-detected via inspect
        legacy_stream = (
            "stream {\n"
            "  map $ssl_preread_server_name $b {\n"
            "    ops.example.org 127.0.0.1:8443;\n"
            "    vault.ops.example.org 127.0.0.1:18443;\n"
            "    default 127.0.0.1:9443;\n"
            "  }\n"
            "  server { listen 443; ssl_preread on; proxy_pass $b; }\n"
            "}\n"
        )
        caddy_compose = (
            "services:\n"
            "  caddy:\n"
            "    image: caddy:2-alpine\n"
            "    container_name: infra-caddy\n"
            "  vaultwarden:\n"
            "    image: vaultwarden/server:latest\n"
            "    container_name: infra-vaultwarden\n"
            "    volumes:\n"
            "      - /opt/infra/vaultwarden/data:/data\n"
            "    environment:\n"
            "      DOMAIN: https://vault.ops.example.org\n"
        )
        def fake_mcn_inspect(host, kh, cmd, *, stdin_text=None, timeout=30):
            self.assertIn("ssl_preread", stdin_text)
            return subprocess.CompletedProcess([], 0, json.dumps({
                "nginx_version_raw": "nginx version: nginx/1.22.1",
                "nginx_test_ok": True,
                "nginx_test_detail": "ok",
                "certbot_available": True,
                "vault_cert_exists": True,
                "certbot_reload_hook": {"path": mcn.DEFAULT_RELOAD_HOOK, "exists": True, "symlink": False, "executable": True, "ok": True},
                "compose_cmd": ["docker", "compose"],
                "has_ipv6": False,
                "port_listening": False,
                "containers": {"infra-caddy": {"exists": True, "status": "running", "health": "none"}, "infra-vaultwarden": {"exists": True, "status": "running", "health": "healthy"}},
                "env_vault_domain": "vault.ops.example.org",
                "stream_conf_path": "/etc/nginx/streams-enabled/legacy-stream.conf",
                "stream_conf": {"exists": True, "symlink": False, "text": legacy_stream, "sha256": "aaa"},
                "vault_conf": {"exists": False, "symlink": False, "text": "", "sha256": ""},
                "vault_acme_conf": {"exists": False, "symlink": False, "text": "", "sha256": ""},
                "compose_file": {"exists": True, "symlink": False, "text": caddy_compose, "sha256": "bbb"},
            }), "")

        plan = mcn.run_migrate(
            {"id": "h1", "host": "198.51.100.10", "port": 22, "user": "root", "identity": "/tmp/k", "host_key_alias": "h1"},
            mode="dry-run",
            domain="ops.example.org",
            vault_domain="vault.ops.example.org",
            ssh_runner=fake_mcn_inspect,
        )
        self.assertTrue(plan["ok"])
        self.assertIn("listen 127.0.0.1:8443 ssl http2;", plan["diffs"]["vault_conf"])
        self.assertNotIn("http2 on;", plan["diffs"]["vault_conf"])

        # P1-4: tune_nginx_http2 REMOTE_ROLLBACK_SCRIPT resolves legacy site conf name automatically
        self.assertIn("def _resolve_conf(raw):", tnh.REMOTE_ROLLBACK_SCRIPT)
        self.assertIn("127.0.0.1:8080", tnh.REMOTE_ROLLBACK_SCRIPT)

    def test_session_store_unit_bounds_symlinks_permissions_and_expiry(self):
        import stat
        import session_store

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            now = 1_750_000_000.0
            h1 = hashlib.sha256(b"tok-1").hexdigest()
            h2 = hashlib.sha256(b"tok-2").hexdigest()
            h_exp = hashlib.sha256(b"tok-exp").hexdigest()

            # Saving only temporary (remembered=False) sessions does not create sessions.json
            ok = session_store.save_remembered_sessions(
                root,
                {
                    h1: {
                        "id": "abcdef0123456789",
                        "csrf": "c" * 32,
                        "remembered": False,
                        "created_at": int(now),
                        "last_seen": int(now),
                        "expires": now + 3600,
                        "ip": "198.51.100.1",
                        "ua_summary": "Chrome / macOS",
                    }
                },
                now=now,
            )
            self.assertTrue(ok)
            self.assertFalse((root / "sessions.json").exists())

            # Saving remembered sessions persists only active remembered entries with 0600 mode
            ok = session_store.save_remembered_sessions(
                root,
                {
                    h1: {
                        "id": "abcdef0123456789",
                        "csrf": "c" * 32,
                        "remembered": True,
                        "created_at": int(now - 10),
                        "last_seen": int(now - 5),
                        "expires": now + 86400 * 30,
                        "ip": "198.51.100.1",
                        "ua_summary": "Chrome / macOS",
                    },
                    h2: {
                        "id": "1234567890abcdef",
                        "csrf": "d" * 32,
                        "remembered": False,
                        "created_at": int(now),
                        "last_seen": int(now),
                        "expires": now + 3600,
                        "ip": "198.51.100.2",
                        "ua_summary": "Safari / iOS",
                    },
                    h_exp: {
                        "id": "fedcba9876543210",
                        "csrf": "e" * 32,
                        "remembered": True,
                        "created_at": int(now - 100),
                        "last_seen": int(now - 100),
                        "expires": now - 1,
                        "ip": "198.51.100.3",
                        "ua_summary": "Firefox / Linux",
                    },
                },
                now=now,
            )
            self.assertTrue(ok)
            sf = root / "sessions.json"
            self.assertTrue(sf.is_file())
            self.assertEqual(stat.S_IMODE(sf.stat().st_mode), 0o600)
            loaded = session_store.load_remembered_sessions(root, now=now)
            self.assertEqual(set(loaded.keys()), {h1})
            self.assertTrue(loaded[h1]["remembered"])
            self.assertEqual(loaded[h1]["csrf"], "c" * 32)

            # Symlink parent directory fails safe to empty dict and refuses save
            sym_parent = root / "sym-parent"
            sym_parent.symlink_to(root)
            self.assertEqual(session_store.load_remembered_sessions(sym_parent, now=now), {})
            self.assertFalse(session_store.save_remembered_sessions(sym_parent, loaded, now=now))

            # Cap to MAX_SESSIONS (8) on load even if file manually contains 10 entries
            ten_items = []
            for idx in range(10):
                ten_items.append({
                    "token_hash": hashlib.sha256(f"raw-{idx}".encode()).hexdigest(),
                    "id": f"{idx:016x}",
                    "csrf": f"csrf-{idx:027d}",
                    "remembered": True,
                    "created_at": int(now + idx),
                    "expires_at": int(now + 86400),
                    "last_seen": int(now + idx),
                    "ip": f"198.51.100.{idx + 1}",
                    "ua_summary": "Chrome / macOS",
                })
            sf.write_text(json.dumps({"schema": 1, "sessions": ten_items}), encoding="utf-8")
            capped = session_store.load_remembered_sessions(root, now=now)
            self.assertEqual(len(capped), 8)
            self.assertNotIn(hashlib.sha256(b"raw-0").hexdigest(), capped)
            self.assertNotIn(hashlib.sha256(b"raw-1").hexdigest(), capped)
            self.assertIn(hashlib.sha256(b"raw-9").hexdigest(), capped)

    def test_session_store_ttl_clamp_nonfinite_and_oversized_guards(self):
        import session_store

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sf = root / "sessions.json"
            now = 1_750_000_000.0
            h1 = hashlib.sha256(b"ttl-tok-1").hexdigest()
            h2 = hashlib.sha256(b"ttl-tok-2").hexdigest()

            # 1) 100-year expires_at is strictly clamped to <= min(created_at + 30d, now + 30d)
            sf.write_text(json.dumps({
                "schema": 1,
                "sessions": [
                    {
                        "token_hash": h1,
                        "id": "abcdef0123456789",
                        "csrf": "c" * 32,
                        "remembered": True,
                        "created_at": int(now - 3600),
                        "expires_at": int(now + 86400 * 365 * 100),
                        "last_seen": int(now),
                        "ip": "198.51.100.1",
                        "ua_summary": "Chrome / macOS",
                    },
                    {
                        # Old session created 40 days ago with tampered future expires_at -> clamped <= now -> skipped
                        "token_hash": h2,
                        "id": "1234567890abcdef",
                        "csrf": "d" * 32,
                        "remembered": True,
                        "created_at": int(now - 86400 * 40),
                        "expires_at": int(now + 86400 * 365 * 10),
                        "last_seen": int(now),
                        "ip": "198.51.100.2",
                        "ua_summary": "Safari / iOS",
                    },
                ],
            }), encoding="utf-8")
            loaded = session_store.load_remembered_sessions(root, now=now)
            self.assertEqual(set(loaded.keys()), {h1})
            self.assertEqual(loaded[h1]["expires"], (now - 3600) + session_store.REMEMBER_SESSION_SECONDS)
            self.assertLessEqual(loaded[h1]["expires"], now + session_store.REMEMBER_SESSION_SECONDS)

            # 2) Future created_at (> now + 300), future last_seen (> now + 300), or expires_at < created_at -> fail-safe {}
            for bad_item in (
                {"created_at": int(now + 600), "expires_at": int(now + 86400), "last_seen": int(now)},
                {"created_at": int(now), "expires_at": int(now + 86400), "last_seen": int(now + 600)},
                {"created_at": int(now), "expires_at": int(now - 10), "last_seen": int(now)},
            ):
                sf.write_text(json.dumps({
                    "schema": 1,
                    "sessions": [{
                        "token_hash": h1,
                        "id": "abcdef0123456789",
                        "csrf": "c" * 32,
                        "remembered": True,
                        "ip": "198.51.100.1",
                        "ua_summary": "Chrome / macOS",
                        **bad_item,
                    }],
                }), encoding="utf-8")
                self.assertEqual(session_store.load_remembered_sessions(root, now=now), {}, bad_item)

            # 3) Non-finite JSON constants (Infinity / -Infinity / NaN) rejected strictly -> {}
            for bad_const in ("Infinity", "-Infinity", "NaN"):
                sf.write_text(
                    f'{{"schema":1,"sessions":[{{"token_hash":"{h1}","id":"abcdef0123456789","csrf":"{"c"*32}",'
                    f'"remembered":true,"created_at":{int(now)},"expires_at":{bad_const},"last_seen":{int(now)},'
                    f'"ip":"198.51.100.1","ua_summary":"Chrome"}}]}}',
                    encoding="utf-8",
                )
                self.assertEqual(session_store.load_remembered_sessions(root, now=now), {}, bad_const)

            # 4) save_remembered_sessions never crashes on Infinity / -Infinity / NaN fields
            self.assertTrue(session_store.save_remembered_sessions(
                root,
                {
                    h1: {
                        "id": "abcdef0123456789",
                        "csrf": "c" * 32,
                        "remembered": True,
                        "created_at": float("nan"),
                        "last_seen": float("inf"),
                        "expires": float("inf"),
                        "ip": "198.51.100.1",
                        "ua_summary": "Chrome",
                    },
                    h2: {
                        "id": "1234567890abcdef",
                        "csrf": "d" * 32,
                        "remembered": True,
                        "created_at": int(now),
                        "last_seen": float("-inf"),
                        "expires": float("nan"),
                        "ip": "198.51.100.2",
                        "ua_summary": "Safari",
                    },
                },
                now=now,
            ))
            self.assertEqual(json.loads(sf.read_text(encoding="utf-8"))["sessions"], [])

            # 5) Oversized sessions.json (> 256 KiB) safely returns {}
            sf.write_bytes(b" " * (session_store.MAX_SESSIONS_FILE_BYTES + 16))
            self.assertEqual(session_store.load_remembered_sessions(root, now=now), {})

            # 6) clear_remembered_sessions_file unlinks regular file, refuses symlink & directory
            self.assertTrue(session_store.clear_remembered_sessions_file(root))
            self.assertFalse(sf.exists())
            outside = root / "outside-keep.json"
            outside.write_text("keep", encoding="utf-8")
            sf.symlink_to(outside)
            self.assertFalse(session_store.clear_remembered_sessions_file(root))
            self.assertTrue(outside.is_file())
            sf.unlink()
            sf.mkdir()
            self.assertFalse(session_store.clear_remembered_sessions_file(root))
            sf.rmdir()


if __name__ == "__main__":
    unittest.main()
