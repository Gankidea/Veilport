"""Offline unit tests for the unified Section-7 gate runner (work/run_checks.py)."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

WORK_DIR = Path(__file__).resolve().parents[2] / "work"
if str(WORK_DIR) not in sys.path:
    sys.path.insert(0, str(WORK_DIR))

import run_checks as rc


class TestRunChecks(unittest.TestCase):
    def test_parser_flags_and_mutually_exclusive_guard(self):
        args = rc.build_parser().parse_args(["--json", "--with-browser", "--require-cores"])
        self.assertTrue(args.json)
        self.assertTrue(args.with_browser)
        self.assertTrue(args.require_cores)
        self.assertFalse(args.skip_cores)

        with self.assertRaises(SystemExit) as cm:
            rc.main(["--skip-cores", "--require-cores"])
        self.assertEqual(cm.exception.code, 2)

    def test_summary_aggregation_and_exit_codes(self):
        passing_steps = [
            lambda: {"name": "s1", "status": "pass", "elapsed_ms": 10, "tests": 12, "detail": "ok"},
            lambda: {"name": "s2", "status": "skipped", "elapsed_ms": 5, "detail": "skip"},
        ]
        ok_sum = rc.run_all_checks(steps=passing_steps)
        self.assertTrue(ok_sum["ok"])
        self.assertEqual(ok_sum["total_unit_tests"], 12)
        self.assertEqual(ok_sum["failed_steps"], [])

        failing_steps = [
            lambda: {"name": "s1", "status": "pass", "elapsed_ms": 10, "tests": 5, "detail": "ok"},
            lambda: {"name": "s2", "status": "fail", "elapsed_ms": 8, "detail": "boom"},
        ]
        buf = io.StringIO()
        with patch.object(rc, "run_all_checks", return_value=rc.run_all_checks(steps=failing_steps)), \
                redirect_stdout(buf):
            code = rc.main(["--json"])
        self.assertEqual(code, 1)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["failed_steps"], ["s2"])

    def test_cores_missing_behavior_optional_vs_required(self):
        with patch.object(rc.shutil, "which", return_value=None):
            opt = rc.check_official_cores(require_cores=False)
            req = rc.check_official_cores(require_cores=True)
        self.assertEqual(opt["status"], "skipped")
        self.assertEqual(req["status"], "fail")
        self.assertIn("mihomo", req["detail"])

    def test_hygiene_detects_stray_png_in_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "stray.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            res = rc.check_hygiene(root)
            self.assertEqual(res["status"], "fail")
            self.assertIn("stray_png:stray.png", res["issues"])


if __name__ == "__main__":
    unittest.main()
