"""Terminal enrollment wizard: prompts, fingerprint confirm, password never persisted."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import app
import enroll


FP = "SHA256:" + "A" * 43


def run_wizard(inputs, password="secretpw", manage=None):
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as root, patch.object(app, "DATA", Path(root)), \
         patch("builtins.input", side_effect=inputs), \
         patch("enroll.getpass.getpass", return_value=password), \
         patch.object(app, "scan_host_fingerprint", return_value={"fingerprint": FP}), \
         patch.object(app, "auto_locate_key", return_value=None), \
         patch.object(app, "enrollment_sites", return_value={"role": "add"}), \
         patch.object(app, "manage_hosts", side_effect=manage) as mh, \
         contextlib.redirect_stdout(out):
        code = enroll.enroll()
    return code, out.getvalue(), mh


class EnrollWizardTests(unittest.TestCase):
    def test_password_enrollment_registers_and_never_prints_password(self):
        # address, confirm info, default mode(password), trust y, deploy n
        manage = lambda body: {"hosts": [{"id": "new", "name": "新机", "host": body["host"]["host"]}]}
        code, out, mh = run_wizard(["203.0.113.4", "y", "", "y", "n"], manage=manage)
        self.assertEqual(code, 0)
        mh.assert_called_once()
        candidate = mh.call_args.args[0]["host"]
        self.assertEqual(candidate["password"], "secretpw")
        self.assertEqual(candidate["host_key_fingerprint"], FP)
        self.assertTrue(candidate["trust_on_first_use"])
        self.assertNotIn("secretpw", out)  # password never echoed
        self.assertIn("接入成功", out)

    def test_fingerprint_rejection_aborts_before_sending_password(self):
        code, out, mh = run_wizard(["203.0.113.4", "y", "", "n"])
        self.assertEqual(code, 1)
        mh.assert_not_called()  # no enrollment, no password sent
        self.assertIn("未确认指纹", out)
        self.assertNotIn("secretpw", out)

    def test_password_unavailable_guides_to_key_path(self):
        def raise_unavailable(body):
            raise app.SSHPasswordUnavailable("目标 SSH 未提供密码登录")
        code, out, mh = run_wizard(["203.0.113.4", "y", "", "y"], manage=raise_unavailable)
        self.assertEqual(code, 1)
        self.assertIn("公钥", out)
        self.assertNotIn("secretpw", out)


class EnrollmentKeyOwnershipTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.endpoint = "192.0.2.10"
        self.keys = self.root / "keys"
        self.keys.mkdir()
        self.key = self.keys / app.key_name_for(self.endpoint)
        self.pub = self.key.with_suffix(".pub")
        self.key.write_text("existing")
        self.pub.write_text("ssh-ed25519 existing")
        self.original = dict(id="old", name="old", host=self.endpoint, port=22, user="root", identity=str(self.key))
        self.pending = self.root / ("enrollment-" + self.key.name + ".json")
        self.new = dict(name="new", host=self.endpoint, port=2222, password="fixture")
        for item in (patch.object(app, "DATA", self.root),
                     patch.dict(app.os.environ, VPS_CONTROL_ORIGIN=""),
                     patch.object(app, "verify_host_fingerprint"),
                     patch.object(app, "ssh_run", return_value={}),
                     patch.object(app.subprocess, "run", side_effect=self.execute)):
            item.start()
            self.addCleanup(item.stop)

    def execute(self, args, **kwargs):
        if args[0] == "ssh-keygen":
            identity = Path(args[args.index("-f") + 1])
            self.assertFalse(identity.exists())
            identity.write_text("new")
            identity.with_suffix(".pub").write_text("ssh-ed25519 new")
        else:
            self.assertEqual(args[0], "ssh")
        return Mock(returncode=0)

    def test_password_denied_on_other_port_preserves_existing_key(self):
        app.save_hosts({"hosts": [self.original]})
        denied = Mock(returncode=255, stderr="root@fixture: Permission denied (password).")
        app.subprocess.run.side_effect = lambda args, **kw: denied if args[0] == "ssh" else self.execute(args)
        with self.assertRaisesRegex(ValueError, "拒绝了密码"):
            app.manage_hosts({"host": self.new})
        self.assertEqual(self.key.read_text(), "existing")
        self.assertEqual(self.pub.read_text(), "ssh-ed25519 existing")
        self.assertEqual(set(self.keys.iterdir()), {self.key, self.pub})
        self.assertFalse(self.pending.exists())

    def test_failed_probe_revokes_only_new_key_after_normalized_address_collision(self):
        app.save_hosts({"hosts": [dict(self.original, host="a-b.example", identity=str(self.keys / "key-a-b-example"))]})
        identity = self.key.rename(self.keys / "key-a-b-example")
        self.pub.rename(identity.with_suffix(".pub"))
        app.ssh_run.side_effect = RuntimeError("offline")
        with patch.object(app, "revoke_managed_key") as revoke, self.assertRaisesRegex(RuntimeError, "已撤销"):
            app.manage_hosts({"host": dict(self.new, host="a.b.example")})
        revoke.assert_called_once()
        self.assertNotEqual(revoke.call_args.args[1], identity)
        self.assertEqual(identity.read_text(), "existing")
        self.assertEqual(set(self.keys.iterdir()), {identity, identity.with_suffix(".pub")})

    def test_pending_journal_reserves_name_even_without_key_pair(self):
        app.atomic_write_json(self.pending, {"host": self.original, "state": "authorization_unknown"})
        previous = self.pending.read_bytes()
        with self.assertRaisesRegex(ValueError, "待确认"):
            app.manage_hosts({"host": dict(self.new, identity=str(self.key))})
        self.key.unlink()
        self.pub.unlink()
        result = app.manage_hosts({"host": self.new})
        self.assertNotEqual(result["hosts"][0]["identity"], str(self.key))
        self.assertEqual(self.pending.read_bytes(), previous)

    def test_explicit_key_generation_reuses_unassigned_preprovisioned_pair(self):
        pair = app.generate_host_key(self.endpoint)
        self.assertTrue(pair["reused"])
        self.assertEqual(pair["identity"], str(self.key))
        result = app.manage_hosts({"host": self.new})
        self.assertNotEqual(result["hosts"][0]["identity"], str(self.key))
        self.assertEqual(self.key.read_text(), "existing")

    def test_missing_relocated_key_cannot_be_replaced_by_an_unrelated_enrollment(self):
        stale = self.root / "old/vps-control/.local/keys" / self.key.name
        self.key.unlink()
        self.pub.unlink()
        app.save_hosts({"hosts": [dict(self.original, identity=str(stale))]})
        result = app.manage_hosts({"host": self.new})
        self.assertNotEqual(result["hosts"][1]["identity"], str(self.key))
        self.assertEqual(app.host_by_id("old")["identity"], str(stale))

    def test_failed_journal_write_removes_only_the_new_pair_before_password_login(self):
        with patch("runtime_env.atomic_write_json", side_effect=OSError("disk full")), self.assertRaises(OSError):
            app.manage_hosts({"host": self.new})
        self.assertEqual(set(self.keys.iterdir()), {self.key, self.pub})
        self.assertEqual([call.args[0][0] for call in app.subprocess.run.call_args_list], ["ssh-keygen"])

    def test_incomplete_or_linked_pair_is_never_overwritten(self):
        self.pub.unlink()
        with self.assertRaisesRegex(ValueError, "不完整"):
            app.generate_host_key(self.endpoint)
        self.pub.symlink_to(self.key)
        with self.assertRaisesRegex(ValueError, "路径异常"):
            app.generate_host_key(self.endpoint)
        app.subprocess.run.assert_not_called()

    def test_relocation_is_read_only_until_an_explicit_save(self):
        stale = self.root / "old/vps-control/.local/keys" / self.key.name
        app.save_hosts({"hosts": [dict(self.original, identity=str(stale))]})
        with patch.object(app, "save_hosts") as save:
            self.assertEqual(app.host_by_id("old")["identity"], str(self.key))
            save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
