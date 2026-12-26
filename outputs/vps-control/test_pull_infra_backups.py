"""Offline end-to-end encrypted unit tests for /opt/infra/backups/ pull and restore verification."""
import ast
import datetime as dt
import hashlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

BACKUP_DIR = Path(__file__).resolve().parents[1] / "vps-backup"
if str(BACKUP_DIR) not in sys.path:
    sys.path.insert(0, str(BACKUP_DIR))

import pull_infra_backups as pib

FAKE_HOST = {
    "id": "primary-vps",
    "host": "198.51.100.10",
    "port": 22,
    "user": "root",
    "identity": "/tmp/fake-key",
    "host_key_alias": "vps-ed25519-primary",
}


def _make_valid_sqlite_bytes(tmp_dir: Path) -> bytes:
    db_path = tmp_dir / "source-vw.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE ciphers (id TEXT PRIMARY KEY, name TEXT)")
        conn.execute("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT)")
        conn.execute("INSERT INTO users VALUES ('u1', 'owner@example.test')")
        conn.commit()
    finally:
        conn.close()
    raw = db_path.read_bytes()
    db_path.unlink()
    return raw


def _encrypt_tar_bytes(tar_gz_bytes: bytes, passphrase: str, out_path: Path) -> str:
    env = dict(os.environ, TEST_PASS=passphrase)
    res = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000",
         "-salt", "-pass", "env:TEST_PASS", "-out", str(out_path)],
        input=tar_gz_bytes,
        capture_output=True,
        env=env,
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", "replace"))
    return pib.sha256_file(out_path)


def _build_tar_gz(files: dict[str, bytes], *, symlink_entry: tuple[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(content))
        if symlink_entry is not None:
            sym = tarfile.TarInfo(symlink_entry[0])
            sym.type = tarfile.SYMTYPE
            sym.linkname = symlink_entry[1]
            tf.addfile(sym)
    return buf.getvalue()


class TestPullInfraBackups(unittest.TestCase):
    def test_embedded_remote_scripts_parse_cleanly(self):
        ast.parse(pib.REMOTE_LIST_SCRIPT, filename="REMOTE_LIST_SCRIPT")
        ast.parse(pib.REMOTE_CAT_SCRIPT, filename="REMOTE_CAT_SCRIPT")

    def _make_remote_callbacks(self, remote_dir: Path, *, tamper_name: str | None = None):
        def lister(host, known_hosts, rdir, max_bytes):
            items = []
            for p in sorted(remote_dir.iterdir()):
                if pib.BACKUP_NAME_RE.fullmatch(p.name):
                    items.append({
                        "name": p.name,
                        "size": p.stat().st_size,
                        "mtime": int(p.stat().st_mtime),
                        "sha256": pib.sha256_file(p),
                    })
            return items

        def downloader(host, known_hosts, rdir, filename, dest_part: Path, max_bytes):
            data = (remote_dir / filename).read_bytes()
            if filename == tamper_name:
                data = data[:-1] + bytes([data[-1] ^ 0xFF])
            dest_part.write_bytes(data)
            os.chmod(dest_part, 0o600)
            return hashlib.sha256(data).hexdigest()

        return lister, downloader

    def test_end_to_end_pull_verify_incremental_skip_and_retention_pruning(self):
        secret = "unit-test-super-secret-passphrase"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_dir = root / "remote"
            dest_dir = root / "local"
            remote_dir.mkdir()
            pass_file = root / "pass.txt"
            pass_file.write_text(secret + "\n", encoding="utf-8")
            os.chmod(pass_file, 0o600)

            db_bytes = _make_valid_sqlite_bytes(root)
            tar_bytes = _build_tar_gz({
                "opt/infra/docker-compose.yml": b"services:\n  vaultwarden:\n",
                "opt/infra/vaultwarden/data/db.sqlite3": db_bytes,
            })

            names = [
                "infra-20261218-041500.tar.gz.enc",
                "infra-20261219-041500.tar.gz.enc",
                "infra-20261220-041500.tar.gz.enc",
            ]
            for n in names:
                _encrypt_tar_bytes(tar_bytes, secret, remote_dir / n)

            lister, downloader = self._make_remote_callbacks(remote_dir)
            pass_src, warns = pib.resolve_passphrase_source(passphrase_file=pass_file)
            self.assertEqual(warns, [])

            now_utc = dt.datetime(2026, 12, 20, 10, 0, 0, tzinfo=dt.timezone.utc).timestamp()
            res = pib.pull_and_verify_infra_backups(
                FAKE_HOST,
                dest_dir,
                pass_src,
                keep=2,
                max_age_hours=36,
                now_utc=now_utc,
                list_remote_fn=lister,
                download_remote_fn=downloader,
            )
            self.assertTrue(res["ok"])
            # P1-3: Only the latest `keep=2` window is pulled; oldest remote file is skipped without downloading.
            self.assertEqual(len(res["pulled_verified"]), 2)
            self.assertEqual(res["skipped_outside_keep_window"], ["infra-20261218-041500.tar.gz.enc"])
            self.assertFalse((dest_dir / "infra-20261218-041500.tar.gz.enc").exists())
            self.assertTrue((dest_dir / "infra-20261220-041500.tar.gz.enc").is_file())
            self.assertEqual(stat.S_IMODE((dest_dir / "infra-20261220-041500.tar.gz.enc").stat().st_mode), 0o600)
            self.assertFalse(res["stale_backup"])
            self.assertNotIn(secret, json.dumps(res))
            db_info = res["pulled_verified"][-1]["databases"]["opt/infra/vaultwarden/data/db.sqlite3"]
            self.assertEqual(db_info["integrity_check"], "ok")
            self.assertEqual(db_info["table_count"], 2)

            # Seed an older local archive to verify retention pruning deletes excess after latest verification
            stale_local = dest_dir / "infra-20261217-041500.tar.gz.enc"
            stale_local.write_bytes(b"old-local")
            (dest_dir / (stale_local.name + ".sha256")).write_text("0" * 64 + f"  {stale_local.name}\n")

            # Second run skips already synced archives without re-downloading, verifies latest, and prunes stale_local
            dl_calls = []

            def counting_downloader(*a, **k):
                dl_calls.append(a[3])
                return downloader(*a, **k)

            res2 = pib.pull_and_verify_infra_backups(
                FAKE_HOST,
                dest_dir,
                pass_src,
                keep=2,
                max_age_hours=36,
                now_utc=now_utc,
                list_remote_fn=lister,
                download_remote_fn=counting_downloader,
            )
            self.assertTrue(res2["ok"])
            self.assertEqual(dl_calls, [])
            self.assertEqual(res2["skipped_outside_keep_window"], ["infra-20261218-041500.tar.gz.enc"])
            self.assertEqual(res2["skipped_existing"], names[1:])
            self.assertEqual(res2["pruned"], ["infra-20261217-041500.tar.gz.enc"])
            self.assertFalse(stale_local.exists())
            self.assertEqual(len(res2["existing_verified"]), 1)

    def test_sha256_tamper_wrong_passphrase_and_corrupt_sqlite_never_prune_old_backups(self):
        secret = "correct-passphrase-123"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_dir = root / "remote"
            dest_dir = root / "local"
            remote_dir.mkdir()
            dest_dir.mkdir()

            # Pre-seed two existing local backups that MUST NOT be deleted on failure
            old_names = ["infra-20261217-041500.tar.gz.enc", "infra-20261218-041500.tar.gz.enc"]
            for old in old_names:
                (dest_dir / old).write_bytes(b"existing-archive")
                (dest_dir / (old + ".sha256")).write_text(f"{hashlib.sha256(b'existing-archive').hexdigest()}  {old}\n")

            db_bytes = _make_valid_sqlite_bytes(root)
            good_tar = _build_tar_gz({"opt/infra/vaultwarden/data/db.sqlite3": db_bytes})
            new_name = "infra-20261220-041500.tar.gz.enc"
            _encrypt_tar_bytes(good_tar, secret, remote_dir / new_name)

            # Case 1: SHA-256 tamper during transfer
            lister, tampered_dl = self._make_remote_callbacks(remote_dir, tamper_name=new_name)
            res_tamper = pib.pull_and_verify_infra_backups(
                FAKE_HOST, dest_dir, {"kind": "env", "value": secret},
                keep=1, list_remote_fn=lister, download_remote_fn=tampered_dl,
            )
            self.assertFalse(res_tamper["ok"])
            self.assertEqual(res_tamper["pruned"], [])
            self.assertFalse((dest_dir / new_name).exists())
            self.assertTrue(all((dest_dir / old).exists() for old in old_names))

            # Case 2: Wrong passphrase
            _, good_dl = self._make_remote_callbacks(remote_dir)
            res_badpass = pib.pull_and_verify_infra_backups(
                FAKE_HOST, dest_dir, {"kind": "env", "value": "wrong-passphrase"},
                keep=1, list_remote_fn=lister, download_remote_fn=good_dl,
            )
            self.assertFalse(res_badpass["ok"])
            self.assertEqual(res_badpass["pruned"], [])
            self.assertNotIn("wrong-passphrase", json.dumps(res_badpass))
            self.assertTrue(all((dest_dir / old).exists() for old in old_names))

            # Case 3: Corrupt SQLite payload inside valid encrypted tar
            bad_db_tar = _build_tar_gz({"opt/infra/vaultwarden/data/db.sqlite3": b"SQLite format 3\x00" + b"\xFF" * 4096})
            _encrypt_tar_bytes(bad_db_tar, secret, remote_dir / new_name)
            res_corrupt = pib.pull_and_verify_infra_backups(
                FAKE_HOST, dest_dir, {"kind": "env", "value": secret},
                keep=1, list_remote_fn=lister, download_remote_fn=good_dl,
            )
            self.assertFalse(res_corrupt["ok"])
            self.assertEqual(res_corrupt["pruned"], [])
            self.assertFalse((dest_dir / new_name).exists())
            self.assertTrue(all((dest_dir / old).exists() for old in old_names))

    def test_tar_path_traversal_and_symlink_blocked(self):
        secret = "tar-safety-secret"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_bytes = _make_valid_sqlite_bytes(root)

            # Path traversal
            evil_tar = _build_tar_gz({
                "../escape.txt": b"boom",
                "opt/infra/vaultwarden/data/db.sqlite3": db_bytes,
            })
            evil_enc = root / "evil.enc"
            _encrypt_tar_bytes(evil_tar, secret, evil_enc)
            with self.assertRaises(ValueError):
                pib.verify_encrypted_infra_archive(evil_enc, {"kind": "env", "value": secret})

            # Symlink member
            sym_tar = _build_tar_gz(
                {"opt/infra/vaultwarden/data/db.sqlite3": db_bytes},
                symlink_entry=("opt/infra/link", "/etc/passwd"),
            )
            sym_enc = root / "sym.enc"
            _encrypt_tar_bytes(sym_tar, secret, sym_enc)
            with self.assertRaises(ValueError):
                pib.verify_encrypted_infra_archive(sym_enc, {"kind": "env", "value": secret})

    def test_stale_backup_warning_dry_run_and_passphrase_permissions(self):
        secret = "stale-check-secret"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_dir = root / "remote"
            dest_dir = root / "local"
            remote_dir.mkdir()
            pass_file = root / "open-pass.txt"
            pass_file.write_text(secret + "\n", encoding="utf-8")
            os.chmod(pass_file, 0o644)
            pass_src, warns = pib.resolve_passphrase_source(passphrase_file=pass_file)
            self.assertTrue(any(w.startswith("passphrase_file_permissions_too_open") for w in warns))

            db_bytes = _make_valid_sqlite_bytes(root)
            tar_bytes = _build_tar_gz({"opt/infra/vaultwarden/data/db.sqlite3": db_bytes})
            old_name = "infra-20261215-041500.tar.gz.enc"
            _encrypt_tar_bytes(tar_bytes, secret, remote_dir / old_name)
            lister, downloader = self._make_remote_callbacks(remote_dir)

            # Dry run makes no local writes
            dry = pib.pull_and_verify_infra_backups(
                FAKE_HOST, dest_dir, None, dry_run=True,
                list_remote_fn=lister, download_remote_fn=lambda *a, **k: self.fail("dry-run 不得下载"),
            )
            self.assertTrue(dry["ok"])
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["planned_pull"], [old_name])
            self.assertFalse(dest_dir.exists())

            # Real pull succeeds decrypting but flags stale_backup when age > 36h
            now_utc = dt.datetime(2026, 12, 20, 10, 0, 0, tzinfo=dt.timezone.utc).timestamp()
            res = pib.pull_and_verify_infra_backups(
                FAKE_HOST, dest_dir, pass_src, keep=2, max_age_hours=36,
                now_utc=now_utc, list_remote_fn=lister, download_remote_fn=downloader,
                pass_warnings=warns,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["stale_backup"])
            self.assertGreater(res["latest_age_hours"], 100.0)

    def test_missing_sqlite_and_invalid_keep_rejected(self):
        secret = "missing-db-secret"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            no_db_tar = _build_tar_gz({"opt/infra/docker-compose.yml": b"services: {}\n"})
            no_db_enc = root / "nodb.enc"
            _encrypt_tar_bytes(no_db_tar, secret, no_db_enc)
            with self.assertRaises(ValueError):
                pib.verify_encrypted_infra_archive(no_db_enc, {"kind": "env", "value": secret})

            with self.assertRaises(ValueError):
                pib.pull_and_verify_infra_backups(
                    FAKE_HOST,
                    root / "local",
                    {"kind": "env", "value": secret},
                    keep=0,
                    list_remote_fn=lambda *a: [],
                )

    def test_p0_1_remote_dir_validation_and_ssh_argument_quoting(self):
        from unittest.mock import patch

        for bad_dir in ("relative/dir", "/opt/infra/../etc", "/opt/infra/backups\n;id", "/opt/infra/a\x00b"):
            with self.assertRaises(ValueError):
                pib.validate_remote_dir(bad_dir)

        captured = []

        def fake_run(cmd, **kwargs):
            captured.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, '{"remote_dir": "/opt/infra/my backups;id", "files": []}', "")

        with patch.object(pib.subprocess, "run", side_effect=fake_run):
            files = pib._default_list_remote(FAKE_HOST, Path("/tmp/kh"), "/opt/infra/my backups;id", 1024)
        self.assertEqual(files, [])
        self.assertIn("'/opt/infra/my backups;id'", captured[0])

        with self.assertRaises(ValueError):
            pib._default_download_remote(FAKE_HOST, Path("/tmp/kh"), "/opt/infra/backups", "evil;id.enc", Path("/tmp/p"), 1024)

    def test_p1_3_openssl_decrypt_enforces_nonblocking_wall_clock_timeout(self):
        import time
        from unittest.mock import patch

        real_popen = subprocess.Popen

        def hanging_popen(cmd, **kwargs):
            return real_popen([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            dummy = Path(tmp) / "dummy.enc"
            dummy.write_bytes(b"Salted__12345678")
            started = time.monotonic()
            with patch.object(pib.subprocess, "Popen", side_effect=hanging_popen):
                with self.assertRaises(TimeoutError):
                    pib.decrypt_stream_to_bytes(dummy, {"kind": "env", "value": "secret"}, timeout=0.35)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 2.0)

    def test_timestamp_tz_parsing_validation_and_rpo_reporting(self):
        self.assertEqual(pib.resolve_timestamp_tz("utc")[0], "UTC")
        self.assertEqual(pib.resolve_timestamp_tz("cst")[0], "UTC+08:00")
        self.assertEqual(pib.resolve_timestamp_tz("Asia/Shanghai")[0], "UTC+08:00")
        self.assertEqual(pib.resolve_timestamp_tz("+08:00")[0], "UTC+08:00")
        self.assertEqual(pib.resolve_timestamp_tz("-05:00")[0], "UTC-05:00")
        for bad_tz in ("", "Mars/Olympus", "+25:00", "+08:60", "utc;id"):
            with self.assertRaises(ValueError):
                pib.resolve_timestamp_tz(bad_tz)

        # Filename 2026-12-20 12:15:00 interpreted as CST (+08:00) == 2026-12-20 04:15:00 UTC
        ts_utc = pib.parse_backup_timestamp("infra-20261220-121500.tar.gz.enc", "utc")
        ts_cst = pib.parse_backup_timestamp("infra-20261220-121500.tar.gz.enc", "cst")
        self.assertAlmostEqual(ts_utc - ts_cst, 8 * 3600.0, places=2)

        secret = "tz-test-secret"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote_dir = root / "remote"
            dest_dir = root / "local"
            remote_dir.mkdir()
            db_bytes = _make_valid_sqlite_bytes(root)
            tar_bytes = _build_tar_gz({"opt/infra/vaultwarden/data/db.sqlite3": db_bytes})
            _encrypt_tar_bytes(tar_bytes, secret, remote_dir / "infra-20261220-120000.tar.gz.enc")
            lister, downloader = self._make_remote_callbacks(remote_dir)
            # Now is 2026-12-20 06:00:00 UTC == 14:00:00 CST -> age is 2.0h in CST
            now_utc = dt.datetime(2026, 12, 20, 6, 0, 0, tzinfo=dt.timezone.utc).timestamp()
            res = pib.pull_and_verify_infra_backups(
                FAKE_HOST,
                dest_dir,
                {"kind": "env", "value": secret},
                timestamp_tz="cst",
                now_utc=now_utc,
                list_remote_fn=lister,
                download_remote_fn=downloader,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["timestamp_tz"], "UTC+08:00")
            self.assertAlmostEqual(res["latest_age_hours"], 2.0, places=2)


if __name__ == "__main__":
    unittest.main()
