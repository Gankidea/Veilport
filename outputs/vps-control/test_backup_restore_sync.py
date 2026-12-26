"""End-to-end node backup/restore & migration manifest sync guard tests."""
import copy
import io
import json
import os
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

CONTROL_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CONTROL_DIR.parents[1]
BACKUP_DIR = PROJECT_ROOT / "outputs" / "vps-backup"
INFRA_DIR = PROJECT_ROOT / "outputs" / "vps-infra"
WORK_DIR = PROJECT_ROOT / "work"
for p in (CONTROL_DIR, BACKUP_DIR, INFRA_DIR, WORK_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import app
import backup_offsite
import hosted
import rehearse_restore
import release_manifest
import remote
import restore_service
import update_panel


class DisasterArchivePathTests(unittest.TestCase):
    def test_rejects_unsafe_members_before_parsing(self):
        for name, kind in (("../escape", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                           ("safe/link", tarfile.SYMTYPE), ("safe/hard", tarfile.LNKTYPE),
                           ("safe/../escape", tarfile.REGTYPE)):
            with self.subTest(name=name, kind=kind):
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                    item = tarfile.TarInfo(name); item.type = kind
                    if kind == tarfile.REGTYPE: item.size = 1
                    archive.addfile(item, io.BytesIO(b"x") if item.isfile() else None)
                with self.assertRaisesRegex(ValueError, "不安全"):
                    backup_offsite.verify_archive(buf.getvalue())

    def test_certificate_regular_members_and_limits(self):
        from disaster_archive import validate_archive_members, MAX_MEMBER_BYTES
        cert = tarfile.TarInfo("etc/letsencrypt/live/example.test/fullchain.pem")
        cert.size = 32
        archive_cert = tarfile.TarInfo("etc/letsencrypt/archive/example.test/fullchain1.pem")
        archive_cert.size = 32
        list(validate_archive_members([cert, archive_cert]))
        cert.type = tarfile.SYMTYPE
        cert.linkname = "../../archive/example.test/fullchain1.pem"
        with self.assertRaisesRegex(ValueError, "不安全"):
            list(validate_archive_members([cert, archive_cert]))
        big = tarfile.TarInfo("safe/big"); big.size = MAX_MEMBER_BYTES + 1
        with self.assertRaisesRegex(ValueError, "超过限制"):
            list(validate_archive_members([big]))

    def test_decompression_counts_all_bytes_and_stops_at_limit(self):
        import gzip
        from disaster_archive import bounded_decompress
        raw = b"metadata" + b"x" * 93
        self.assertEqual(bounded_decompress(io.BytesIO(gzip.compress(raw)), 101), raw)
        with self.assertRaisesRegex(ValueError, "超过限制"):
            bounded_decompress(io.BytesIO(gzip.compress(raw)), 100)
        class CountingStream(io.BytesIO):
            consumed = 0
            def read(self, size=-1):
                data = super().read(size); self.consumed += len(data); return data
        stream = CountingStream(b"a" * 10000)
        with patch("disaster_archive.gzip.GzipFile", return_value=stream):
            with self.assertRaisesRegex(ValueError, "超过限制"):
                bounded_decompress(io.BytesIO(), 100)
        self.assertEqual(stream.consumed, 101)

    def test_member_limit_stops_before_remaining_members(self):
        from disaster_archive import validate_archive_members
        visited = []
        def members():
            for i in range(5):
                visited.append(i)
                yield tarfile.TarInfo("safe/" + str(i))
        with patch("disaster_archive.MAX_ARCHIVE_MEMBERS", 2):
            with self.assertRaisesRegex(ValueError, "超过限制"):
                list(validate_archive_members(members()))
        self.assertEqual(visited, [0, 1, 2])

    def test_preview_exposes_only_allowlisted_fields(self):
        from disaster_archive import sanitized_preview
        report = {"ok": True, "disaster_bundle": True, "member_count": 2,
                  "captured_at_utc": "2026-01-01T00:00:00Z", "secret": "synthetic-secret",
                  "members": [{"name": "secret-path"}], "services": {"token": "secret"}}
        self.assertEqual(sanitized_preview(report), {"verified": True, "member_count": 2,
                                                      "captured_at_utc": "2026-01-01T00:00:00Z"})
        for key in ("ok", "disaster_bundle"):
            with self.assertRaises(ValueError):
                sanitized_preview(dict(report, **{key: False}))

    def test_stream_authentication_limits_and_integrity(self):
        import hashlib
        import hmac
        from disaster_archive import authenticate_stream, DISASTER_HEADER
        password, salt, ciphertext = b"synthetic-password", b"s" * 16, b"c" * 200000
        key = hashlib.pbkdf2_hmac("sha256", password, DISASTER_HEADER + salt, 600_000)
        tag = hmac.digest(key, ciphertext, "sha256")
        archive = DISASTER_HEADER + salt + tag + ciphertext
        source = io.BytesIO(archive)
        self.assertEqual(authenticate_stream(source, password, max_bytes=len(ciphertext)), len(ciphertext))
        self.assertEqual(source.read(1), b"c")
        for body, secret, limit in ((archive, b"wrong", len(ciphertext)),
                                    (archive[:-1] + b"x", password, len(ciphertext)),
                                    (archive, password, len(ciphertext) - 1)):
            with self.assertRaises(ValueError):
                authenticate_stream(io.BytesIO(body), secret, max_bytes=limit)

    def test_authenticated_stream_decrypts_cli_ciphertext_and_snapshots_input(self):
        from disaster_archive import authenticated_decryption
        plain = (b"synthetic backup payload\n" * 5000) + b"end"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp); passfile = folder / "passphrase"; cipher = folder / "ciphertext"
            passfile.write_bytes(b"synthetic-secret\n")
            backup_offsite.encrypt_bytes(plain, passfile, cipher, authenticated=True)
            raw = cipher.read_bytes()
            source = io.BytesIO(raw)
            with authenticated_decryption(source, b"synthetic-secret") as result:
                source.seek(0); source.write(b"changed")
                actual = bytearray()
                while block := result.read(8192): actual.extend(block)
            self.assertEqual(actual, plain)
            with self.assertRaisesRegex(ValueError, "未完整读取"):
                with authenticated_decryption(io.BytesIO(raw), b"synthetic-secret") as unread:
                    pass
            with self.assertRaises(ValueError):
                with authenticated_decryption(io.BytesIO(raw), b"synthetic-secret") as partial:
                    partial.read(1)
            for payload, password in ((raw, b"incorrect"), (raw[:-1] + bytes([raw[-1] ^ 1]), b"synthetic-secret")):
                yielded = False
                with self.assertRaises(ValueError):
                    with authenticated_decryption(io.BytesIO(payload), password): yielded = True
                self.assertFalse(yielded)

    def test_limited_reader_stops_on_actual_decompressed_bytes(self):
        import gzip
        from disaster_archive import LimitedReader
        payload = b"a" * 1000
        source = LimitedReader(gzip.GzipFile(fileobj=io.BytesIO(gzip.compress(payload))), limit=100)
        self.assertEqual(source.read(80), b"a" * 80)
        self.assertEqual(source.read(20), b"a" * 20)
        with self.assertRaisesRegex(ValueError, "超过限制"):
            source.read(1)
        exact = LimitedReader(gzip.GzipFile(fileobj=io.BytesIO(gzip.compress(payload))), limit=1000)
        self.assertEqual(exact.read(), payload)
        self.assertEqual(exact.read(1), b"")

    def test_disaster_nginx_location_is_exact_and_scoped(self):
        template = (BACKUP_DIR / "bootstrap_service.py").read_text()
        rendered = template.replace("example.com", "example.test")
        self.assertEqual(rendered.count("client_max_body_size 512k;"), 1)
        for path in ("/panel/api/disaster/verify", "/panel/api/disaster/restore"):
            location = rendered.split(f"location = {path} {{", 1)[1].split("}", 1)[0]
            for required in (
                "client_max_body_size 100m;",
                "proxy_request_buffering off;",
                "proxy_buffering off;",
                "proxy_read_timeout 620s;",
                "proxy_set_header Host example.test;",
                "proxy_set_header X-Forwarded-Proto https;",
                "proxy_set_header X-Real-IP $remote_addr;",
            ):
                self.assertIn(required, location)
        self.assertEqual(rendered.count("client_max_body_size 100m;"), 2)
        export_loc = rendered.split("location = /panel/api/disaster/export {", 1)[1].split("}", 1)[0]
        for required in (
            "proxy_buffering off;",
            "proxy_read_timeout 620s;",
            "limit_req zone=vps_login burst=4 nodelay;",
            "proxy_set_header Host example.test;",
            "proxy_set_header X-Forwarded-Proto https;",
            "proxy_set_header X-Real-IP $remote_addr;",
        ):
            self.assertIn(required, export_loc)
        self.assertNotIn("client_max_body_size 100m;", export_loc)
        self.assertNotIn("/panel/api/disaster/restore-capability", rendered)
        self.assertNotIn("/panel/api/disaster/restore-cancel", rendered)
        for other in ("location = /panel/api/login {", "location /sub/ {", "location / {"):
            block = rendered.split(other, 1)[1].split("}", 1)[0]
            self.assertNotIn("client_max_body_size 100m;", block)

    def test_sqlite_snapshot_is_consistent_and_size_limited(self):
        import sqlite3
        from disaster_archive import snapshot_sqlite
        src = sqlite3.connect(":memory:")
        try:
            src.execute("CREATE TABLE sample (value TEXT)")
            src.execute("INSERT INTO sample VALUES (?)", ("synthetic",)); src.commit()
            snapshot = snapshot_sqlite(src)
            dst = sqlite3.connect(":memory:")
            try:
                dst.deserialize(snapshot)
                self.assertEqual(dst.execute("SELECT value FROM sample").fetchall(), [("synthetic",)])
                self.assertEqual(dst.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            finally: dst.close()
            with self.assertRaisesRegex(ValueError, "超过大小限制"):
                snapshot_sqlite(src, max_bytes=1)
        finally: src.close()

    def test_archive_internal_writer_streams_to_nonseekable_sink(self):
        import random
        import disaster_archive as d
        class Source:
            def __init__(self): self.left = 2 * 1024 * 1024; self.rng = random.Random(7); self.digest = d.hashlib.sha256(); self.max_read = 0
            def read(self, count):
                self.max_read = max(self.max_read, count)
                if count < 0 or count > 65536: raise AssertionError("unbounded read")
                data = self.rng.randbytes(min(count, self.left)); self.left -= len(data); self.digest.update(data); return data
            def close(self): pass
        class Sink:
            def __init__(self, source, fail=False): self.source=source; self.data=bytearray(); self.max_write=0; self.early=False; self.fail=fail
            def write(self, data):
                if self.fail: raise OSError("synthetic output failure")
                self.max_write=max(self.max_write,len(data)); self.early |= self.source.left > 0; self.data.extend(data); return len(data)
        source=Source(); sink=Sink(source)
        d._write_disaster_archive(sink, {"opt/vps-control/sample": lambda: (source, source.left)}, {}, "x86_64")
        self.assertTrue(sink.early); self.assertLessEqual(source.max_read, 65536); self.assertLessEqual(sink.max_write, 65536)
        with tarfile.open(fileobj=io.BytesIO(sink.data), mode="r:gz") as archive:
            data=archive.extractfile("opt/vps-control/sample").read()
            manifest=json.load(archive.extractfile("meta/disaster.json"))
        self.assertEqual(d.hashlib.sha256(data).hexdigest(), source.digest.hexdigest())
        self.assertEqual(manifest["sha256"]["opt/vps-control/sample"], source.digest.hexdigest())
        failing=Source()
        with self.assertRaisesRegex(OSError, "synthetic output failure"):
            d._write_disaster_archive(Sink(failing, True), {"opt/vps-control/sample": lambda: (failing, failing.left)}, {}, "x86_64")

    def test_rooted_file_open_rejects_escape_and_symlinks(self):
        from disaster_archive import open_rooted_file
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "safe").mkdir(); (root / "safe" / "fixture").write_bytes(b"synthetic")
            (root / "safe" / "link").symlink_to("/etc/passwd")
            (root / "outside").symlink_to("/etc")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                stream, size = open_rooted_file(fd, "safe/fixture")
                with stream: self.assertEqual(stream.read(), b"synthetic")
                self.assertEqual(size, 9)
                for path in ("../escape", "/absolute", "safe/link", "outside/passwd"):
                    with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                        open_rooted_file(fd, path)
            finally: os.close(fd)

    def test_fixed_collector_required_files_and_shared_cli_list(self):
        import disaster_archive as d
        self.assertIs(backup_offsite.REMOTE_FILES, d.REMOTE_FILES)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in d.REQUIRED_BACKUP_MEMBERS:
                path = root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b"synthetic")
            # Remembered-device sessions.json must NEVER be collected into full-site disaster backups
            sessions_path = root / "var/lib/vps-web/sessions.json"
            sessions_path.parent.mkdir(parents=True, exist_ok=True)
            sessions_path.write_text('{"schema":1,"sessions":[]}', encoding="utf-8")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                sources = d.collect_fixed_sources(fd)
                self.assertNotIn("var/lib/vps-web/sessions.json", sources)
                self.assertNotIn("/var/lib/vps-web/sessions.json", d.REMOTE_FILES)
                self.assertNotIn("var/lib/vps-web/sessions.json", restore_service.OPTIONAL_WEB_DATA_FILES)
                stream, size = sources["etc/vps-control/state.json"]()
                with stream: self.assertEqual(stream.read(), b"synthetic")
                self.assertEqual(size, 9)
                (root / "etc/vps-control/state.json").unlink()
                with self.assertRaisesRegex(ValueError, "缺少必需"):
                    d.collect_fixed_sources(fd)
            finally: os.close(fd)

    def test_collect_runtime_and_four_cert_groups(self):
        from disaster_archive import collect_runtime_certificate_sources
        runtime = ["app.py", "hosted.py", "remote.py", "web/index.html"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ["usr/local/bin/xray"] + ["opt/vps-control/" + n for n in runtime]:
                path = root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b"synthetic")
            for domain in ("example.test", "vault.example.test", "notify.example.test", "stats.example.test"):
                live = root / "etc/letsencrypt/live" / domain; archive = root / "etc/letsencrypt/archive" / domain
                live.mkdir(parents=True); archive.mkdir(parents=True)
                for kind in ("cert", "chain", "fullchain", "privkey"):
                    (archive / (kind + "1.pem")).write_bytes(b"synthetic-" + kind.encode())
                    (live / (kind + ".pem")).symlink_to("../../archive/" + domain + "/" + kind + "1.pem")
            (root / "etc/letsencrypt/archive/example.test/cert2.pem").write_bytes(b"synthetic-older")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                sources = collect_runtime_certificate_sources(fd, "example.test", runtime)
                self.assertEqual(len(sources), 38)
                self.assertIn("etc/letsencrypt/archive/example.test/cert2.pem", sources)
                stream, _ = sources["etc/letsencrypt/live/vault.example.test/cert.pem"]()
                with stream: self.assertEqual(stream.read(), b"synthetic-cert")
                link = root / "etc/letsencrypt/live/vault.example.test/cert.pem"
                link.unlink(); link.symlink_to("../../archive/example.test/cert1.pem")
                with self.assertRaisesRegex(ValueError, "链接无效"):
                    collect_runtime_certificate_sources(fd, "example.test", runtime)
                link.unlink(); link.symlink_to("../../../../../../escape")
                with self.assertRaisesRegex(ValueError, "链接无效"):
                    collect_runtime_certificate_sources(fd, "example.test", runtime)
                link.unlink(); link.symlink_to("../../archive/vault.example.test/cert2.pem")
                with self.assertRaises(FileNotFoundError):
                    collect_runtime_certificate_sources(fd, "example.test", runtime)
                (root / "opt/vps-control/app.py").unlink()
                with self.assertRaises(FileNotFoundError):
                    collect_runtime_certificate_sources(fd, "example.test", runtime)
            finally: os.close(fd)

    def test_fixed_infra_snapshot_list_and_corruption(self):
        import sqlite3
        from disaster_archive import INFRA_DATABASE_MEMBERS, iter_infra_snapshots
        connections = {}
        try:
            for i, name in enumerate(INFRA_DATABASE_MEMBERS):
                db = sqlite3.connect(":memory:"); db.execute("CREATE TABLE item (value INTEGER)")
                db.execute("INSERT INTO item VALUES (?)", (i,)); db.commit(); connections[name] = db
            snapshots = list(iter_infra_snapshots(connections))
            self.assertEqual([name for name, _ in snapshots], list(INFRA_DATABASE_MEMBERS))
            for i, (_, raw) in enumerate(snapshots):
                db = sqlite3.connect(":memory:")
                try:
                    db.deserialize(raw)
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    self.assertEqual(db.execute("SELECT value FROM item").fetchone(), (i,))
                finally: db.close()
            with self.assertRaisesRegex(ValueError, "不完整"):
                list(iter_infra_snapshots(dict(list(connections.items())[:-1])))
            with self.assertRaisesRegex(ValueError, "不完整"):
                list(iter_infra_snapshots({**connections, "../invalid": connections[INFRA_DATABASE_MEMBERS[0]]}))
            with tempfile.TemporaryDirectory() as tmp:
                bad = Path(tmp) / "synthetic-db"; bad.write_bytes(b"not a database")
                corrupt = sqlite3.connect(str(bad))
                try:
                    invalid = dict(connections); invalid[INFRA_DATABASE_MEMBERS[0]] = corrupt
                    with self.assertRaises(sqlite3.DatabaseError): list(iter_infra_snapshots(invalid))
                finally: corrupt.close()
        finally:
            for db in connections.values(): db.close()

    def test_infra_snapshot_includes_committed_wal_not_uncommitted(self):
        import sqlite3
        from disaster_archive import INFRA_DATABASE_MEMBERS, iter_infra_snapshots
        with tempfile.TemporaryDirectory() as tmp:
            writers, readers, wal_files = {}, {}, {}
            try:
                for i, name in enumerate(INFRA_DATABASE_MEMBERS):
                    path = Path(tmp) / ("database-" + str(i))
                    writer = sqlite3.connect(str(path)); writers[name] = writer
                    self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower(), "wal")
                    writer.execute("CREATE TABLE sample(value TEXT)"); writer.commit()
                    writer.execute("INSERT INTO sample VALUES ('committed')"); writer.commit()
                    writer.execute("INSERT INTO sample VALUES ('uncommitted')")
                    readers[name] = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
                    wal_files[name] = Path(str(path) + "-wal")
                before = {name: path.read_bytes() for name, path in wal_files.items()}
                for _, content in iter_infra_snapshots(readers):
                    snapshot = sqlite3.connect(":memory:")
                    try:
                        snapshot.deserialize(content)
                        self.assertEqual(snapshot.execute("SELECT value FROM sample").fetchall(), [("committed",)])
                        self.assertEqual(snapshot.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    finally: snapshot.close()
                self.assertEqual(before, {name: path.read_bytes() for name, path in wal_files.items()})
                for writer in writers.values():
                    self.assertEqual(writer.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            finally:
                for reader in readers.values(): reader.close()
                for writer in writers.values(): writer.rollback(); writer.close()

    def test_cli_metadata_layout_from_synthetic_observations(self):
        from disaster_archive import synthetic_metadata
        inventory = {"captured_at_utc": "2026-01-01T00:00:00Z", "services": {}, "infra_present": True, "infra_sqlite_files": []}
        data = synthetic_metadata(inventory, {"ipv6_endpoint": ""}, "node.example.test", "192.0.2.1", ["notify.example.test", "stats.example.test"])
        self.assertEqual(json.loads(data["meta/vps-inventory.json"]), inventory)
        dns = json.loads(data["meta/dns-records.json"])
        self.assertEqual([r["host"] for r in dns["records"]], ["@", "node", "vault", "notify", "stats"])
        self.assertTrue(all(r["type"] == "A" and r["value"] == "192.0.2.1" for r in dns["records"]))
        with self.assertRaises(ValueError): synthetic_metadata(inventory, {}, "node.example.test", "192.0.2.1", ["outside.test"])

    def test_collector_rejects_replacement_before_use_and_pins_after_open(self):
        import disaster_archive as d
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("opt/infra/docker-compose.yml", "opt/infra/.env", "opt/infra/backup-infra.sh", "opt/infra/files/sample", "etc/nginx/conf.d/apps-demo.conf"):
                path=root/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b"synthetic-original")
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try:
                name="opt/infra/files/sample"; path=root/name
                sources=d.collect_infra_sources(fd)
                path.rename(path.with_name("old")); path.write_bytes(b"synthetic-replaced")
                with self.assertRaisesRegex(ValueError,"发生变化"): sources[name]()
                path.unlink(); path.with_name("old").rename(path)
                sources=d.collect_infra_sources(fd)
                path.parent.rename(path.parent.with_name("old-dir")); path.parent.mkdir(); path.write_bytes(b"synthetic-other")
                with self.assertRaisesRegex(ValueError,"发生变化"): sources[name]()
                path.unlink(); path.parent.rmdir(); path.parent.with_name("old-dir").rename(path.parent)
                sources=d.collect_infra_sources(fd)
                path.unlink(); path.symlink_to("/etc/passwd")
                with self.assertRaises((ValueError,OSError)): sources[name]()
                path.unlink(); path.write_bytes(b"synthetic-original")
                sources=d.collect_infra_sources(fd)
                stream, _=sources[name]()
                path.rename(path.with_name("old")); path.write_bytes(b"synthetic-new")
                with stream: self.assertEqual(stream.read(), b"synthetic-original")
            finally: os.close(fd)

    def test_rejects_duplicate_members(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            for _ in range(2):
                item = tarfile.TarInfo("safe/file"); item.size = 1
                archive.addfile(item, io.BytesIO(b"x"))
        with self.assertRaisesRegex(ValueError, "重复"):
            backup_offsite.verify_archive(buf.getvalue())


def sample_full_state():
    now_ts = int(time.time())
    return {
        "schema": 1,
        "version": "v25.10.15",
        "name": "美国西雅图 5000 Mbps",
        "endpoint": "node.example.com",
        "port": 443,
        "sni": "www.microsoft.com",
        "private_key": "A" * 43,
        "public_key": "B" * 43,
        "short_id": "0123456789abcdef",
        "monitor_enabled": True,
        "auto_enforce_limits": True,
        "users": [
            {
                "id": "11111111-1111-4111-8111-111111111111",
                "name": "主力设备",
                "enabled": True,
                "note": "中国移动 5G",
                "monitor": True,
                "quota_gb": 200,
                "expires_at": now_ts + 86400 * 30,
                "created_at": now_ts - 86400 * 10,
                "subscription_token": "T" * 43,
            },
            {
                "id": "22222222-2222-4222-8222-222222222222",
                "name": "家人平板",
                "enabled": False,
                "note": "临时停用",
                "monitor": False,
                "quota_gb": 12.5,
                "expires_at": None,
                "created_at": now_ts - 86400 * 5,
                "subscription_token": "U" * 43,
            },
        ],
    }


def sample_full_usage(state):
    u1, u2 = state["users"][0]["id"], state["users"][1]["id"]
    now_ts = int(time.time())
    hour_key = remote.cst_dt(now_ts).strftime("%Y-%m-%d %H")
    day_key = remote.cst_dt(now_ts).strftime("%Y-%m-%d")
    return {
        "users": {
            u1: {"uplink": 1800000000, "downlink": 4200000000, "last_seen": now_ts - 120},
            u2: {"uplink": 2000000, "downlink": 8000000, "last_seen": now_ts - 7200},
        },
        "last_snapshot": {u1: {"uplink": 999, "downlink": 888}},
        "reset_at": now_ts - 86400 * 7,
        "hourly": {
            hour_key: {
                u1: {"uplink": 10485760, "downlink": 52428800},
                u2: {"uplink": 1048576, "downlink": 4194304},
            }
        },
        "daily": {
            day_key: {
                u1: {"uplink": 104857600, "downlink": 524288000},
            }
        },
    }


class KeyRetirementTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.key = self.root / "keys" / "key-retired"
        self.key.parent.mkdir()
        self.key.write_bytes(b"retired private")
        self.key.with_suffix(".pub").write_bytes(b"retired public")
        self.password = self.root / "backup-passphrase.txt"
        self.password.write_bytes(b"fixture-only\n")
        self.archive = self.root / "ssh-keys-current.tar.gz.enc"

    def pack(self, files, authenticated=False):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as saved:
            directory = tarfile.TarInfo("keys")
            directory.type = tarfile.DIRTYPE
            saved.addfile(directory)
            for name, content in files:
                member = tarfile.TarInfo(name)
                if content is None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "other"
                else:
                    member.size = len(content)
                saved.addfile(member, io.BytesIO(content))
        self.archive.unlink(missing_ok=True)
        backup_offsite.encrypt_bytes(buf.getvalue(), self.password, self.archive, authenticated=authenticated)
        return self.archive.read_bytes()

    def test_preflight_then_prune_only_matching_keys_and_preserve_format(self):
        retained = {"keys/key-live": b"live private", "keys/key-live.pub": b"live public",
                    "known_hosts": b"live pin\n", "hosts.json": b'{"hosts":[]}'}
        historical = self.root / "ssh-keys-history.enc"
        historical.write_bytes(b"untouched")
        for auth in (False, True):
            with self.subTest(auth=auth):
                original = self.pack([("keys/key-retired", b"retired private"),
                                      ("keys/key-retired.pub", b"retired public"), *retained.items()], auth)
                commit = backup_offsite.prepare_key_retirement(self.root, self.key)
                self.assertEqual(self.archive.read_bytes(), original)
                commit()
                updated = self.archive.read_bytes()
                self.assertEqual(updated.startswith(backup_offsite.DISASTER_HEADER), auth)
                self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
                raw = backup_offsite.decrypt_bytes(self.archive, self.password, require_authenticated=auth)
                with tarfile.open(fileobj=io.BytesIO(raw)) as saved:
                    self.assertEqual({m.name: saved.extractfile(m).read() for m in saved if m.isfile()}, retained)
                backup_offsite.prepare_key_retirement(self.root, self.key)()
                self.assertEqual(self.archive.read_bytes(), updated)
                self.assertEqual(historical.read_bytes(), b"untouched")
                self.assertEqual(self.key.read_bytes(), b"retired private")

    def test_last_key_removes_empty_archive_and_retry_is_safe(self):
        self.pack([("keys/key-retired", b"retired private")])
        backup_offsite.prepare_key_retirement(self.root, self.key)()
        self.assertFalse(self.archive.exists())
        backup_offsite.prepare_key_retirement(self.root, self.key)()

    def test_abort_ambiguous_or_unsafe_archive_without_mutation(self):
        for entries in ([("keys/key-retired", b"other key")],
                        [("keys/key-live", b"retired private")],
                        [("keys/key-live.pub", b"retired public")],
                        [("keys/key-retired", b"retired private"), ("keys/key-retired", b"retired private")],
                        [("keys/key-retired", None)], [("../key-retired", b"retired private")]):
            original = self.pack(entries)
            with self.assertRaises(ValueError):
                backup_offsite.prepare_key_retirement(self.root, self.key)
            self.assertEqual(self.archive.read_bytes(), original)
        self.archive.unlink()
        self.archive.symlink_to(self.key)
        with self.assertRaises(ValueError):
            backup_offsite.prepare_key_retirement(self.root, self.key)

    def test_changed_or_corrupt_archive_is_never_overwritten(self):
        self.pack([("keys/key-retired", b"retired private")])
        commit = backup_offsite.prepare_key_retirement(self.root, self.key)
        self.archive.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            commit()
        with self.assertRaises((ValueError, RuntimeError)):
            backup_offsite.prepare_key_retirement(self.root, self.key)
        self.assertEqual(self.archive.read_bytes(), b"changed")


class TestBackupRestoreAndMigrationSync(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _patch_remote(self):
        orig_read_text = Path.read_text

        def fake_read_text(path_obj, *args, **kwargs):
            s = str(path_obj)
            if s == "/proc/meminfo":
                return "MemTotal: 1048576 kB\nMemAvailable: 786432 kB\n"
            if s == "/proc/uptime":
                return "3600.0 100.0\n"
            return orig_read_text(path_obj, *args, **kwargs)

        class DummySock:
            def __enter__(self): return self
            def __exit__(self, *a): return False

        return [
            patch.object(remote, "ROOT", self.root),
            patch.object(remote, "STATE", self.root / "state.json"),
            patch.object(remote, "CONFIG", self.root / "xray.json"),
            patch.object(remote, "USAGE_FILE", self.root / "usage.json"),
            patch.object(remote, "CERT_FILE", self.root / "missing-cert.pem"),
            patch.object(remote.os, "geteuid", return_value=0),
            patch.object(remote.os, "chown", lambda *a, **k: None),
            patch.object(remote.pwd, "getpwnam", return_value=type("P", (), {"pw_gid": 0})()),
            patch.object(remote.platform, "freedesktop_os_release", return_value={"PRETTY_NAME": "Debian GNU/Linux 13"}, create=True),
            patch.object(remote, "network_settings", return_value={"congestion_control": "bbr", "can_revert": False}),
            patch.object(remote, "check_tls", lambda sni: {"ok": True, "sni": sni}),
            patch.object(remote, "command", lambda args, timeout=60: "ok"),
            patch.object(remote, "query_xray_stats", return_value=None),
            patch.object(remote.socket, "create_connection", lambda *a, **k: DummySock()),
            patch.object(Path, "read_text", fake_read_text),
            patch.object(remote.subprocess, "run", return_value=type("R", (), {"returncode": 0, "stdout": "active\n", "stderr": ""})()),
        ]

    def test_node_backup_and_restore_preserves_all_features_and_usage_history(self):
        orig_state = sample_full_state()
        orig_usage = sample_full_usage(orig_state)
        remote.atomic(self.root / "state.json", orig_state)
        remote.atomic(self.root / "usage.json", orig_usage)
        remote.atomic(self.root / "listener.json", {"listen": "127.0.0.1", "port": 9443})

        patches = self._patch_remote()
        for p in patches:
            p.start()
        try:
            exported = remote.run({"action": "backup"})
            serialized = json.dumps(exported, ensure_ascii=False)
            parsed_backup = json.loads(serialized)
            self.assertIn("usage", parsed_backup)
            self.assertEqual(parsed_backup["usage"]["last_snapshot"], {})

            # Wipe live state & usage on target before restoring
            tampered = copy.deepcopy(orig_state)
            tampered["version"] = "v25.11.01"
            tampered["monitor_enabled"] = False
            tampered["auto_enforce_limits"] = False
            tampered["users"] = [copy.deepcopy(orig_state["users"][0])]
            tampered["users"][0]["name"] = "旧占位"
            tampered["users"][0]["quota_gb"] = 0
            remote.atomic(self.root / "state.json", tampered)
            remote.atomic(self.root / "usage.json", {"users": {}, "last_snapshot": {}, "reset_at": 1, "hourly": {}, "daily": {}})

            restored_status = remote.run({
                "action": "restore",
                "backup": parsed_backup,
                "endpoint": "node.example.com",
            })

            # Verify live state.json & xray.json
            live_state = json.loads((self.root / "state.json").read_text())
            self.assertNotIn("usage", live_state)
            self.assertEqual(live_state["version"], "v25.11.01")
            self.assertEqual(live_state["endpoint"], "node.example.com")
            self.assertTrue(live_state["monitor_enabled"])
            self.assertTrue(live_state["auto_enforce_limits"])
            self.assertEqual(live_state["users"], orig_state["users"])

            live_xray = json.loads((self.root / "xray.json").read_text())
            self.assertEqual(live_xray["inbounds"][0]["listen"], "127.0.0.1")
            self.assertEqual(live_xray["inbounds"][0]["port"], 9443)
            self.assertIn("stats", live_xray)

            # Verify usage.json restored cleanly with last_snapshot reset
            live_usage = json.loads((self.root / "usage.json").read_text())
            self.assertEqual(live_usage["users"], orig_usage["users"])
            self.assertEqual(live_usage["hourly"], orig_usage["hourly"])
            self.assertEqual(live_usage["daily"], orig_usage["daily"])
            self.assertEqual(live_usage["last_snapshot"], {})

            # Verify status() and subscription_config() reflect restored data
            self.assertEqual(restored_status["usage_summary"]["all_time"]["total"], 6010000000)
            self.assertEqual(len(restored_status["node"]["users"]), 2)
            self.assertEqual(restored_status["node"]["users"][0]["note"], "中国移动 5G")
            self.assertEqual(restored_status["node"]["users"][1]["quota_gb"], 12.5)
            sub_cfg = remote.run({"action": "subscription_config", "token": "T" * 43})
            self.assertEqual(sub_cfg["endpoint"], "node.example.com")
            self.assertEqual(sub_cfg["users"][0]["usage"]["downlink"], 4200000000)
        finally:
            for p in reversed(patches):
                p.stop()

    def test_node_restore_backward_compatible_with_legacy_backup_and_rejects_bad_usage(self):
        orig_state = sample_full_state()
        remote.atomic(self.root / "state.json", orig_state)
        patches = self._patch_remote()
        for p in patches:
            p.start()
        try:
            # Legacy backup without usage & with None subscription_token
            legacy = copy.deepcopy(orig_state)
            legacy["users"][1]["subscription_token"] = None
            res = remote.run({"action": "restore", "backup": legacy, "endpoint": "192.0.2.19"})
            self.assertEqual(res["node"]["endpoint"], "192.0.2.19")
            saved = json.loads((self.root / "state.json").read_text())
            self.assertNotIn("subscription_token", saved["users"][1])

            # Bad usage must raise before mutating state
            bad = copy.deepcopy(orig_state)
            bad["name"] = "不应被写入"
            bad["usage"] = {"users": {orig_state["users"][0]["id"]: {"uplink": -5, "downlink": 0}}}
            with self.assertRaises(ValueError):
                remote.run({"action": "restore", "backup": bad, "endpoint": "192.0.2.19"})
            still = json.loads((self.root / "state.json").read_text())
            self.assertNotEqual(still["name"], "不应被写入")
        finally:
            for p in reversed(patches):
                p.stop()

    def test_hosted_api_handles_large_node_backup_restore_payload(self):
        data_dir = self.root / "web"
        data_dir.mkdir()
        hosts = [{"id": "site_a", "name": "西雅图", "host": "192.0.2.18", "port": 2222, "user": "root", "local": True}]
        seen_restore = {}

        def fake_ssh(host, req):
            if req["action"] == "restore":
                seen_restore["endpoint"] = req["endpoint"]
                seen_restore["has_usage"] = "usage" in req["backup"]
                seen_restore["hourly_count"] = len(req["backup"]["usage"]["hourly"])
                return {"installed": True, "active": True, "node": req["backup"]}
            return {"installed": True, "active": True}

        class LocalHosted(hosted.HostedHandler):
            def trusted(self): return True
            def valid_origin(self, origin): return True
            def send(self, status, body, content_type="application/json", extra_headers=None):
                if getattr(self, "set_cookie", None):
                    self.set_cookie = self.set_cookie.replace("; Secure", "")
                return super().send(status, body, content_type, extra_headers=extra_headers)

        with patch.object(app, "DATA", data_dir), \
                patch.object(hosted, "AUTH", data_dir / "admin.json"), \
                patch.object(hosted, "SESSIONS", {}), \
                patch.object(hosted, "ATTEMPTS", {}), \
                patch.object(hosted, "COOKIE", "vps_big_test"), \
                patch.object(app, "ssh_run", side_effect=fake_ssh):
            app.save_hosts({"hosts": hosts})
            remote.atomic(data_dir / "admin.json", hosted.password_record("InitPass1234"))
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), LocalHosted)
            server.daemon_threads = True
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # 1) Login endpoint still rejects >16KB payload
                big_login = json.dumps({"username": "admin", "password": "x" * 20000}).encode()
                req_big_login = urllib.request.Request(f"{base}/panel/api/login", data=big_login, headers={"Content-Type": "application/json", "Origin": base, "Connection": "close"})
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_big_login, timeout=10)
                self.assertEqual(ctx.exception.code, 400)
                ctx.exception.close()

                # 2) Valid login
                login_req = urllib.request.Request(
                    f"{base}/panel/api/login",
                    data=json.dumps({"username": "admin", "password": "InitPass1234"}).encode(),
                    headers={"Content-Type": "application/json", "Origin": base, "Connection": "close"},
                )
                with urllib.request.urlopen(login_req, timeout=10) as resp:
                    cookie = resp.headers.get("Set-Cookie").split(";", 1)[0]
                    csrf = json.loads(resp.read())["data"]["csrf"]

                # 3) >35KB restore payload with rich hourly/daily usage succeeds with HTTP 200
                big_backup = sample_full_state()
                uid = big_backup["users"][0]["id"]
                hourly = {f"2026-11-{d:02d} {h:02d}": {uid: {"uplink": 1000, "downlink": 5000}} for d in range(1, 25) for h in range(24)}
                big_backup["usage"] = {"users": {uid: {"uplink": 500, "downlink": 900, "last_seen": 1700000000}}, "last_snapshot": {}, "reset_at": 1700000000, "hourly": hourly, "daily": {}}
                body = json.dumps({"host_id": "site_a", "action": "restore", "args": {"backup": big_backup, "endpoint": "node.example.com"}}).encode()
                self.assertGreater(len(body), 35000)
                restore_req = urllib.request.Request(
                    f"{base}/panel/api/action",
                    data=body,
                    headers={"Content-Type": "application/json", "Origin": base, "Cookie": cookie, "X-CSRF-Token": csrf, "Connection": "close"},
                )
                with urllib.request.urlopen(restore_req, timeout=10) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(json.loads(resp.read())["ok"])
                self.assertEqual(seen_restore, {"endpoint": "node.example.com", "has_usage": True, "hourly_count": len(hourly)})
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=5)

    def test_project_node_backup_encrypted_per_host_and_local_only(self):
        state = sample_full_state()
        state['usage'] = sample_full_usage(state)
        with patch.object(app, 'DATA', self.root), patch.dict(os.environ, {'VPS_CONTROL_ORIGIN': ''}), \
                patch.object(app, 'host_by_id', side_effect=lambda hid: {'id': hid}), \
                patch.object(app, 'ssh_run', return_value=state) as ssh:
            def action(op, hid='a'):
                return app.action({'host_id': hid, 'action': op})
            saved = Path(action('save_node_backup')['archive'])
            self.assertEqual(saved.parent, self.root)
            self.assertNotIn(state['private_key'].encode(), saved.read_bytes())
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            action('restore_node_backup')
            ssh.assert_called_with({'id': 'a'}, {'action': 'restore', 'backup': state, 'endpoint': state['endpoint']})
            with self.assertRaises(ValueError):
                action('restore_node_backup', 'b')
            other = Path(action('save_node_backup', 'b')['archive'])
            other.write_bytes(saved.read_bytes())
            with self.assertRaisesRegex(ValueError, '主机'):
                action('restore_node_backup', 'b')
            state['name'] = 'updated'
            self.assertEqual(action('save_node_backup')['archive'], str(saved))
            action('restore_node_backup')
            self.assertEqual(ssh.call_args.args[1]['backup']['name'], 'updated')
            old = saved.read_bytes()
            ssh.return_value = {}
            with self.assertRaises(ValueError):
                action('save_node_backup')
            self.assertEqual(saved.read_bytes(), old)
            with patch.dict(os.environ, {'VPS_CONTROL_ORIGIN': 'https://example.com'}):
                for op in ('save_node_backup', 'restore_node_backup'):
                    with self.assertRaisesRegex(ValueError, '本地'):
                        action(op)

    def test_create_requires_an_explicit_active_source_before_any_io(self):
        hosts = self.root / "hosts.json"
        hosts.write_text(json.dumps({"hosts": [{"id": "old", "host": "192.0.2.10",
                                                "revocation": {"state": "revoked"}}]}))
        argv = ["backup_offsite.py", "create", "--hosts-file", str(hosts)]
        with patch.object(sys, "argv", argv), patch.object(sys, "stderr", io.StringIO()), \
                patch.object(backup_offsite, "ensure_passfile") as password, \
                patch.object(backup_offsite, "ssh_fetch_remote_tar") as fetch:
            with self.assertRaises(SystemExit) as exc:
                backup_offsite.main()
            self.assertEqual(exc.exception.code, 2)
            for hid in ("old", "unknown"):
                with patch.object(sys, "argv", [*argv, "--host-id", hid]), self.assertRaises(ValueError):
                    backup_offsite.main()
            password.assert_not_called()
            fetch.assert_not_called()

    def test_snapshot_uses_selected_host_and_node_domain_and_preserves_ipv6(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as saved:
            data = json.dumps({"endpoint": "node.example.org", "ipv6_endpoint": "v6.example.org"}).encode()
            info = tarfile.TarInfo("etc/vps-control/state.json")
            info.size = len(data)
            saved.addfile(info, io.BytesIO(data))
            inv = json.dumps({"ssh_server_ip": "192.0.2.45"}).encode()
            item = tarfile.TarInfo("meta/vps-inventory.json")
            item.size = len(inv)
            saved.addfile(item, io.BytesIO(inv))
        for address in ("192.0.2.10", "198.51.100.20"):
            output = backup_offsite.merge_local_metadata(buf.getvalue(), address, "node.example.org")
            with tarfile.open(fileobj=io.BytesIO(output)) as result:
                dns = json.load(result.extractfile("meta/dns-records.json"))
                self.assertEqual(dns["domain"], "example.org")
                self.assertEqual([(r["host"], r["type"], r["value"]) for r in dns["records"]],
                                 [("@", "A", address), ("node", "A", address)])
                self.assertEqual(dns["ipv6_endpoint"], "v6.example.org")
                self.assertEqual(result.extractfile("etc/vps-control/state.json").read(), data)
        for address, kind, ip in (("ssh.example.org", "A", "192.0.2.45"),
                                  ("2001:db8::1", "AAAA", "2001:db8::1")):
            output = backup_offsite.merge_local_metadata(buf.getvalue(), address, "node.example.org")
            with tarfile.open(fileobj=io.BytesIO(output)) as result:
                dns = json.load(result.extractfile("meta/dns-records.json"))
                self.assertEqual([(r["type"], r["value"]) for r in dns["records"]], [(kind, ip)] * 2)
        with self.assertRaises(ValueError):
            backup_offsite.merge_local_metadata(buf.getvalue(), "")

    def test_disaster_rotation_checks_both_sources_and_protects_explicit_paths(self):
        def fixture(hid):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode='w:gz') as archive:
                data = json.dumps({'hosts': [{'id': hid, 'local': True}]}).encode()
                item = tarfile.TarInfo('var/lib/vps-web/hosts.json')
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            return buf.getvalue()

        target = self.root / 'vps-disaster-current.tar.gz.enc'
        passfile = self.root / 'test.pass'
        passfile.write_text('fixture')
        check = dict(ok=True, disaster_bundle=True, member_count=1, schema_checks={})
        args = ['backup_offsite.py', 'create', '--host-id', 'a', '--disaster', '--passfile', str(passfile)]
        with patch.object(backup_offsite, 'PROJECT_ROOT', self.root), patch.object(sys, 'argv', args), \
                patch.object(backup_offsite, 'load_host', return_value={'id': 'a', 'host': '192.0.2.10'}), \
                patch.object(backup_offsite, 'ssh_fetch_remote_tar', return_value=b''), \
                patch.object(backup_offsite, 'merge_local_metadata', return_value=fixture('a')) as merge, \
                patch.object(backup_offsite, 'verify_archive', return_value=check), patch('builtins.print'):
            self.assertEqual(backup_offsite.main(), 0)
            self.assertEqual(backup_offsite.main(), 0)
            original = target.read_bytes()
            merge.return_value = fixture('b')
            with self.assertRaises(ValueError):
                backup_offsite.main()
            self.assertEqual(target.read_bytes(), original)
            merge.return_value = fixture('a')
            backup_offsite.save_current(fixture('b'), passfile, target, authenticated=True)
            other = target.read_bytes()
            with self.assertRaises(ValueError):
                backup_offsite.main()
            args.remove('--disaster')
            args.extend(['--out', str(target)])
            with self.assertRaises(FileExistsError):
                backup_offsite.main()
            self.assertEqual(target.read_bytes(), other)

    def test_current_backup_replaced_only_after_decryption_matches(self):
        passfile = self.root / 'pass'
        passfile.write_text('test-only-passphrase')
        target = self.root / 'current.enc'
        target.write_bytes(b'old')
        with patch.object(backup_offsite, 'decrypt_bytes', return_value=b'corrupt'):
            with self.assertRaises(ValueError):
                backup_offsite.save_current(b'new', passfile, target, authenticated=True)
        self.assertEqual(target.read_bytes(), b'old')
        backup_offsite.save_current(b'new', passfile, target, authenticated=True)
        self.assertEqual(backup_offsite.decrypt_bytes(target, passfile, require_authenticated=True), b'new')
        self.assertEqual(set(self.root.iterdir()), {target, passfile})

    def test_migration_and_release_manifests_cover_every_runtime_and_data_file(self):
        # 1) Every non-test .py module and web asset in outputs/vps-control is covered by release_manifest
        runtime_files = set(release_manifest.panel_runtime_files(CONTROL_DIR))
        for path in CONTROL_DIR.iterdir():
            if path.is_file() and path.suffix == ".py":
                if path.name.startswith(("test_", "verify_")) or path.name in release_manifest.EXCLUDED_TOP_PY:
                    continue
                self.assertIn(path.name, runtime_files, f"新增模块 {path.name} 未纳入 release_manifest")
        for path in (CONTROL_DIR / "web").rglob("*"):
            if path.is_file() and path.suffix.lower() in release_manifest.WEB_ASSET_SUFFIXES:
                rel = str(path.relative_to(CONTROL_DIR)).replace("\\", "/")
                self.assertIn(rel, runtime_files, f"新增前端资源 {rel} 未纳入 release_manifest")

        # 2) All 3 deploy/migration packagers use release_manifest.panel_runtime_files (no diverging hardcoded lists)
        for rel_script in (
            "outputs/vps-backup/rehearse_restore.py",
            "work/bootstrap_website.py",
            "work/update_panel.py",
        ):
            src = (PROJECT_ROOT / rel_script).read_text(encoding="utf-8")
            self.assertIn("release_manifest.panel_runtime_files", src, f"{rel_script} 未使用统一打包清单")

        # 3) Backup & restore_service cover all node & web persisted data files (including usage.json & device-measurements.json)
        remote_files = set(backup_offsite.REMOTE_FILES)
        for data_path in release_manifest.NODE_DATA_FILES + release_manifest.WEB_DATA_FILES:
            self.assertIn(data_path, remote_files, f"离机备份缺失数据文件: {data_path}")
        restore_src = (BACKUP_DIR / "restore_service.py").read_text(encoding="utf-8")
        for must_restore in (
            "etc/vps-control/state.json",
            "etc/vps-control/xray.json",
            "etc/vps-control/listener.json",
            "etc/vps-control/usage.json",
            "var/lib/vps-web/admin.json",
            "var/lib/vps-web/measurements.json",
            "var/lib/vps-web/device-measurements.json",
        ):
            self.assertIn(must_restore, restore_src, f"整站恢复缺失数据文件: {must_restore}")

        # 4) Actual rehearse_restore.build_payload() contains every runtime file
        plain_buf = io.BytesIO()
        state = sample_full_state()
        admin_rec = hosted.password_record("InitPass1234")
        with tarfile.open(fileobj=plain_buf, mode="w:gz") as tf:
            def add_json(name, obj):
                raw = json.dumps(obj).encode()
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                tf.addfile(info, io.BytesIO(raw))

            add_json("etc/vps-control/state.json", state)
            add_json("etc/vps-control/listener.json", {"listen": "127.0.0.1", "port": 9443})
            add_json("etc/vps-control/xray.json", {})
            add_json("etc/vps-control/usage.json", sample_full_usage(state))
            add_json("var/lib/vps-web/admin.json", admin_rec)
            add_json("var/lib/vps-web/hosts.json", {"hosts": [{"id": "phx", "local": True}]})
            add_json("var/lib/vps-web/device-measurements.json", [])
            add_json("meta/vps-inventory.json", {"captured_at_utc": "2026-12-03T00:00:00Z", "services": {}})
            for plain_member in (
                "etc/nginx/nginx.conf", "etc/nginx/conf.d/vps-site.conf", "etc/nginx/streams-enabled/vps-stream.conf",
                "etc/systemd/system/vps-web.service", "etc/systemd/system/vps-xray.service",
                "usr/local/sbin/vps-control-helper", "etc/sudoers.d/vps-control-web",
            ):
                info = tarfile.TarInfo(plain_member)
                info.size = 2
                tf.addfile(info, io.BytesIO(b"ok"))

        passfile = self.root / "backup-passphrase.txt"
        passfile.write_text("test-passphrase-123\n")
        enc_path = self.root / "test.tar.gz.enc"
        merged = backup_offsite.merge_local_metadata(plain_buf.getvalue(), "192.0.2.10")
        backup_offsite.encrypt_bytes(merged, passfile, enc_path)

        with patch.object(app, "DATA", self.root), \
                patch.object(app, "original_admin_password", return_value="InitPass1234"):
            payload = rehearse_restore.build_payload(enc_path, b"FAKE-XRAY")

        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
            names = set(tf.getnames())
        for f in runtime_files:
            self.assertIn("source/" + f, names, f"迁移载荷缺少运行时文件: source/{f}")
        self.assertIn("snapshot/etc/vps-control/usage.json", names)
        self.assertIn("snapshot/var/lib/vps-web/device-measurements.json", names)

    def _build_minimal_archive(self, *, omit=(), overrides=None):
        overrides = overrides or {}
        state = sample_full_state()
        members = {
            "etc/vps-control/state.json": json.dumps(state).encode(),
            "etc/vps-control/listener.json": json.dumps({"listen": "127.0.0.1", "port": 9443}).encode(),
            "etc/vps-control/xray.json": b"{}",
            "var/lib/vps-web/admin.json": json.dumps(hosted.password_record("InitPass1234")).encode(),
            "var/lib/vps-web/hosts.json": json.dumps({"hosts": [{"id": "a", "local": True}]}).encode(),
            "etc/nginx/nginx.conf": b"events {}",
            "etc/nginx/conf.d/vps-site.conf": b"server {}",
            "etc/nginx/streams-enabled/vps-stream.conf": b"stream {}",
            "etc/systemd/system/vps-web.service": b"[Unit]\n",
            "etc/systemd/system/vps-xray.service": b"[Unit]\n",
            "usr/local/sbin/vps-control-helper": b"#!/bin/sh\n",
            "etc/sudoers.d/vps-control-web": b"vps-web ALL=(root) NOPASSWD: /usr/local/sbin/vps-control-helper\n",
            "meta/dns-records.json": json.dumps({"records": [{"host": "@"}, {"host": "node"}]}).encode(),
            "meta/vps-inventory.json": json.dumps({"captured_at_utc": "2026-12-19T00:00:00Z", "services": {}}).encode(),
        }
        members.update(overrides)
        for name in omit:
            members.pop(name, None)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, raw in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                tf.addfile(info, io.BytesIO(raw))
        return buf.getvalue()

    def test_build_disaster_archive_snapshot_and_failure(self):
        import sqlite3
        import hashlib
        import disaster_archive as d
        raw = self._build_minimal_archive()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            entries = {item.name: archive.extractfile(item).read() for item in archive}
        entries["etc/vps-control/usage.json"] = b"{}"
        elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
        entries["usr/local/bin/xray"] = bytes(elf)
        for name in ("app.py", "hosted.py", "remote.py", "web/index.html"):
            entries["opt/vps-control/" + name] = b"synthetic"
        for name in ("cert", "chain", "fullchain", "privkey"):
            for path in ("live/example.test/" + name + ".pem", "archive/example.test/" + name + "1.pem"):
                entries["etc/letsencrypt/" + path] = b"synthetic-cert"
        entries["etc/vps-control/state.json"] = json.dumps({"endpoint": "node.example.test", "private_key": "x", "users": [{"id": "synthetic"}], "monitor_enabled": True}).encode()
        sources = {name: (lambda value=value: value) for name, value in entries.items()}
        class BoundedSyntheticStream:
            def __init__(self): self.remaining = 2 * 1024 * 1024; self.max_read = 0
            def read(self, size):
                if size < 0 or size > 65536: raise AssertionError("unbounded read")
                self.max_read = max(self.max_read, size)
                amount = min(size, self.remaining); self.remaining -= amount
                return b"x" * amount
            def close(self): pass
        large = BoundedSyntheticStream()
        sources["opt/vps-control/large.dat"] = lambda: (large, 2 * 1024 * 1024)
        db = sqlite3.connect(":memory:")
        try:
            db.execute("CREATE TABLE sample (value TEXT)"); db.execute("INSERT INTO sample VALUES ('synthetic')"); db.commit()
            result = d.build_disaster_archive(sources, {"var/lib/sample.sqlite3": db}, "x86_64", "node.example.test")
            self.assertTrue(backup_offsite.verify_archive(result, "node.example.test")["ok"])
            self.assertLessEqual(large.max_read, 65536)
            self.assertEqual(large.remaining, 0)
            with tarfile.open(fileobj=io.BytesIO(result), mode="r:gz") as archive:
                data = archive.extractfile("var/lib/sample.sqlite3").read()
                copied = sqlite3.connect(":memory:")
                try:
                    copied.deserialize(data)
                    self.assertEqual(copied.execute("SELECT value FROM sample").fetchone(), ("synthetic",))
                finally: copied.close()
                manifest = json.load(archive.extractfile("meta/disaster.json"))
                self.assertEqual(manifest["sha256"]["usr/local/bin/xray"], d.hashlib.sha256(bytes(elf)).hexdigest())
            # Recreate the consumed synthetic stream for the encrypted export.
            large = BoundedSyntheticStream()
            sources["opt/vps-control/large.dat"] = lambda: (large, 2 * 1024 * 1024)
            with d.export_encrypted_archive(sources, {"var/lib/sample.sqlite3": db}, "x86_64", "node.example.test", b"synthetic-password") as cipher:
                encrypted = cipher.read()
            with tempfile.TemporaryDirectory() as temporary:
                folder = Path(temporary); (folder / "cipher").write_bytes(encrypted); (folder / "password").write_bytes(b"synthetic-password\n")
                plain = backup_offsite.decrypt_bytes(folder / "cipher", folder / "password", require_authenticated=True)
                self.assertTrue(backup_offsite.verify_archive(plain, "node.example.test")["ok"])
            large = BoundedSyntheticStream()
            sources["opt/vps-control/large.dat"] = lambda: (large, 2 * 1024 * 1024)
            with patch.object(d, "verify_authenticated_archive", side_effect=ValueError("synthetic verification failure")), self.assertRaisesRegex(ValueError, "synthetic verification failure"):
                d.export_encrypted_archive(sources, {}, "x86_64", "node.example.test", b"synthetic-password")
            with patch.object(d, "MAX_ARCHIVE_BYTES", 1), self.assertRaises(ValueError):
                d.build_disaster_archive(sources, {}, "x86_64", "node.example.test")
            def fail(): raise RuntimeError("synthetic source failure")
            with self.assertRaisesRegex(RuntimeError, "synthetic source failure"):
                d.export_encrypted_archive({"safe/file": fail}, {}, "x86_64", "node.example.test", b"synthetic-password")
            with self.assertRaises(RuntimeError):
                d.build_disaster_archive({"safe/file": fail}, {}, "x86_64", "node.example.test")
        finally: db.close()

    def test_scheduler_authenticated_snapshots_and_state(self):
        import hashlib
        import disaster_archive as d
        import restore_transaction as tx
        raw = self._build_minimal_archive()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            entries = {item.name: archive.extractfile(item).read() for item in archive}
        entries["etc/vps-control/usage.json"] = b"{}"
        elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
        entries["usr/local/bin/xray"] = bytes(elf)
        for name in ("app.py", "hosted.py", "remote.py", "web/index.html"):
            entries["opt/vps-control/" + name] = b"synthetic"
        for kind in ("cert", "chain", "fullchain", "privkey"):
            for path in ("live/example.test/" + kind + ".pem", "archive/example.test/" + kind + "1.pem"):
                entries["etc/letsencrypt/" + path] = b"synthetic-cert"
        entries["etc/vps-control/state.json"] = json.dumps({"endpoint":"node.example.test", "private_key":"x", "users":[{"id":"synthetic"}], "monitor_enabled":True}).encode()
        password = b"synthetic-password"; blobs = []
        for marker in (b"restore", b"rollback"):
            entries["opt/vps-control/marker"] = marker
            sources = {name: (lambda value=value: value) for name, value in entries.items()}
            with d.export_encrypted_archive(sources, {}, "x86_64", "node.example.test", password) as cipher:
                blobs.append(cipher.read())
        self.assertNotEqual(*blobs)
        def proof():
            return {"target":"synthetic-target", "confirmed_target":"synthetic-target", "node_domain":"node.example.test", "members":["etc/vps-control/state.json"], **{key:{"source":io.BytesIO(blob), "sha256":hashlib.sha256(blob).hexdigest(), "target":"synthetic-target"} for key, blob in zip(("restore", "rollback"), blobs)}}
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            def executor(cmd, secret, token, target, members, restore, rollback):
                calls.append((cmd, secret, token, target, members, restore.read(), rollback.read(), restore, rollback))
            scheduler = tx.SimulatedRestoreScheduler(tmp, exclusive=True, executor=executor)
            with self.assertRaises(RuntimeError): tx.SimulatedRestoreScheduler(tmp, executor=executor).submit("a"*32, proof(), password)
            for index, key in enumerate(("restore", "rollback")):
                for failure in ("missing", "tampered", "wrong_password", "digest"):
                    data = proof(); secret = password
                    if failure == "missing": del data[key]
                    if failure == "tampered":
                        changed = blobs[index][:-1] + bytes([blobs[index][-1] ^ 1])
                        data[key] = {"source":io.BytesIO(changed), "sha256":hashlib.sha256(changed).hexdigest(), "target":"synthetic-target"}
                    if failure == "wrong_password": secret = b"wrong-password"
                    if failure == "digest": data[key]["sha256"] = "0"*64
                    with self.subTest(key=key, failure=failure), self.assertRaises((ValueError, RuntimeError)):
                        scheduler.submit("a"*32, data, secret)
                    self.assertEqual(calls, [])
            for field, value in (("confirmed_target", "wrong"), ("members", ["etc/vps-control/missing"])):
                data = proof(); data[field] = value
                with self.assertRaises(ValueError): scheduler.submit("a"*32, data, password)
                self.assertEqual(calls, [])
            data = proof(); data["rollback"]["target"] = "wrong"
            with self.assertRaises(ValueError): scheduler.submit("a"*32, data, password)
            self.assertEqual(calls, [])
            data = proof(); original_verify = d.verify_authenticated_archive
            def replace_early(source, secret, domain):
                result = original_verify(source, secret, domain)
                data["rollback"]["source"] = io.BytesIO(b"replacement")
                data["rollback"]["sha256"] = "0" * 64
                return result
            with patch.object(d, "verify_authenticated_archive", side_effect=replace_early):
                scheduler.submit("c"*32, data, password)
            self.assertEqual((calls[-1][5], calls[-1][6]), tuple(blobs))
            calls.clear()
            data = proof()
            def replace_on_second(source, secret, domain):
                result = original_verify(source, secret, domain); replace_on_second.count += 1
                if replace_on_second.count == 2:
                    for key in ("restore", "rollback"):
                        data[key]["source"].seek(0); data[key]["source"].write(b"replacement")
                return result
            replace_on_second.count = 0
            with patch.object(d, "verify_authenticated_archive", side_effect=replace_on_second):
                self.assertEqual(scheduler.submit("a"*32, data, password)["state"], "accepted")
            cmd, secret, token, target, members, restored, rollback, first, second = calls[0]
            self.assertEqual((restored, rollback), tuple(blobs)); self.assertTrue(first.closed and second.closed)
            self.assertEqual((target, members, secret), ("synthetic-target", ("etc/vps-control/state.json",), password))
            self.assertNotIn(password.decode(), " ".join(cmd))
            reopened = tx.SimulatedRestoreScheduler(tmp)
            with self.assertRaises(PermissionError): scheduler._advance("a"*32, "forged", "running")
            with self.assertRaises(ValueError): scheduler._advance("a"*32, token, "completed")
            scheduler._advance("a"*32, token, "running"); scheduler._advance("a"*32, token, "rollback_failed")
            self.assertEqual(reopened.status("a"*32), {"state":"rollback_failed"})
            with self.assertRaises(ValueError): scheduler._advance("a"*32, token, "completed")
            def fail(*args): raise OSError("synthetic")
            with self.assertRaisesRegex(RuntimeError, "调度失败"):
                tx.SimulatedRestoreScheduler(tmp, exclusive=True, executor=fail).submit("b"*32, proof(), password)
            self.assertEqual(reopened.status("b"*32), {"state":"dispatch_failed"})
            # P1-8: if executor transitions to running before raising, submit must not collide with state machine
            def fail_after_running(cmd, secret, tok, *_rest):
                reopened._advance("d"*32, tok, "running")
                raise OSError("synthetic after running")
            with self.assertRaisesRegex(RuntimeError, "调度失败"):
                tx.SimulatedRestoreScheduler(tmp, exclusive=True, executor=fail_after_running).submit("d"*32, proof(), password)
            self.assertEqual(reopened.status("d"*32), {"state": "running"})
            # P1-8: symlink state file rejected via O_NOFOLLOW
            link_id = "e" * 32
            (Path(tmp) / (link_id + ".json")).symlink_to(Path(tmp) / ("a" * 32 + ".json"))
            with self.assertRaises(OSError):
                reopened.status(link_id)
            (Path(tmp) / (link_id + ".json")).unlink()
            self.assertEqual(
                sorted(os.listdir(tmp)),
                [".scheduler.lock", "a"*32+".json", "b"*32+".json", "c"*32+".json", "d"*32+".json"],
            )

    def test_synthetic_collector_export_chain(self):
        import hashlib
        import sqlite3
        import disaster_archive as d
        raw = self._build_minimal_archive()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            entries = {item.name: archive.extractfile(item).read() for item in archive}
        entries["etc/vps-control/usage.json"] = b"{}"
        elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
        entries["usr/local/bin/xray"] = bytes(elf)
        runtime = ["app.py", "hosted.py", "remote.py", "web/index.html"]
        for name in runtime: entries["opt/vps-control/" + name] = b"synthetic"
        entries["etc/vps-control/state.json"] = json.dumps({"endpoint":"node.example.test", "private_key":"x", "users":[{"id":"synthetic"}], "monitor_enabled":True}).encode()
        entries["etc/nginx/conf.d/vault.conf"] = b"server_name vault.example.test; ssl_certificate /etc/letsencrypt/live/vault.example.test/fullchain.pem; proxy_pass http://127.0.0.1:18000;"
        for label, port in (("notify",18081),("stats",18082)):
            entries["etc/nginx/conf.d/apps-" + label + ".conf"] = f"server_name {label}.example.test; ssl_certificate /etc/letsencrypt/live/{label}.example.test/fullchain.pem; proxy_pass http://127.0.0.1:{port};".encode()
        entries["opt/infra/docker-compose.yml"] = b"services:\n  vaultwarden:\n    ports:\n      - 127.0.0.1:18000:80\n  ntfy:\n    ports:\n      - 127.0.0.1:18081:80\n  goatcounter:\n    ports:\n      - 127.0.0.1:18082:80\n"
        entries["opt/infra/.env"] = b"synthetic=1"; entries["opt/infra/backup-infra.sh"] = b"synthetic"
        entries["etc/systemd/system/infra-backup.service"] = b"synthetic"; entries["etc/systemd/system/infra-backup.timer"] = b"synthetic"
        inventory = {"captured_at_utc":"2026-01-01T00:00:00Z", "services":{}, "infra_present":True, "infra_sqlite_files":list(d.INFRA_DATABASE_MEMBERS)}
        entries.update(d.synthetic_metadata(inventory, {}, "node.example.test", "192.0.2.1", ["notify.example.test", "stats.example.test"]))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name, content in entries.items():
                path=root / name; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(content)
            for domain in ("example.test", "vault.example.test", "notify.example.test", "stats.example.test"):
                live=root / "etc/letsencrypt/live" / domain; history=root / "etc/letsencrypt/archive" / domain
                live.mkdir(parents=True); history.mkdir(parents=True)
                for kind in ("cert", "chain", "fullchain", "privkey"):
                    (history / (kind + "1.pem")).write_bytes(b"synthetic-cert")
                    (history / (kind + "2.pem")).write_bytes(b"synthetic-history")
                    (live / (kind + ".pem")).symlink_to("../../archive/" + domain + "/" + kind + "1.pem")
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY); connections={}
            try:
                sources=d.collect_fixed_sources(fd, domain="example.test", runtime_files=runtime)
                for name in ("opt/infra/backups/ignored", "opt/infra/vaultwarden/data/db.sqlite3-wal"):
                    path=root/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b"synthetic-excluded")
                link=root/"opt/infra/unsafe"; link.symlink_to("/etc/passwd")
                with self.assertRaisesRegex(ValueError, "链接"): d.collect_infra_sources(fd)
                link.unlink()
                unknown=root/"opt/infra/unknown.db"; unknown.write_bytes(b"synthetic")
                with self.assertRaisesRegex(ValueError, "数据库"): d.collect_infra_sources(fd)
                unknown.unlink()
                sources=d.collect_fixed_sources(fd, domain="example.test", runtime_files=runtime, include_infra=True)
                self.assertNotIn("opt/infra/backups/ignored", sources)
                self.assertNotIn("opt/infra/vaultwarden/data/db.sqlite3-wal", sources)
                for i,name in enumerate(d.INFRA_DATABASE_MEMBERS):
                    db=sqlite3.connect(":memory:"); db.execute("CREATE TABLE item(value INTEGER)"); db.execute("INSERT INTO item VALUES (?)",(i,)); db.commit(); connections[name]=db
                with d.export_encrypted_archive(sources, connections, "x86_64", "node.example.test", b"synthetic-password") as encrypted:
                    result=d.verify_authenticated_archive(encrypted,b"synthetic-password","node.example.test")
                    self.assertTrue(result["ok"])
                    import restore_transaction
                    class IsolatedRestoreBackend:
                        def verify(self, source, digest, target, members): return target == "synthetic-target"
                        def snapshot(self, target, members): return {"synthetic": True}
                        def verify_snapshot(self, snapshot, target, members): return True
                        def _write(self, name, value): self.applied = True; self.value = value
                        def health(self, target): return True
                    encrypted.seek(0); ciphertext = encrypted.read(); backend = IsolatedRestoreBackend()
                    response = restore_transaction.execute_authenticated_restore(io.BytesIO(ciphertext), b"synthetic-password", "node.example.test", hashlib.sha256(ciphertext).hexdigest(), "synthetic-target", "synthetic-target", ["etc/vps-control/state.json"], backend)
                    self.assertEqual(response["state"], "completed"); self.assertTrue(backend.applied)
                    self.assertEqual(backend.value[0], entries["etc/vps-control/state.json"])
                    with tempfile.TemporaryDirectory() as restore_tmp:
                        restored = Path(restore_tmp); (restored / "etc/vps-control").mkdir(parents=True); (restored / "etc/ssh").mkdir(parents=True)
                        state_file = restored / "etc/vps-control/state.json"; state_file.write_bytes(b"synthetic-old")
                        ssh_file = restored / "etc/ssh/sshd_config"; ssh_file.write_bytes(b"synthetic-ssh")
                        restore_fd = os.open(restored, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            requested = ["etc/vps-control/state.json"]
                            class SyntheticDirectoryBackend(restore_transaction.IsolatedDirectoryBackend):
                                def verify(self, source, digest, target, members): return target == self.target and set(members) == set(self.entries)
                            backend2 = SyntheticDirectoryBackend(restore_fd, "synthetic-target", {requested[0]:(b"forged-unrelated", 0o600)}, lambda: True)
                            response = restore_transaction.execute_authenticated_restore(io.BytesIO(ciphertext), b"synthetic-password", "node.example.test", hashlib.sha256(ciphertext).hexdigest(), "synthetic-target", "synthetic-target", requested, backend2)
                            self.assertEqual(response["state"], "completed")
                            self.assertEqual(state_file.read_bytes(), entries[requested[0]])
                            self.assertEqual(ssh_file.read_bytes(), b"synthetic-ssh")
                            state_file.write_bytes(b"synthetic-old")
                            backend3 = SyntheticDirectoryBackend(restore_fd, "synthetic-target", {requested[0]:(b"forged", 0o600)}, lambda: False)
                            response = restore_transaction.execute_authenticated_restore(io.BytesIO(ciphertext), b"synthetic-password", "node.example.test", hashlib.sha256(ciphertext).hexdigest(), "synthetic-target", "synthetic-target", requested, backend3)
                            self.assertEqual(response["state"], "rolled_back"); self.assertEqual(state_file.read_bytes(), b"synthetic-old")
                            with self.assertRaises(ValueError):
                                restore_transaction.execute_authenticated_restore(io.BytesIO(ciphertext[:-1]), b"synthetic-password", "node.example.test", hashlib.sha256(ciphertext[:-1]).hexdigest(), "synthetic-target", "synthetic-target", requested, backend3)
                            self.assertEqual(state_file.read_bytes(), b"synthetic-old")
                            with self.assertRaises(ValueError):
                                restore_transaction.execute_authenticated_restore(io.BytesIO(ciphertext), b"synthetic-password", "node.example.test", hashlib.sha256(ciphertext).hexdigest(), "synthetic-target", "synthetic-target", ["etc/ssh/sshd_config"], backend3)
                        finally: os.close(restore_fd)
                    with self.assertRaises(ValueError):
                        restore_transaction.execute_authenticated_restore(io.BytesIO(ciphertext), b"wrong-password", "node.example.test", hashlib.sha256(ciphertext).hexdigest(), "synthetic-target", "synthetic-target", ["etc/vps-control/state.json"], IsolatedRestoreBackend())
                    names={item["name"] for item in result["members"]}
                    self.assertTrue(set(d.INFRA_DATABASE_MEMBERS).issubset(names))
                    self.assertIn("etc/letsencrypt/archive/example.test/cert2.pem",names)
                    import subprocess
                    encrypted.seek(0); cipher_path=root / "synthetic-cipher"; cipher_path.write_bytes(encrypted.read())
                    passfile=root / "synthetic-password"; passfile.write_bytes(b"synthetic-password\n")
                    check=subprocess.run([sys.executable,"-B",str(BACKUP_DIR / "backup_offsite.py"),"verify",str(cipher_path),"--passfile",str(passfile),"--node-domain","node.example.test","--disaster"],capture_output=True,text=True,check=True)
                    self.assertTrue(json.loads(check.stdout)["ok"])
                    plaintext=backup_offsite.decrypt_bytes(cipher_path,passfile,require_authenticated=True)
                    with tarfile.open(fileobj=io.BytesIO(plaintext),mode="r:gz") as archive:
                        for i,name in enumerate(d.INFRA_DATABASE_MEMBERS):
                            snap=sqlite3.connect(":memory:")
                            try:
                                snap.deserialize(archive.extractfile(name).read())
                                self.assertEqual(snap.execute("SELECT value FROM item").fetchone(),(i,))
                            finally: snap.close()
                del sources["etc/vps-control/state.json"]
                with self.assertRaises(ValueError): d.export_encrypted_archive(sources,connections,"x86_64","node.example.test",b"synthetic-password")
            finally:
                for db in connections.values(): db.close()
                os.close(fd)

    def test_authenticated_streaming_disaster_high_compression_and_rejection(self):
        import hashlib
        import subprocess
        raw = self._build_minimal_archive()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            entries = {member.name: archive.extractfile(member).read() for member in archive}
        entries["etc/vps-control/usage.json"] = b"{}"
        elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
        entries["usr/local/bin/xray"] = bytes(elf)
        for name in ("app.py", "hosted.py", "remote.py", "web/index.html"):
            entries["opt/vps-control/" + name] = b"synthetic"
        for name in ("cert", "chain", "fullchain", "privkey"):
            for path in ("live/example.test/" + name + ".pem", "archive/example.test/" + name + "1.pem"):
                entries["etc/letsencrypt/" + path] = b"synthetic-cert"
        entries["etc/vps-control/state.json"] = json.dumps({"endpoint": "node.example.test", "private_key": "x", "users": [{"id": "synthetic"}], "monitor_enabled": True}).encode()
        entries["extra/padding"] = b"0" * (8 * 1024 * 1024)
        checks = {name: hashlib.sha256(data).hexdigest() for name, data in entries.items()
                  if name.startswith(("opt/vps-control/", "opt/infra/")) or name == "usr/local/bin/xray"}
        entries["meta/disaster.json"] = json.dumps({"schema": 1, "architecture": "x86_64", "sha256": checks}).encode()
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, data in entries.items():
                member = tarfile.TarInfo(name); member.size = len(data); archive.addfile(member, io.BytesIO(data))
        compressed = buffer.getvalue()
        self.assertLess(len(compressed), 20000)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp); password = folder / "password"; cipher = folder / "cipher"
            password.write_bytes(b"synthetic-password\n")
            backup_offsite.encrypt_bytes(compressed, password, cipher, authenticated=True)
            encrypted = cipher.read_bytes()
            report = backup_offsite.verify_authenticated_archive(io.BytesIO(encrypted), b"synthetic-password", "node.example.test")
            self.assertTrue(report["ok"] and report["disaster_bundle"])
            # Exercise the actual hosted handler over loopback using synthetic credentials.
            import base64, http.client
            from unittest.mock import patch
            authfile = folder / "admin-record"
            authfile.write_text(json.dumps(hosted.password_record("synthetic-admin")))
            session_cookie = "synthetic-session"; csrf = "synthetic-csrf"
            session_key = hashlib.sha256(session_cookie.encode()).hexdigest()
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), hosted.HostedHandler)
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            def post(data, headers):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    conn.request("POST", "/panel/api/disaster/verify", data, headers)
                    response = conn.getresponse(); return response.status, json.loads(response.read())
                finally: conn.close()
            headers = {"Host": "example.test", "Origin": "https://example.test", "X-Forwarded-Proto": "https",
                       "Content-Type": "application/octet-stream", "Cookie": hosted.COOKIE + "=" + session_cookie,
                       "X-CSRF-Token": csrf, "X-Admin-Password": base64.b64encode(b"synthetic-admin").decode(),
                       "X-Archive-Password": base64.b64encode(b"synthetic-password").decode()}
            try:
                with patch.object(hosted, "AUTH", authfile), patch.object(hosted, "ORIGIN", "https://example.test"), patch.dict(hosted.SESSIONS, {session_key: {"csrf": csrf, "expires": time.time()+60}}, clear=True), patch.dict(hosted.DISASTER_ATTEMPTS, {}, clear=True):
                    status, body = post(encrypted, headers)
                    self.assertEqual(status, 200); self.assertTrue(body["data"]["verified"])
                    self.assertEqual(post(encrypted, dict(headers, **{"X-CSRF-Token": "wrong"}))[0], 401)
                    with patch.object(hosted, "DISASTER_LIMIT", 10):
                        self.assertEqual(post(encrypted, headers)[0], 413)
                    with hosted.DISASTER_LOCK:
                        self.assertEqual(post(encrypted, headers)[0], 429)
                    bad_admin = dict(headers, **{"X-Admin-Password": base64.b64encode(b"wrong-admin").decode()})
                    for _ in range(5): self.assertEqual(post(encrypted, bad_admin)[0], 401)
                    self.assertEqual(post(encrypted, headers)[0], 429)
                    hosted.DISASTER_ATTEMPTS.clear()
                    bad_archive = dict(headers, **{"X-Archive-Password": base64.b64encode(b"wrong-archive").decode()})
                    for _ in range(5): self.assertEqual(post(encrypted, bad_archive)[0], 400)
                    self.assertEqual(post(encrypted, headers)[0], 429)
                    hosted.DISASTER_ATTEMPTS.clear()
                    self.assertEqual(post(encrypted, headers)[0], 200)
                    import socket
                    disconnected = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
                    request_headers = dict(headers, **{"Content-Length": str(len(encrypted))})
                    request = "POST /panel/api/disaster/verify HTTP/1.1\r\n" + "".join(k + ": " + v + "\r\n" for k, v in request_headers.items()) + "\r\n"
                    disconnected.sendall(request.encode() + encrypted[:8]); disconnected.shutdown(socket.SHUT_WR)
                    while disconnected.recv(4096): pass
                    disconnected.close()
                    hosted.DISASTER_ATTEMPTS.clear()
                    self.assertEqual(post(encrypted, headers)[0], 200)
            finally:
                server.shutdown(); server.server_close(); thread.join(timeout=5)
            for damaged in (encrypted[:-20], encrypted[:-1] + bytes([encrypted[-1] ^ 1])):
                with self.assertRaises(ValueError):
                    backup_offsite.verify_authenticated_archive(io.BytesIO(damaged), b"synthetic-password", "node.example.test")
            # The child starts after fixture generation and reports its own and reaped child maxima separately.
            code = """import json,resource,sys
sys.path[:0] = [sys.argv[2], sys.argv[3]]
import backup_offsite as b
with open(sys.argv[1], 'rb') as source: report=b.verify_authenticated_archive(source,b'synthetic-password','node.example.test')
print(json.dumps({'ok':report['ok'],'self_maxrss':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'children_maxrss':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}))"""
            result = subprocess.run([sys.executable, "-B", "-c", code, str(cipher), str(BACKUP_DIR), str(CONTROL_DIR)], capture_output=True, text=True, check=True)
            measurement = json.loads(result.stdout)
            self.assertTrue(measurement["ok"])
            self.assertGreater(measurement["self_maxrss"], 0)
            import shutil
            runtime = folder / "runtime"; runtime.mkdir()
            for name in release_manifest.panel_runtime_files():
                target = runtime / name; target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(CONTROL_DIR / name, target)
            isolated_code = """import io,json,sys
sys.path.insert(0,sys.argv[1]); import disaster_archive as d
with open(sys.argv[2],'rb') as f: raw=f.read()
report=d.verify_authenticated_archive(io.BytesIO(raw),b'synthetic-password','node.example.test')
preview=d.sanitized_preview(report)
try: d.verify_authenticated_archive(io.BytesIO(raw[:-1]+bytes([raw[-1]^1])),b'synthetic-password','node.example.test')
except ValueError: rejected=True
else: rejected=False
print(json.dumps({'preview':preview,'rejected':rejected,'module':d.__file__}))"""
            isolated = subprocess.run([sys.executable, "-B", "-I", "-c", isolated_code, str(runtime), str(cipher)], cwd=folder, capture_output=True, text=True, check=True)
            isolated_result = json.loads(isolated.stdout)
            self.assertTrue(isolated_result["preview"]["verified"] and isolated_result["rejected"])
            self.assertEqual(Path(isolated_result["module"]), runtime / "disaster_archive.py")
            print("ISOLATED_VERIFY_RSS", json.dumps(measurement), flush=True)

    def test_verify_archive_rejects_missing_helper_sudoers_and_partial_admin_and_blocks_rotation(self):
        good = self._build_minimal_archive()
        good_report = backup_offsite.verify_archive(good)
        self.assertTrue(good_report["ok"], good_report)

        for missing in ("usr/local/sbin/vps-control-helper", "etc/sudoers.d/vps-control-web"):
            with self.subTest(missing=missing):
                bad = self._build_minimal_archive(omit=(missing,))
                rep = backup_offsite.verify_archive(bad)
                self.assertFalse(rep["ok"])
                self.assertIn(missing, rep["missing_required"])

        for empty_member in ("usr/local/sbin/vps-control-helper", "etc/sudoers.d/vps-control-web"):
            with self.subTest(empty=empty_member):
                bad = self._build_minimal_archive(overrides={empty_member: b""})
                rep = backup_offsite.verify_archive(bad)
                self.assertFalse(rep["ok"])

        for label, admin_obj in (
            ("salt_only", {"salt": "ab" * 16}),
            ("hash_only", {"hash": "cd" * 64}),
            ("non_hex_salt", {"salt": "not-hex!", "hash": "cd" * 64}),
            ("empty_values", {"salt": "", "hash": ""}),
        ):
            with self.subTest(admin=label):
                bad = self._build_minimal_archive(
                    overrides={"var/lib/vps-web/admin.json": json.dumps(admin_obj).encode()}
                )
                rep = backup_offsite.verify_archive(bad)
                self.assertFalse(rep["schema_checks"]["admin_has_password_hash"])
                self.assertFalse(rep["ok"])

        # Incomplete archive must be rejected before rotating existing current backup
        target = self.root / "offsite-test-current.tar.gz.enc"
        passfile = self.root / "rotate.pass"
        passfile.write_text("fixture-pass\n")
        backup_offsite.save_current(good, passfile, target, authenticated=False)
        before_bytes = target.read_bytes()
        tag = backup_offsite.hashlib.sha256(b"a").hexdigest()[:16]
        real_target = self.root / f"offsite-{tag}-current.tar.gz.enc"
        real_target.write_bytes(before_bytes)
        bad_missing_helper = self._build_minimal_archive(omit=("usr/local/sbin/vps-control-helper",))
        argv = ["backup_offsite.py", "create", "--host-id", "a", "--passfile", str(passfile)]
        with patch.object(backup_offsite, "LOCAL_DIR", self.root), patch.object(sys, "argv", argv), \
                patch.object(backup_offsite, "load_host", return_value={"id": "a", "host": "192.0.2.10"}), \
                patch.object(backup_offsite, "ssh_fetch_remote_tar", return_value=b""), \
                patch.object(backup_offsite, "merge_local_metadata", return_value=bad_missing_helper):
            with self.assertRaisesRegex(RuntimeError, "预检未通过"):
                backup_offsite.main()
        self.assertEqual(real_target.read_bytes(), before_bytes)

    def test_restore_service_includes_bbr_sysctl_and_reads_back_kernel_params(self):
        restore_src = (BACKUP_DIR / "restore_service.py").read_text(encoding="utf-8")
        self.assertIn("etc/sysctl.d/99-vps-control-bbr.conf", restore_src)
        self.assertEqual(restore_service.BBR_SYSCTL, "etc/sysctl.d/99-vps-control-bbr.conf")

        conf = self.root / "99-vps-control-bbr.conf"
        conf.write_text(
            "# BBR tuning\n"
            "net.core.default_qdisc = fq\n"
            "net.ipv4.tcp_congestion_control = bbr\n"
            "net.ipv4.tcp_rmem = 4096 87380 16777216\n"
            "net.ipv4.tcp_ecn = 0\n",
            encoding="utf-8",
        )
        parsed = restore_service.parse_sysctl_conf(conf.read_text(encoding="utf-8"))
        self.assertEqual(parsed, {
            "net.core.default_qdisc": "fq",
            "net.ipv4.tcp_congestion_control": "bbr",
            "net.ipv4.tcp_rmem": "4096 87380 16777216",
            "net.ipv4.tcp_ecn": "0",
        })

        actual_map = {
            "net.core.default_qdisc": b"fq\n",
            "net.ipv4.tcp_congestion_control": b"bbr\n",
            "net.ipv4.tcp_rmem": b"4096\t87380\t16777216\n",
            "net.ipv4.tcp_ecn": b"0\n",
        }

        def fake_run(*args, **kwargs):
            if args[:2] == ("sysctl", "-p"):
                return type("Res", (), {"stdout": b"", "returncode": 0})()
            if args[:2] == ("sysctl", "-n"):
                return type("Res", (), {"stdout": actual_map[args[2]], "returncode": 0})()
            raise AssertionError(f"unexpected cmd: {args}")

        with patch.object(restore_service, "run", side_effect=fake_run):
            res = restore_service.apply_and_verify_bbr_sysctl(conf)
        self.assertTrue(res["applied"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["params"]["net.ipv4.tcp_rmem"]["actual"], "4096 87380 16777216")

        actual_map["net.ipv4.tcp_congestion_control"] = b"cubic\n"
        with patch.object(restore_service, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "回读不匹配"):
                restore_service.apply_and_verify_bbr_sysctl(conf)

    def test_update_panel_verifies_pages_and_subscription_before_cleanup_and_on_rollback(self):
        token = "A" * 43
        uid = "11111111-1111-1111-1111-111111111111"
        state_file = self.root / "state.json"
        state_file.write_text(json.dumps({
            "endpoint": "node.example.com",
            "users": [
                {"id": "disabled-u", "enabled": False, "subscription_token": "B" * 43},
                {"id": uid, "enabled": True, "subscription_token": token},
            ],
        }), encoding="utf-8")

        import base64
        vless_body = f"vless://{uid}@node.example.com:443?security=reality#n\n".encode()
        responses = {
            "/": (200, b"<html>home</html>"),
            "/robots.txt": (200, b"User-agent: *\nDisallow: /\n"),
            "/home-theme.js": (200, b"'use strict';\n"),
            "/theme-controls.js": (200, b"'use strict';\n"),
            "/home.css": (200, b":root{}\n"),
            "/home.js": (200, b"'use strict';\n"),
            "/api/public/home-ui": (200, json.dumps({"ok": True, "data": {"show_panel_entry": True}}).encode()),
            "/panel/login": (200, b"<html>login</html>"),
            "/sub-assets/sub.js": (200, b"'use strict';\n"),
            "/sub-assets/shadowrocket.conf": (200, b"[Rule]\nFINAL,PROXY\n"),
            f"/sub/{token}": (200, b'<html><script id="sub-data">{}</script></html>'),
            f"/sub/{token}?format=vless": (200, vless_body),
            f"/sub/{token}?format=shadowrocket": (200, base64.b64encode(vless_body)),
            f"/sub/{token}?format=mihomo": (200, json.dumps({"proxies": [{"name": "n", "uuid": uid}]}).encode()),
            f"/sub/{token}?format=singbox": (200, json.dumps({"outbounds": [{"uuid": uid}]}).encode()),
            f"/sub/{token}?format=sr-rules": (200, b"[Rule]\nDOMAIN,example.cn,DIRECT\nFINAL,PROXY\n"),
        }

        accept_seen = []
        def fake_fetch(domain, path, timeout=5, accept=None):
            if path == f"/sub/{token}":
                accept_seen.append(accept)
            return responses.get(path, (404, b"not found"))

        res = update_panel.verify_panel_and_subscription(
            "example.com", state_file, fetcher=fake_fetch, attempts=1, panel_root=CONTROL_DIR
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["subscription_verified"])
        self.assertTrue(res["portal_verified"])
        self.assertEqual(accept_seen, ["text/html"])
        self.assertIn("/ui-prefs.js", res["assets_checked"])
        self.assertIn("/sub-assets/sub.js", res["pages_checked"])
        self.assertIn("/api/public/home-ui", res["pages_checked"])
        self.assertEqual(res["formats_checked"], ["vless", "shadowrocket", "mihomo", "singbox", "sr-rules"])
        # Ensure token is never leaked in verification output
        self.assertNotIn(token, json.dumps(res))

        # Vault regression verification via vault_domain
        responses["/alive"] = (200, b'"2026-12-21T11:26:19Z"')
        res_v = update_panel.verify_panel_and_subscription(
            "example.com", state_file, fetcher=fake_fetch, attempts=1, vault_domain="vault.example.com"
        )
        self.assertTrue(res_v["vault_verified"])
        self.assertEqual(res_v["vault_domain"], "vault.example.com")
        responses["/alive"] = (502, b"bad gateway")
        with self.assertRaisesRegex(RuntimeError, "密码库复验失败"):
            update_panel.verify_panel_and_subscription(
                "example.com", state_file, fetcher=fake_fetch, attempts=1, vault_domain="vault.example.com",
                vault_attempts=2, vault_sleep_seconds=0.0,
            )
        responses["/alive"] = (200, b"not-json")
        with self.assertRaisesRegex(RuntimeError, "非合法 JSON"):
            update_panel.verify_panel_and_subscription(
                "example.com", state_file, fetcher=fake_fetch, attempts=1, vault_domain="vault.example.com",
                vault_attempts=2, vault_sleep_seconds=0.0,
            )
        # P1-9: Transient vault_domain /alive failure recovers within 4 retries
        vault_calls = {"n": 0}
        def flaky_vault_fetch(domain, path, timeout=5):
            if domain == "vault.example.com" and path == "/alive":
                vault_calls["n"] += 1
                if vault_calls["n"] < 3:
                    return (502, b"restarting")
                return (200, b'"2026-12-21T11:26:19Z"')
            return responses.get(path, (404, b"not found"))
        res_retry = update_panel.verify_panel_and_subscription(
            "example.com", state_file, fetcher=flaky_vault_fetch, attempts=1,
            vault_domain="vault.example.com", vault_attempts=4, vault_sleep_seconds=0.0,
        )
        self.assertTrue(res_retry["vault_verified"])
        self.assertEqual(vault_calls["n"], 3)

        # P1-9: Rollback verification with vault_warning_only=True records warning without failing panel rollback
        responses["/alive"] = (503, b"vault down")
        res_rb = update_panel.verify_panel_and_subscription(
            "example.com", state_file, fetcher=fake_fetch, attempts=1,
            vault_domain="vault.example.com", vault_attempts=2, vault_sleep_seconds=0.0, vault_warning_only=True,
        )
        self.assertTrue(res_rb["ok"])
        self.assertFalse(res_rb["vault_verified"])
        self.assertIn("vault_warning", res_rb)
        self.assertIn("vault_warning_only=True", update_panel.REMOTE)
        self.assertIn("rollback_mode=True", update_panel.REMOTE)

        # P1-5: rollback_mode=True succeeds against a pre-Batch-3 backend lacking new endpoints & ui-prefs.js
        legacy_responses = {
            "/": (200, b"<html>old home</html>"),
            "/panel/login": (200, b"<html>old login</html>"),
            "/sub-assets/shadowrocket.conf": (200, b"[Rule]\nFINAL,PROXY\n"),
            f"/sub/{token}?format=vless": (200, vless_body),
            f"/sub/{token}?format=shadowrocket": (200, base64.b64encode(vless_body)),
            f"/sub/{token}?format=mihomo": (200, json.dumps({"proxies": [{"name": "n", "uuid": uid}]}).encode()),
            f"/sub/{token}?format=singbox": (200, json.dumps({"outbounds": [{"uuid": uid}]}).encode()),
        }
        def legacy_fetch(domain, path, timeout=5, accept=None):
            return legacy_responses.get(path, (404, b"not found"))

        with tempfile.TemporaryDirectory() as old_panel_dir:
            res_legacy_rb = update_panel.verify_panel_and_subscription(
                "example.com", state_file, fetcher=legacy_fetch, attempts=1,
                panel_root=Path(old_panel_dir), rollback_mode=True,
            )
        self.assertTrue(res_legacy_rb["ok"])
        self.assertTrue(res_legacy_rb["rollback_mode"])
        self.assertEqual(res_legacy_rb["formats_checked"], ["vless", "shadowrocket", "mihomo", "singbox"])
        self.assertEqual(res_legacy_rb["assets_checked"], [])
        self.assertIsNone(update_panel.resolve_vault_domain("example.com"))
        self.assertEqual(update_panel.resolve_vault_domain("example.com", "vault.example.com"), "vault.example.com")
        self.assertIsNone(update_panel.resolve_vault_domain("example.com", "vault.example.com", skip_vault_check=True))
        with self.assertRaises(ValueError):
            update_panel.resolve_vault_domain("example.com", "bad;id")

        # Broken mihomo subscription must fail verification
        responses[f"/sub/{token}?format=mihomo"] = (500, b"error")
        with self.assertRaisesRegex(RuntimeError, "订阅复验失败"):
            update_panel.verify_panel_and_subscription("example.com", state_file, fetcher=fake_fetch, attempts=1)

        # Remote script must parse cleanly, verify subscription before cleaning old backups and re-verify after rollback
        import ast
        ast.parse(update_panel.REMOTE)
        self.assertIn("verify_panel_and_subscription", update_panel.REMOTE)
        self.assertIn("rollback_verified", update_panel.REMOTE)
        verify_idx = update_panel.REMOTE.index("verify_panel_and_subscription(")
        cleanup_idx = update_panel.REMOTE.index("vps-panel-update-*")
        self.assertLess(verify_idx, cleanup_idx)

    def test_full_stack_infra_and_hardening_backup_verify_payload_and_stage(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Create real valid SQLite database for Vaultwarden
            vw_db = td_path / "vw.sqlite3"
            conn = sqlite3.connect(str(vw_db))
            conn.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT)")
            conn.execute("INSERT INTO meta VALUES ('ok', '1')")
            conn.commit()
            conn.close()

            infra_files = {
                "opt/infra/docker-compose.yml": b"services:\n  caddy:\n    image: caddy:2-alpine\n",
                "opt/infra/.env": b"VW_SIGNUPS_ALLOWED=false\n",
                "opt/infra/.backup-passphrase": b"secret-pass\n",
                "opt/infra/backup-infra.sh": b"#!/bin/sh\necho ok\n",
                "opt/infra/caddy/Caddyfile": b"vault.example.com { reverse_proxy vaultwarden:80 }\n",
                "opt/infra/vaultwarden/data/db.sqlite3": vw_db.read_bytes(),
            }
            hardening_files = {
                "etc/nginx/conf.d/vault-acme.conf": b"server { listen 80; server_name vault.example.com; }\n",
                "etc/nftables.conf": b"table inet vps_filter {}\n",
                "etc/gai.conf": b"precedence ::ffff:0:0/96 100\n",
                "etc/docker/daemon.json": b'{"log-driver":"json-file"}\n',
                "etc/fail2ban/jail.d/sshd.local": b"[sshd]\nenabled = true\n",
                "etc/systemd/system/infra-backup.service": b"[Unit]\nDescription=test\n[Service]\nType=oneshot\nExecStart=/opt/infra/backup-infra.sh\n",
                "etc/systemd/system/infra-backup.timer": b"[Unit]\nDescription=test\n[Timer]\nOnCalendar=daily\n",
            }
            inv = {
                "captured_at_utc": "2026-12-19T03:30:00Z",
                "infra_present": True,
                "present_files": ["/etc/gai.conf"],
                "services": {
                    "nginx": "active",
                    "vps-web": "active",
                    "vps-xray": "active",
                    "docker": "active",
                    "nftables": "active",
                    "fail2ban": "active",
                    "unattended-upgrades": "active",
                    "infra-backup.timer": "active",
                },
            }
            base_overrides = {
                **infra_files,
                **hardening_files,
                "meta/vps-inventory.json": json.dumps(inv).encode(),
            }
            raw_tgz = self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=base_overrides)
            merged = backup_offsite.merge_local_metadata(raw_tgz, "192.0.2.10")
            rep = backup_offsite.verify_archive(merged)
            self.assertTrue(rep["ok"], rep)
            self.assertTrue(rep["schema_checks"]["infra_stack_complete"])
            self.assertTrue(rep["schema_checks"]["security_hardening_complete"])
            self.assertTrue(rep["schema_checks"]["dns_has_site_and_node_records"])

            # Fail-closed when required infra/hardening components are missing or SQLite is corrupt
            for missing_name in (
                "opt/infra/caddy/Caddyfile",
                "etc/nginx/conf.d/vault-acme.conf",
                "etc/nftables.conf",
                "etc/fail2ban/jail.d/sshd.local",
                "opt/infra/vaultwarden/data/db.sqlite3",
                "opt/infra/.env",
                "opt/infra/backup-infra.sh",
                "etc/systemd/system/infra-backup.timer",
            ):
                with self.subTest(missing=missing_name):
                    bad_raw = self._build_minimal_archive(omit=("meta/dns-records.json", missing_name), overrides={k: v for k, v in base_overrides.items() if k != missing_name})
                    bad_merged = backup_offsite.merge_local_metadata(bad_raw, "192.0.2.10")
                    bad_rep = backup_offsite.verify_archive(bad_merged)
                    self.assertFalse(bad_rep["ok"])

            corrupt_overrides = dict(base_overrides)
            corrupt_overrides["opt/infra/vaultwarden/data/db.sqlite3"] = b"not-a-sqlite-file"
            corrupt_merged = backup_offsite.merge_local_metadata(
                self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=corrupt_overrides),
                "192.0.2.10",
            )
            self.assertFalse(backup_offsite.verify_archive(corrupt_merged)["ok"])

            # Build offline payload and test restore_service.check_infra_target + stage_infra_stack
            passfile = td_path / "backup-passphrase.txt"
            passfile.write_text("full-stack-pass-123\n")
            enc_path = td_path / "full.tar.gz.enc"
            backup_offsite.encrypt_bytes(merged, passfile, enc_path)
            with patch.object(app, "DATA", td_path), \
                    patch.object(app, "original_admin_password", return_value="InitPass1234"):
                payload = rehearse_restore.build_payload(enc_path, b"FAKE-XRAY")

            work = td_path / "work"
            work.mkdir()
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as ptf:
                ptf.extractall(work, filter="data")
                pnames = set(ptf.getnames())
            self.assertIn("infra/opt/infra/docker-compose.yml", pnames)
            self.assertIn("infra/opt/infra/.env", pnames)
            self.assertIn("infra/opt/infra/vaultwarden/data/db.sqlite3", pnames)
            self.assertIn("snapshot/etc/nginx/conf.d/vault-acme.conf", pnames)
            self.assertIn("snapshot/etc/nftables.conf", pnames)
            self.assertIn("snapshot/etc/gai.conf", pnames)

            fake_root = td_path / "root"
            (fake_root / "etc/systemd/system").mkdir(parents=True)
            for unit_name in ("infra-backup.service", "infra-backup.timer"):
                (fake_root / "etc/systemd/system" / unit_name).write_bytes(hardening_files[f"etc/systemd/system/{unit_name}"])

            self.assertTrue(restore_service.check_infra_target(work, fake_root))
            with patch.object(restore_service, "run") as mock_run:
                self.assertTrue(restore_service.stage_infra_stack(work, fake_root))
            mock_run.assert_called_once()
            self.assertEqual((fake_root / "opt/infra/.env").stat().st_mode & 0o777, 0o600)
            self.assertEqual((fake_root / "opt/infra/.backup-passphrase").stat().st_mode & 0o777, 0o600)
            self.assertEqual((fake_root / "opt/infra/backup-infra.sh").stat().st_mode & 0o777, 0o700)
            self.assertTrue((fake_root / "opt/infra/backups").is_dir())
            self.assertFalse((fake_root / "opt/infra/rustdesk").exists())
            # Second check refuses overwriting existing /opt/infra
            with self.assertRaisesRegex(ValueError, "已有 /opt/infra"):
                restore_service.check_infra_target(work, fake_root)

    def test_restore_service_compose_fallback_18080_18443_check_and_partial_failure_rollback(self):
        # 1) compose_command prefers docker compose v2, falls back to docker-compose v1
        with patch.object(restore_service.subprocess, "run", return_value=restore_service.subprocess.CompletedProcess([], 0, "v2", "")):
            self.assertEqual(restore_service.compose_command(), ["docker", "compose"])
        with patch.object(restore_service.subprocess, "run", return_value=restore_service.subprocess.CompletedProcess([], 1, "", "unknown")), \
                patch.object(restore_service.shutil, "which", return_value="/usr/bin/docker-compose"):
            self.assertEqual(restore_service.compose_command(), ["docker-compose"])

        # 2) check_empty verifies 18000, 18080, and 18443 ports
        bound_ports = []
        class _FakeSock:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def setsockopt(self, *a): pass
            def bind(self, addr):
                bound_ports.append(addr[1])
                if addr[1] == 18443:
                    raise OSError(restore_service.errno.EADDRINUSE, "in use")

        with patch.object(restore_service.os, "geteuid", return_value=0), \
                patch.object(restore_service.platform, "freedesktop_os_release", return_value={"PRETTY_NAME": "Debian GNU/Linux 13"}), \
                patch.object(restore_service.Path, "exists", return_value=False), \
                patch.object(restore_service.socket, "socket", return_value=_FakeSock()):
            with self.assertRaisesRegex(ValueError, "18443"):
                restore_service.check_empty(check_ports=True)
        self.assertIn(18000, bound_ports)
        self.assertIn(18080, bound_ports)
        self.assertIn(18443, bound_ports)

        # 3a) Legacy Caddy mode: start_infra_stack sets compose_attempted before up -d, checks 18080 & 18443
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "opt/infra").mkdir(parents=True)
            (root / "opt/infra/docker-compose.yml").write_text(
                "services:\n  caddy:\n    container_name: infra-caddy\n  vaultwarden:\n    container_name: infra-vaultwarden\n",
                encoding="utf-8",
            )
            (root / "etc/systemd/system").mkdir(parents=True)
            (root / "etc/systemd/system/infra-backup.timer").write_text("[Timer]\n", encoding="utf-8")

            infra_state = {"compose_attempted": False}
            seen_ports = []

            class _Conn:
                def __enter__(self): return self
                def __exit__(self, *a): return False

            def fake_connect(addr, timeout=0.5):
                seen_ports.append(addr[1])
                if addr[1] == 18443:
                    raise OSError("18443 refused")
                return _Conn()

            with patch.object(restore_service, "run"), \
                    patch.object(restore_service, "compose_command", return_value=["docker", "compose"]), \
                    patch.object(restore_service.socket, "create_connection", side_effect=fake_connect), \
                    patch.object(restore_service.time, "sleep"), \
                    patch.object(restore_service.time, "monotonic", side_effect=[0, 1, 0, 1, 30]):
                with self.assertRaisesRegex(RuntimeError, "18443"):
                    restore_service.start_infra_stack(root, state=infra_state)
            # Crucial invariant: compose_attempted MUST be True even though start_infra_stack raised
            self.assertTrue(infra_state["compose_attempted"])
            self.assertEqual(infra_state["mode"], "caddy")
            self.assertIn(18080, seen_ports)
            self.assertIn(18443, seen_ports)

            # 3b) Unified zero-Caddy (nginx) mode: probes 127.0.0.1:18000/alive + verifies infra-vaultwarden
            (root / "opt/infra/docker-compose.yml").write_text(
                "services:\n  vaultwarden:\n    container_name: infra-vaultwarden\n    ports:\n      - '127.0.0.1:18000:80'\n",
                encoding="utf-8",
            )
            ng_state = {"compose_attempted": False}
            alive_ports = []

            class _AliveHTTP:
                def __init__(self, host, port=80, timeout=2):
                    alive_ports.append(port)
                def request(self, method, path):
                    self.path = path
                def getresponse(self):
                    return type("_Resp", (), {"status": 200, "read": lambda _s, *a: b'"2026-12-21T11:26:19Z"'})()
                def close(self):
                    pass

            with patch.object(restore_service, "run"), \
                    patch.object(restore_service, "compose_command", return_value=["docker", "compose"]), \
                    patch.object(restore_service.http.client, "HTTPConnection", _AliveHTTP), \
                    patch.object(restore_service, "verify_infra_containers", return_value={"infra-vaultwarden": {"state": "running", "health": "healthy"}}) as mock_vic, \
                    patch.object(restore_service.subprocess, "run", return_value=restore_service.subprocess.CompletedProcess([], 0, "", "")):
                self.assertTrue(restore_service.start_infra_stack(root, enable_backup_timer=False, state=ng_state))
            self.assertEqual(ng_state["mode"], "nginx")
            self.assertEqual(ng_state["vault_https_port"], 443)
            self.assertEqual(alive_ports, [18000])
            mock_vic.assert_called_once_with(required=("infra-vaultwarden",))

            # Verify rollback branch in restore() invokes compose down --remove-orphans BEFORE rmtree('/opt/infra')
            src = Path(restore_service.__file__).read_text(encoding="utf-8")
            down_idx = src.index("down', '--remove-orphans'")
            rm_idx = src.index("shutil.rmtree('/opt/infra'")
            self.assertIn("infra_state.get('compose_attempted')", src)
            self.assertLess(down_idx, rm_idx)

        # 4) local_vault_https_ready checks /alive JSON (default port 443 for unified nginx mode)
        class _VaultConn:
            def __init__(self, host, timeout=5):
                self.host = host
            def request(self, method, path, headers=None):
                self.path = path
            def getresponse(self):
                return type("_Resp", (), {"status": 200, "read": lambda _s, *a: b'"2026-12-21T11:26:19Z"'})()
            def close(self):
                pass

        with patch.object(restore_service.http.client, "HTTPSConnection", _VaultConn):
            restore_service.local_vault_https_ready("vault.example.com")
            restore_service.local_vault_https_ready("vault.example.com", port=18443)

    def test_blind_review_dual_mode_rehearsal_verify_deploy_and_p2_guards(self):
        import sqlite3
        import deploy_web
        import restore_on_target

        # P0-4: restore_on_target.verify_isolated_infra_routing supports both caddy and nginx modes
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            conf_d = root / "conf.d"
            conf_d.mkdir()
            compose = root / "docker-compose.yml"

            # Legacy Caddy mode
            compose.write_text("services:\n  caddy:\n    container_name: infra-caddy\n  vaultwarden:\n    container_name: infra-vaultwarden\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "vault-acme.conf"):
                restore_on_target.verify_isolated_infra_routing(
                    compose, "vault.example.com 127.0.0.1:18443;", domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                )
            (conf_d / "vault-acme.conf").write_text("server {}\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "127.0.0.1:18443"):
                restore_on_target.verify_isolated_infra_routing(
                    compose, "vault.example.com 127.0.0.1:8443;", domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                )
            self.assertEqual(
                restore_on_target.verify_isolated_infra_routing(
                    compose, "vault.example.com 127.0.0.1:18443;", domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                ),
                "caddy",
            )

            # Unified zero-Caddy (nginx) mode
            compose.write_text("services:\n  vaultwarden:\n    container_name: infra-vaultwarden\n    ports:\n      - '127.0.0.1:18000:80'\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "vault.conf"):
                restore_on_target.verify_isolated_infra_routing(
                    compose, "vault.example.com 127.0.0.1:8443;", domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                )
            (conf_d / "vault.conf").write_text("server {}\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "127.0.0.1:8443"):
                restore_on_target.verify_isolated_infra_routing(
                    compose, "vault.example.com 127.0.0.1:18443;", domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                )
            self.assertEqual(
                restore_on_target.verify_isolated_infra_routing(
                    compose, "vault.example.com 127.0.0.1:8443;", domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                ),
                "nginx",
            )

            # P2-4: detect_infra_mode extracts vaultwarden port specifically inside vaultwarden block
            multi_compose = root / "multi-compose.yml"
            multi_compose.write_text(
                "services:\n"
                "  memos:\n"
                "    container_name: infra-memos\n"
                "    ports:\n"
                "      - '127.0.0.1:18020:5230'\n"
                "  vaultwarden:\n"
                "    container_name: infra-vaultwarden\n"
                "    ports:\n"
                "      - '127.0.0.1:18005:80'\n",
                encoding="utf-8",
            )
            self.assertEqual(restore_service.detect_infra_mode(multi_compose)["vault_backend_port"], 18005)

            # P1-8: backup_offsite.verify_archive zero-Caddy mode requires matching vault_domain cert bundle
            vw_db = root / "vw.sqlite3"
            conn = sqlite3.connect(str(vw_db))
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
            conn.commit()
            conn.close()
            vault_cert_files = {}
            for cname in ("cert", "chain", "fullchain", "privkey"):
                blob = f"vault-{cname}-pem".encode()
                vault_cert_files[f"etc/letsencrypt/live/vault.example.com/{cname}.pem"] = blob
                vault_cert_files[f"etc/letsencrypt/archive/vault.example.com/{cname}1.pem"] = blob
            zero_caddy_overrides = {
                "opt/infra/docker-compose.yml": b"services:\n  vaultwarden:\n    container_name: infra-vaultwarden\n    ports:\n      - '127.0.0.1:18000:80'\n",
                "opt/infra/.env": b"VW_SIGNUPS_ALLOWED=false\n",
                "opt/infra/backup-infra.sh": b"#!/bin/sh\necho ok\n",
                "opt/infra/vaultwarden/data/db.sqlite3": vw_db.read_bytes(),
                "etc/nginx/conf.d/vault.conf": b"server { listen 127.0.0.1:8443 ssl; server_name vault.example.com; ssl_certificate /etc/letsencrypt/live/vault.example.com/fullchain.pem; }\n",
                "etc/systemd/system/infra-backup.service": b"[Unit]\nDescription=t\n",
                "etc/systemd/system/infra-backup.timer": b"[Timer]\nOnCalendar=daily\n",
                "meta/vps-inventory.json": json.dumps({
                    "captured_at_utc": "2026-12-21T00:00:00Z",
                    "infra_present": True,
                    "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active", "docker": "active"},
                }).encode(),
                **vault_cert_files,
            }
            raw_zc = self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=zero_caddy_overrides)
            merged_zc = backup_offsite.merge_local_metadata(raw_zc, "192.0.2.10")
            self.assertTrue(backup_offsite.verify_archive(merged_zc)["ok"])

            # Missing vault cert fails zero-Caddy verify_archive
            missing_cert = {k: v for k, v in zero_caddy_overrides.items() if not k.startswith("etc/letsencrypt/live/vault.example.com/privkey")}
            raw_bad_zc = self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=missing_cert)
            merged_bad_zc = backup_offsite.merge_local_metadata(raw_bad_zc, "192.0.2.10")
            self.assertFalse(backup_offsite.verify_archive(merged_bad_zc)["ok"])

            # Mismatched vault archive cert fails zero-Caddy verify_archive
            mismatch_cert = dict(zero_caddy_overrides)
            mismatch_cert["etc/letsencrypt/archive/vault.example.com/fullchain1.pem"] = b"different"
            raw_mm_zc = self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=mismatch_cert)
            merged_mm_zc = backup_offsite.merge_local_metadata(raw_mm_zc, "192.0.2.10")
            self.assertFalse(backup_offsite.verify_archive(merged_mm_zc)["ok"])

        # P1-7: deploy_web.verify_or_resume forwards defer_infra_start=True
        fake_src = {"id": "src", "host": "198.51.100.1"}
        fake_tgt = {"id": "tgt", "host": "198.51.100.2"}
        with tempfile.TemporaryDirectory() as td:
            absent_journal = Path(td) / "no-journal.json"
            with patch.object(deploy_web, "grant_journal", return_value=absent_journal), \
                    patch.object(deploy_web, "verify", return_value={"infra_deferred": True}) as mock_verify:
                out = deploy_web.verify_or_resume(fake_src, fake_tgt, Path(td) / "a.enc", defer_infra_start=True)
            self.assertTrue(out["infra_deferred"])
            mock_verify.assert_called_once_with(
                fake_tgt, Path(td) / "a.enc", admin_password=None, disaster=False, defer_infra_start=True
            )

        # P2-1: remote._vault_cert_summary prefers Caddy 18443 when mode=="caddy" and active=True
        with patch.object(app.remote, "_local_tls_cert_summary", return_value={"source": "caddy", "days_left": 50.0}) as mock_caddy, \
                patch.object(app.remote, "_cert_summary_from_file", return_value={"source": "certbot", "days_left": 89.0}) as mock_le:
            summary_caddy = app.remote._vault_cert_summary("vault.example.com", mode="caddy", active=True)
            self.assertEqual(summary_caddy["source"], "caddy")
            mock_caddy.assert_called_once()
            summary_nginx = app.remote._vault_cert_summary("vault.example.com", mode="nginx", active=True)
            self.assertEqual(summary_nginx["source"], "certbot")
            mock_le.assert_called_once()

        # P2-3: remote website_presence detects leftover vault.conf / vault-acme.conf / apps-*.conf
        with tempfile.TemporaryDirectory() as td:
            fake_conf_d = Path(td) / "conf.d"
            fake_conf_d.mkdir()
            (fake_conf_d / "apps-memos.conf").write_text("server {}\n", encoding="utf-8")
            orig_path = app.remote.Path

            def _fake_path(p):
                if str(p) == "/etc/nginx/conf.d":
                    return fake_conf_d
                return orig_path(td) / "nonexistent" / str(p).lstrip("/")

            with patch.object(app.remote.os, "geteuid", return_value=0), \
                    patch.object(app.remote.subprocess, "run", return_value=app.remote.subprocess.CompletedProcess([], 0, "not-found\n", "")), \
                    patch.object(app.remote, "Path", side_effect=_fake_path):
                self.assertEqual(app.remote.run({"action": "website_presence"})["presence"], "unknown")

    def test_multi_app_ntfy_goatcounter_backup_verify_restore_and_isolated_routing(self):
        import sqlite3
        import restore_on_target
        import render_docker_app as rda

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def _make_sqlite(name: str) -> bytes:
                p = root / name
                c = sqlite3.connect(str(p))
                c.execute("CREATE TABLE t (k TEXT PRIMARY KEY)")
                c.commit()
                c.close()
                return p.read_bytes()

            vw_bytes = _make_sqlite("vw.sqlite3")
            ntfy_user_bytes = _make_sqlite("user.db")
            ntfy_cache_bytes = _make_sqlite("cache.db")
            gc_bytes = _make_sqlite("goatcounter.sqlite3")

            cert_files = {}
            for dom in ("vault.example.com", "notify.example.com", "stats.example.com"):
                for cname in ("cert", "chain", "fullchain", "privkey"):
                    blob = f"{dom}-{cname}-pem".encode()
                    cert_files[f"etc/letsencrypt/live/{dom}/{cname}.pem"] = blob
                    cert_files[f"etc/letsencrypt/archive/{dom}/{cname}1.pem"] = blob

            compose_txt = rda.render_compose_stack(["vaultwarden", "ntfy", "goatcounter"])
            vw_conf = rda.render_preset("vaultwarden")["nginx_conf"]
            ntfy_conf = rda.render_preset("ntfy")["nginx_conf"]
            gc_conf = rda.render_preset("goatcounter")["nginx_conf"]

            overrides = {
                "opt/infra/docker-compose.yml": compose_txt.encode(),
                "opt/infra/.env": b"BACKUP_PASSPHRASE=test\n",
                "opt/infra/backup-infra.sh": b"#!/bin/sh\necho ok\n",
                "opt/infra/vaultwarden/data/db.sqlite3": vw_bytes,
                "opt/infra/ntfy/lib/user.db": ntfy_user_bytes,
                "opt/infra/ntfy/cache/cache.db": ntfy_cache_bytes,
                "opt/infra/goatcounter/data/goatcounter.sqlite3": gc_bytes,
                "etc/nginx/conf.d/vault.conf": vw_conf.encode(),
                "etc/nginx/conf.d/apps-notify.conf": ntfy_conf.encode(),
                "etc/nginx/conf.d/apps-stats.conf": gc_conf.encode(),
                "etc/systemd/system/infra-backup.service": b"[Unit]\nDescription=t\n",
                "etc/systemd/system/infra-backup.timer": b"[Timer]\nOnCalendar=daily\n",
                "meta/vps-inventory.json": json.dumps({
                    "captured_at_utc": "2026-12-21T00:00:00Z",
                    "infra_present": True,
                    "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active", "docker": "active"},
                }).encode(),
                **cert_files,
            }
            raw = self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=overrides)
            merged = backup_offsite.merge_local_metadata(raw, "192.0.2.10")
            rep = backup_offsite.verify_archive(merged)
            self.assertTrue(rep["ok"], rep)
            self.assertEqual(
                rep["infra_cert_checks"],
                {"vault.example.com": True, "notify.example.com": True, "stats.example.com": True},
            )

            # Fail-closed when notify cert missing
            bad_missing_notify_cert = {k: v for k, v in overrides.items() if "live/notify.example.com/privkey" not in k}
            m1 = backup_offsite.merge_local_metadata(self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=bad_missing_notify_cert), "192.0.2.10")
            self.assertFalse(backup_offsite.verify_archive(m1)["ok"])

            # Fail-closed when ntfy user.db SQLite corrupt
            bad_ntfy_db = dict(overrides)
            bad_ntfy_db["opt/infra/ntfy/lib/user.db"] = b"corrupted-not-sqlite-data"
            m2 = backup_offsite.merge_local_metadata(self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=bad_ntfy_db), "192.0.2.10")
            self.assertFalse(backup_offsite.verify_archive(m2)["ok"])

            # P2-4: unrelated non-SQLite .db under /opt/infra/ is NOT falsely rejected,
            # while inventory-recorded infra_sqlite_files .db IS strictly validated
            custom_non_sqlite = dict(overrides)
            custom_non_sqlite["opt/infra/other/custom.db"] = b"NOT-A-SQLITE-CUSTOM-BINARY-HEADER-123456"
            m2b = backup_offsite.merge_local_metadata(self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=custom_non_sqlite), "192.0.2.10")
            self.assertTrue(backup_offsite.verify_archive(m2b)["ok"])

            tracked_corrupt = dict(custom_non_sqlite)
            tracked_corrupt["meta/vps-inventory.json"] = json.dumps({
                "captured_at_utc": "2026-12-21T00:00:00Z",
                "infra_present": True,
                "infra_sqlite_files": ["opt/infra/other/custom.db"],
                "services": {"nginx": "active", "vps-web": "active", "vps-xray": "active", "docker": "active"},
            }).encode()
            m2c = backup_offsite.merge_local_metadata(self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=tracked_corrupt), "192.0.2.10")
            self.assertFalse(backup_offsite.verify_archive(m2c)["ok"])

            # Fail-closed when apps-stats.conf missing while goatcounter is in Compose
            bad_missing_route = {k: v for k, v in overrides.items() if k != "etc/nginx/conf.d/apps-stats.conf"}
            m3 = backup_offsite.merge_local_metadata(self._build_minimal_archive(omit=("meta/dns-records.json",), overrides=bad_missing_route), "192.0.2.10")
            self.assertFalse(backup_offsite.verify_archive(m3)["ok"])

            # Verify restore_service.detect_infra_mode & start_infra_stack probe all 3 containers
            compose_path = root / "opt/infra/docker-compose.yml"
            compose_path.parent.mkdir(parents=True, exist_ok=True)
            compose_path.write_text(compose_txt, encoding="utf-8")
            mode_info = restore_service.detect_infra_mode(compose_path)
            self.assertEqual(mode_info["mode"], "nginx")
            self.assertEqual(mode_info["containers"], ("infra-vaultwarden", "infra-ntfy", "infra-goatcounter"))
            self.assertEqual(mode_info["ports"], (18000, 18081, 18082))

            probed = []
            class _MultiHTTP:
                def __init__(self, host, port=80, timeout=2):
                    self.port = port
                def request(self, method, path):
                    probed.append((self.port, path))
                    self.path = path
                def getresponse(self):
                    body = b'{"healthy":true}' if self.path == "/v1/health" else b'"ok"'
                    return type("_R", (), {"status": 200, "read": lambda _s, *a: body})()
                def close(self):
                    pass

            with patch.object(restore_service, "run"), \
                    patch.object(restore_service, "compose_command", return_value=["docker", "compose"]), \
                    patch.object(restore_service.http.client, "HTTPConnection", _MultiHTTP), \
                    patch.object(restore_service, "verify_infra_containers", return_value={}) as mock_vic:
                self.assertTrue(restore_service.start_infra_stack(root, enable_backup_timer=False, state={}))
            self.assertEqual(probed, [(18000, "/alive"), (18081, "/v1/health"), (18082, "/status")])
            mock_vic.assert_called_once_with(required=("infra-vaultwarden", "infra-ntfy", "infra-goatcounter"))

            # Verify restore_on_target.verify_isolated_infra_routing checks all apps-*.conf in Stream
            conf_d = root / "conf.d"
            conf_d.mkdir()
            (conf_d / "vault.conf").write_text(vw_conf, encoding="utf-8")
            (conf_d / "apps-notify.conf").write_text(ntfy_conf, encoding="utf-8")
            (conf_d / "apps-stats.conf").write_text(gc_conf, encoding="utf-8")
            full_stream = (
                "vault.example.com 127.0.0.1:8443;\n"
                "notify.example.com 127.0.0.1:8443;\n"
                "stats.example.com 127.0.0.1:8443;\n"
            )
            self.assertEqual(
                restore_on_target.verify_isolated_infra_routing(
                    compose_path, full_stream, domain="example.com", conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                ),
                "nginx",
            )
            with self.assertRaisesRegex(RuntimeError, "stats.example.com"):
                restore_on_target.verify_isolated_infra_routing(
                    compose_path, "vault.example.com 127.0.0.1:8443;\nnotify.example.com 127.0.0.1:8443;\n",
                    domain="example.com", conf_dir=conf_d, detect_fn=restore_service.detect_infra_mode,
                )

            # P1-1: node_only_upgrade secondary port check forwards extra_ports=extra_infra_ports
            rs_src = Path(restore_service.__file__).read_text(encoding="utf-8")
            self.assertIn(
                "check_empty(allow_node_upgrade=True, check_ports=True, wait_seconds=3.0, extra_ports=extra_infra_ports)",
                rs_src,
            )
            import errno as _errno
            class _FakeBindSock:
                def __init__(self, family):
                    self.family = family
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
                def setsockopt(self, *a):
                    pass
                def bind(self, addr):
                    if addr[1] == 18081:
                        raise OSError(_errno.EADDRINUSE, "in use")

            with patch.object(restore_service.os, "geteuid", return_value=0), \
                    patch.object(restore_service.platform, "freedesktop_os_release", return_value={"PRETTY_NAME": "Debian GNU/Linux 13 (trixie)"}), \
                    patch.object(restore_service.Path, "exists", return_value=False), \
                    patch.object(restore_service.socket, "socket", _FakeBindSock):
                with self.assertRaisesRegex(ValueError, "18081"):
                    restore_service.check_empty(
                        allow_node_upgrade=True, check_ports=True, wait_seconds=0.0, extra_ports=(18081, 18082)
                    )

            # P1-4: local_app_https_ready strictly requires HTTP 200 on /status (rejects 302/303)
            class _Status302HTTPS:
                def __init__(self, host, timeout=5):
                    self.host = host
                def request(self, method, path, headers=None):
                    pass
                def getresponse(self):
                    return type("_R", (), {"status": 302, "read": lambda _s, *a: b""})()
                def close(self):
                    pass

            with patch.object(restore_service.http.client, "HTTPSConnection", _Status302HTTPS), \
                    patch.object(restore_service.time, "sleep"):
                with self.assertRaisesRegex(RuntimeError, "stats.example.com"):
                    restore_service.local_app_https_ready("stats.example.com", "/status")

            # Verify rehearse_restore.build_payload allows apps-*.conf into snapshot/
            passfile = root / "backup-passphrase.txt"
            passfile.write_text("multi-app-pass-123\n", encoding="utf-8")
            enc_multi = root / "multi.tar.gz.enc"
            backup_offsite.encrypt_bytes(merged, passfile, enc_multi)
            with patch.object(app, "DATA", root), \
                    patch.object(app, "original_admin_password", return_value="InitPass1234"):
                payload = rehearse_restore.build_payload(enc_multi, b"FAKE-XRAY")
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as ptf:
                pnames = set(ptf.getnames())
            self.assertIn("snapshot/etc/nginx/conf.d/apps-notify.conf", pnames)
            self.assertIn("snapshot/etc/nginx/conf.d/apps-stats.conf", pnames)
            self.assertIn("infra/opt/infra/ntfy/lib/user.db", pnames)
            self.assertIn("infra/opt/infra/goatcounter/data/goatcounter.sqlite3", pnames)

    def test_disaster_archive_permission_roundtrip_and_post_addfile_growth(self):
        import disaster_archive as d
        import restore_transaction as tx
        import stat
        raw = self._build_minimal_archive()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            entries = {item.name: archive.extractfile(item).read() for item in archive}
        entries["etc/vps-control/usage.json"] = b"{}"
        entries["etc/vps-control/state.json"] = json.dumps({
            "endpoint": "node.example.test", "private_key": "x", "users": [{"id": "synthetic"}], "monitor_enabled": True,
        }).encode()
        elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
        entries["usr/local/bin/xray"] = bytes(elf)
        for name in ("app.py", "hosted.py", "remote.py", "web/index.html", "askpass.py"):
            entries["opt/vps-control/" + name] = b"synthetic"
        for kind in ("cert", "chain", "fullchain", "privkey"):
            for part in ("live/example.test/" + kind + ".pem", "archive/example.test/" + kind + "1.pem"):
                entries["etc/letsencrypt/" + part] = b"synthetic-cert"
        entries["opt/infra/backup-infra.sh"] = b"#!/bin/sh\n"
        # Pass explicit 3-tuples including dangerous bits (SUID/SGID/Sticky/world-writable) that must be stripped
        members = {}
        for k, v in entries.items():
            if k == "usr/local/bin/xray":
                members[k] = lambda v=v: (io.BytesIO(v), len(v), 0o4777)
            elif k == "opt/infra/backup-infra.sh":
                members[k] = lambda v=v: (io.BytesIO(v), len(v), 0o2777)
            elif k == "opt/vps-control/app.py":
                members[k] = lambda v=v: (io.BytesIO(v), len(v), 0o1666)
            else:
                members[k] = lambda v=v: v
        out = io.BytesIO()
        d._write_disaster_archive(out, members, {}, "x86_64")
        with tarfile.open(fileobj=io.BytesIO(out.getvalue()), mode="r:gz") as tf:
            modes = {m.name: m.mode for m in tf.getmembers()}
        self.assertEqual(modes["usr/local/bin/xray"], 0o755)
        self.assertEqual(modes["opt/vps-control/askpass.py"], 0o755)
        self.assertEqual(modes["opt/infra/backup-infra.sh"], 0o700)
        self.assertEqual(modes["opt/vps-control/app.py"], 0o644)
        self.assertEqual(modes["etc/nginx/conf.d/vps-site.conf"], 0o644)
        self.assertEqual(modes["etc/sudoers.d/vps-control-web"], 0o440)
        self.assertEqual(modes["etc/vps-control/state.json"], 0o600)
        self.assertEqual(modes["etc/letsencrypt/live/example.test/privkey.pem"], 0o600)
        # Verify round-trip through restore_transaction preserves modes (without partial opt/infra/ triggering full-infra check)
        members.pop("opt/infra/backup-infra.sh")
        out_clean = io.BytesIO()
        d._write_disaster_archive(out_clean, members, {}, "x86_64")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pw = root / "pw"; pw.write_bytes(b"perm-secret\n")
            enc = root / "perm.tar.gz.enc"
            backup_offsite.encrypt_bytes(out_clean.getvalue(), pw, enc, authenticated=True)
            for rel in ("usr/local/bin/xray", "opt/vps-control/app.py", "etc/vps-control/state.json"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
            written_modes = {}
            class ModeCheckBackend:
                def verify(self, *_a): return True
                def snapshot(self, *_a): return {}
                def verify_snapshot(self, *_a): return True
                def _write(self, name, val): written_modes[name] = val[1]
                def health(self, *_a): return True
                def rollback(self, *_a): pass
                def verify_rollback(self, *_a): return True
            with open(enc, "rb") as src:
                digest = tx._digest(src)
                res = tx.execute_authenticated_restore(
                    src, b"perm-secret", "node.example.test", digest,
                    "t1", "t1", ("usr/local/bin/xray", "opt/vps-control/app.py", "etc/vps-control/state.json"),
                    ModeCheckBackend(),
                )
            self.assertEqual(res["state"], "completed")
            self.assertEqual(written_modes, {"usr/local/bin/xray": 0o755, "opt/vps-control/app.py": 0o644, "etc/vps-control/state.json": 0o600})
        # External crafted archive with SUID / world-writable is force-rejected by validate_archive_members
        for bad_mode in (0o4755, 0o2755, 0o1755, 0o666):
            bad_item = tarfile.TarInfo("opt/vps-control/app.py")
            bad_item.size = 4; bad_item.mode = bad_mode
            with self.assertRaisesRegex(ValueError, "不安全权限"):
                list(d.validate_archive_members([bad_item]))
        # Post-addfile growth check rejects a stream that has trailing bytes beyond declared size
        growing = io.BytesIO(b"1234567890")
        with self.assertRaisesRegex(ValueError, "发生变化"):
            d._write_disaster_archive(io.BytesIO(), {"etc/vps-control/state.json": lambda: (growing, 5, 0o600)}, {}, "x86_64")

    def test_disaster_archive_json_root_validation_and_dynamic_cert_discovery(self):
        import disaster_archive as d
        # Non-dict JSON root must raise ValueError (not AttributeError)
        for bad_name, bad_payload in (
            ("etc/vps-control/state.json", b"[]"),
            ("meta/vps-inventory.json", b"null"),
            ("meta/vps-inventory.json", json.dumps({"services": ["bad"]}).encode()),
        ):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                info = tarfile.TarInfo(bad_name); info.size = len(bad_payload); info.mode = 0o600
                tf.addfile(info, io.BytesIO(bad_payload))
            with self.assertRaises(ValueError):
                d.verify_archive(buf.getvalue(), "node.example.test")
        # export_encrypted_archive preserves original ValueError on ciphertext size limit (not BrokenPipeError)
        with patch.object(d, "MAX_CIPHERTEXT_BYTES", 32):
            with self.assertRaisesRegex(ValueError, "超过大小限制"):
                d.export_encrypted_archive({"etc/vps-control/state.json": lambda: b"x" * 1024}, {}, "x86_64", "node.example.test", b"pw")
        # Dynamic certificate discovery finds custom app cert from apps-*.conf without requiring all 4 hardcoded domains,
        # and does not overwrite already-pinned archive callbacks.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runtime = ["app.py", "hosted.py", "remote.py", "web/index.html"]
            for name in ["usr/local/bin/xray"] + ["opt/vps-control/" + n for n in runtime]:
                p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b"synthetic")
            (root / "etc/nginx/conf.d").mkdir(parents=True, exist_ok=True)
            (root / "etc/nginx/conf.d/apps-blog.conf").write_text(
                "server_name blog.example.test; ssl_certificate /etc/letsencrypt/live/blog.example.test/fullchain.pem;",
                encoding="utf-8",
            )
            for dom in ("example.test", "blog.example.test"):
                live = root / "etc/letsencrypt/live" / dom; arch = root / "etc/letsencrypt/archive" / dom
                live.mkdir(parents=True); arch.mkdir(parents=True)
                for kind in ("cert", "chain", "fullchain", "privkey"):
                    (arch / (kind + "1.pem")).write_bytes(b"synthetic-" + kind.encode())
                    (live / (kind + ".pem")).symlink_to("../../archive/" + dom + "/" + kind + "1.pem")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                sources = d.collect_runtime_certificate_sources(fd, "example.test", runtime)
                self.assertIn("etc/letsencrypt/live/blog.example.test/fullchain.pem", sources)
                self.assertNotIn("etc/letsencrypt/live/notify.example.test/fullchain.pem", sources)
                # Pinned live and archive callbacks must be the exact same identity-checked closure
                self.assertIs(
                    sources["etc/letsencrypt/live/blog.example.test/cert.pem"],
                    sources["etc/letsencrypt/archive/blog.example.test/cert1.pem"],
                )
            finally:
                os.close(fd)

    def test_sqlite_wal_snapshot_closes_target_and_normalizes_in_place(self):
        import sqlite3
        import disaster_archive as d
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wal.sqlite3"
            conn = sqlite3.connect(db_path)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("CREATE TABLE t (k TEXT)")
                conn.execute("INSERT INTO t VALUES ('ok')")
                conn.commit()
                snap = d.snapshot_sqlite(conn)
                self.assertEqual(snap[18:20], b"\x01\x01")
                check = sqlite3.connect(":memory:")
                try:
                    check.deserialize(snap)
                    self.assertEqual(check.execute("SELECT k FROM t").fetchall(), [("ok",)])
                    self.assertEqual(check.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                finally:
                    check.close()
            finally:
                conn.close()

    def test_hosted_disaster_security_deadline_ratelimit_tickets_export_once_and_node_dash(self):
        import base64
        import hashlib
        import socket
        import disaster_archive as d

        def b64(val):
            return base64.b64encode(val if isinstance(val, bytes) else val.encode("utf-8")).decode("ascii")

        def build_cipher(folder, node_dom, pw=b"synthetic-secret"):
            raw = self._build_minimal_archive()
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
                entries = {item.name: archive.extractfile(item).read() for item in archive}
            entries["etc/vps-control/usage.json"] = b"{}"
            entries["etc/vps-control/state.json"] = json.dumps({
                "endpoint": node_dom, "private_key": "x", "users": [{"id": "synthetic"}], "monitor_enabled": True,
            }).encode()
            elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
            entries["usr/local/bin/xray"] = bytes(elf)
            for name in ("app.py", "hosted.py", "remote.py", "web/index.html"):
                entries["opt/vps-control/" + name] = b"synthetic"
            for kind in ("cert", "chain", "fullchain", "privkey"):
                for part in ("live/example.test/" + kind + ".pem", "archive/example.test/" + kind + "1.pem"):
                    entries["etc/letsencrypt/" + part] = b"synthetic-cert"
            sources = {k: (lambda v=v: v) for k, v in entries.items()}
            return sources, d.export_encrypted_archive(sources, {}, "x86_64", node_dom, pw)

        class LocalHosted(hosted.HostedHandler):
            def trusted(self): return self.client_address[0] == "127.0.0.1"
            def valid_origin(self, origin): return origin is None or origin.startswith("http://127.0.0.1:")
            def send(self, status, body, content_type="application/json", extra_headers=None):
                if getattr(self, "set_cookie", None):
                    self.set_cookie = self.set_cookie.replace("; Secure", "")
                return super().send(status, body, content_type, extra_headers=extra_headers)

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            auth = folder / "admin.json"
            app.remote.atomic(auth, hosted.password_record("InitPass1234"))
            sources_dash, cipher_dash = build_cipher(folder, "node-example.test")
            with cipher_dash:
                enc_dash = cipher_dash.read()
            sources_dot, cipher_dot = build_cipher(folder, "node.example.test")
            with cipher_dot:
                enc_dot = cipher_dot.read()

            sessions = {}
            cookies = []
            for i in range(3):
                c = f"sess-{i}"
                csrf = f"csrf-{i}"
                sessions[hashlib.sha256(c.encode()).hexdigest()] = {"csrf": csrf, "expires": time.time() + 3600}
                cookies.append((c, csrf))

            verify_calls = {"count": 0}
            real_verify = d.verify_authenticated_archive
            def counting_verify(*a, **kw):
                verify_calls["count"] += 1
                return real_verify(*a, **kw)

            def export_provider(pw, node_dom):
                return d.export_encrypted_archive(sources_dot, {}, "x86_64", node_dom, pw)

            with patch.object(app, "DATA", folder), \
                    patch.object(hosted, "AUTH", auth), \
                    patch.object(hosted, "SESSIONS", sessions), \
                    patch.object(hosted, "DISASTER_ATTEMPTS", {}), \
                    patch.object(hosted, "DISASTER_RESTORE_TICKETS", {}), \
                    patch.object(hosted, "ORIGIN", "https://example.test"), \
                    patch.object(hosted, "_disaster_export_provider", return_value=export_provider), \
                    patch.object(hosted, "_disaster_restore_provider", return_value=("target-x", object())):
                server = app.ThreadingHTTPServer(("127.0.0.1", 0), LocalHosted)
                t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    def req(path, body, sess_idx=0, admin_pw="InitPass1234", arch_pw=b"synthetic-secret", extra=None):
                        c, csrf = cookies[sess_idx]
                        hdrs = {
                            "Origin": base, "Cookie": f"{hosted.COOKIE}={c}", "X-CSRF-Token": csrf,
                            "X-Real-IP": "198.51.100.77",
                            "X-Admin-Password": b64(admin_pw), "X-Archive-Password": b64(arch_pw),
                        }
                        if body:
                            hdrs["Content-Type"] = "application/octet-stream"
                        if extra:
                            hdrs.update(extra)
                        r = urllib.request.Request(base + path, data=body, headers=hdrs, method="POST")
                        try:
                            with urllib.request.urlopen(r, timeout=15) as resp:
                                return resp.status, dict(resp.headers), resp.read()
                        except urllib.error.HTTPError as e:
                            return e.code, dict(e.headers), e.read()

                    # P2-4: node-example.test prefix accepted by hosted disaster_verify
                    st, _, raw_body = req("/panel/api/disaster/verify", enc_dash, sess_idx=0)
                    self.assertEqual(st, 200)
                    ticket = json.loads(raw_body)["data"]["restore"]["ticket"]
                    self.assertIn("csrf-0", hosted.DISASTER_RESTORE_TICKETS)

                    # P1-2: failed auth on verify must NOT wipe existing valid restore ticket
                    st_bad, _, _ = req("/panel/api/disaster/verify", enc_dash, sess_idx=0, admin_pw="WrongPass123")
                    self.assertEqual(st_bad, 401)
                    self.assertEqual(hosted.DISASTER_RESTORE_TICKETS["csrf-0"]["ticket"], ticket)

                    # P1-3: disaster_export emits Referrer-Policy + CSP and verifies only ONCE
                    hosted.DISASTER_ATTEMPTS.clear()
                    with patch.object(d, "verify_authenticated_archive", side_effect=counting_verify):
                        st_exp, exp_hdrs, exp_bytes = req("/panel/api/disaster/export", b"", sess_idx=0)
                    self.assertEqual(st_exp, 200)
                    self.assertEqual(verify_calls["count"], 1)
                    self.assertEqual(exp_hdrs.get("Referrer-Policy"), "no-referrer")
                    self.assertIn("default-src 'none'", exp_hdrs.get("Content-Security-Policy", ""))
                    self.assertGreater(len(exp_bytes), 100)

                    # P1-3: unverified custom provider still fails closed when ciphertext is corrupt
                    with patch.object(hosted, "_disaster_export_provider", return_value=lambda pw, dom: io.BytesIO(b"unverified-garbage")):
                        st_unv, _, _ = req("/panel/api/disaster/export", b"", sess_idx=0)
                    self.assertEqual(st_unv, 500)

                    # P1-1: total upload deadline rejects Slowloris trickle and releases DISASTER_LOCK
                    hosted.DISASTER_ATTEMPTS.clear()
                    with patch.object(hosted, "DISASTER_UPLOAD_DEADLINE_SEC", 0.2), \
                            patch.object(hosted, "DISASTER_CHUNK_TIMEOUT_SEC", 0.1):
                        sock = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
                        try:
                            c, csrf = cookies[0]
                            raw_h = (
                                f"POST /panel/api/disaster/verify HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{server.server_port}\r\nOrigin: {base}\r\n"
                                f"Cookie: {hosted.COOKIE}={c}\r\nX-CSRF-Token: {csrf}\r\nX-Real-IP: 198.51.100.77\r\n"
                                f"Content-Type: application/octet-stream\r\nContent-Length: {len(enc_dot)}\r\n"
                                f"X-Admin-Password: {b64('InitPass1234')}\r\nX-Archive-Password: {b64(b'synthetic-secret')}\r\n\r\n"
                            )
                            sock.sendall(raw_h.encode() + enc_dot[:10])
                            time.sleep(0.35)
                            resp_bytes = sock.recv(4096)
                            self.assertIn(b"400", resp_bytes)
                        finally:
                            sock.close()
                    self.assertTrue(hosted.DISASTER_LOCK.acquire(blocking=False))
                    hosted.DISASTER_LOCK.release()

                    # P1-2: cross-session IP total rate limit caps attempts across multiple sessions (not 8*5=40)
                    hosted.DISASTER_ATTEMPTS.clear()
                    with patch.object(hosted, "DISASTER_ATTEMPT_IP_MAX", 6):
                        for i in range(4):
                            self.assertEqual(req("/panel/api/disaster/verify", enc_dot, sess_idx=0, admin_pw="Wrong")[0], 401)
                        for i in range(2):
                            self.assertEqual(req("/panel/api/disaster/verify", enc_dot, sess_idx=1, admin_pw="Wrong")[0], 401)
                        # Session 2 from same IP must now hit 429 IP-wide cap
                        self.assertEqual(req("/panel/api/disaster/verify", enc_dot, sess_idx=2, admin_pw="InitPass1234")[0], 429)

                    # P1-2: /panel/api/password clears DISASTER_RESTORE_TICKETS alongside SESSIONS
                    hosted.DISASTER_ATTEMPTS.clear()
                    hosted.DISASTER_RESTORE_TICKETS["csrf-0"] = {"ticket": "tok", "expires": time.time() + 300}
                    c0, csrf0 = cookies[0]
                    pw_req = urllib.request.Request(
                        base + "/panel/api/password",
                        data=json.dumps({"old_password": "InitPass1234", "new_password": "NewPass5678"}).encode(),
                        headers={"Origin": base, "Cookie": f"{hosted.COOKIE}={c0}", "X-CSRF-Token": csrf0, "Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(pw_req, timeout=10) as pw_resp:
                        self.assertEqual(pw_resp.status, 200)
                    self.assertEqual(hosted.DISASTER_RESTORE_TICKETS, {})
                    self.assertEqual(hosted.SESSIONS, {})
                finally:
                    server.shutdown(); server.server_close(); t.join(timeout=5)

    def test_optional_web_json_members_parameterized_backup_mode_and_billing_remap(self):
        import gzip
        import disaster_archive as d
        import restore_service

        # 1) All private /var/lib/vps-web/*.json and *.jsonl files must clamp to 0o600 even if source mode was 0o644
        for member in (
            "var/lib/vps-web/panel-prefs.json",
            "var/lib/vps-web/home-ui.json",
            "var/lib/vps-web/home.custom.html",
            "var/lib/vps-web/alert-config.json",
            "var/lib/vps-web/totp.json",
            "var/lib/vps-web/passkeys.json",
            "var/lib/vps-web/audit.log.jsonl",
            "var/lib/vps-web/measurements.json",
            "var/lib/vps-web/device-measurements.json",
            "var/lib/vps-web/custom-future.json",
        ):
            self.assertEqual(d._default_member_mode(member), 0o600, member)
            self.assertEqual(d._sanitize_member_mode(member, 0o644), 0o600, member)
            self.assertEqual(d._sanitize_member_mode(member, 0o666), 0o600, member)

        # 2) Parameterized verification: legacy archive (no optional configs) vs partial vs full new archive
        raw = self._build_minimal_archive()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            base_entries = {item.name: archive.extractfile(item).read() for item in archive}
        base_entries["etc/vps-control/usage.json"] = b"{}"
        base_entries["etc/vps-control/state.json"] = json.dumps({
            "endpoint": "node.example.test", "private_key": "x", "users": [{"id": "synthetic"}], "monitor_enabled": True,
        }).encode()
        elf = bytearray(64); elf[:6] = b"\x7fELF\x02\x01"; elf[18:20] = (62).to_bytes(2, "little")
        base_entries["usr/local/bin/xray"] = bytes(elf)
        for name in ("app.py", "hosted.py", "remote.py", "web/index.html"):
            base_entries["opt/vps-control/" + name] = b"synthetic"
        for kind in ("cert", "chain", "fullchain", "privkey"):
            for part in ("live/example.test/" + kind + ".pem", "archive/example.test/" + kind + "1.pem"):
                base_entries["etc/letsencrypt/" + part] = b"synthetic-cert"

        optional_payloads = {
            "var/lib/vps-web/panel-prefs.json": json.dumps({
                "schema": 1,
                "billing_plans": {"old-source-id": {"reset_day": 15, "monthly_quota_gb": 1000, "currency": "USD", "warn_percent": 80}},
            }).encode("utf-8"),
            "var/lib/vps-web/home-ui.json": json.dumps({"schema": 1, "brand_name": "BackupBrand"}).encode("utf-8"),
            "var/lib/vps-web/home.custom.html": b"<!doctype html><html><head><title>Custom</title></head><body><h1>Custom</h1></body></html>",
            "var/lib/vps-web/alert-config.json": json.dumps({"schema": 1, "enabled": True, "server_url": "https://notify.example.com", "topic": "ops"}).encode("utf-8"),
            "var/lib/vps-web/totp.json": json.dumps({"schema": 1, "enabled": True, "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "recovery_codes": []}).encode("utf-8"),
            "var/lib/vps-web/passkeys.json": json.dumps({"schema": 1, "credentials": []}).encode("utf-8"),
            "var/lib/vps-web/audit.log.jsonl": (json.dumps({"ts": 1700000000, "event": "login.ok", "actor": "admin", "ip": "198.51.100.1", "target": "admin", "ok": True, "detail": "ok"}) + "\n").encode("utf-8"),
        }
        self.assertIn("var/lib/vps-web/home.custom.html", restore_service.OPTIONAL_WEB_DATA_FILES)
        matrix = [
            ("legacy_no_optional", ()),
            ("prefs_only", ("var/lib/vps-web/panel-prefs.json",)),
            ("home_custom_only", ("var/lib/vps-web/home.custom.html",)),
            ("full_p2_bundle", tuple(optional_payloads.keys())),
        ]
        for label, extra_names in matrix:
            with self.subTest(bundle=label):
                entries = dict(base_entries)
                for ename in extra_names:
                    entries[ename] = optional_payloads[ename]
                sources = {k: (lambda v=v: v) for k, v in entries.items()}
                with d.export_encrypted_archive(sources, {}, "x86_64", "node.example.test", b"param-secret") as enc_stream:
                    report = d.verify_authenticated_archive(enc_stream, b"param-secret", "node.example.test")
                    self.assertTrue(report["ok"])
                    member_names = {m["name"] for m in report["members"]}
                    enc_stream.seek(0)
                    with d.authenticated_decryption(enc_stream, b"param-secret") as plain:
                        with gzip.GzipFile(fileobj=plain, mode="rb") as gz:
                            with tarfile.open(fileobj=gz, mode="r|") as tf:
                                tar_modes = {item.name: item.mode & 0o777 for item in tf}
                            while gz.read(65536):
                                pass
                        while plain.read(65536):
                            pass
                    for ename in extra_names:
                        self.assertIn(ename, member_names)
                        self.assertEqual(tar_modes[ename], 0o600)

        # 3) Restore billing_plans host_id remapping (source local host -> target host) + legacy absent compatibility
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            saved = root / "saved"
            web = root / "web"
            (saved / "var/lib/vps-web").mkdir(parents=True)
            web.mkdir(parents=True)
            (saved / "var/lib/vps-web/hosts.json").write_text(
                json.dumps({"hosts": [
                    {"id": "src-primary", "local": True, "host": "198.51.100.1"},
                    {"id": "ext-node", "local": False, "host": "198.51.100.2"},
                ]}),
                encoding="utf-8",
            )
            # Legacy backup without panel-prefs.json succeeds cleanly as no-op
            self.assertFalse(restore_service.remap_restored_panel_prefs(saved, web, "dst-target"))

            # New backup with panel-prefs.json remaps src-primary -> dst-target while keeping 0o600 & unrelated hosts
            prefs_path = web / "panel-prefs.json"
            prefs_path.write_text(json.dumps({
                "schema": 1,
                "billing_plans": {
                    "src-primary": {"reset_day": 10, "monthly_quota_gb": 500, "monthly_cost": 12.5, "currency": "USD", "warn_percent": 80, "note": "Primary"},
                    "ext-node": {"reset_day": 1, "monthly_quota_gb": 200, "monthly_cost": None, "currency": "USD", "warn_percent": 80, "note": "Ext"},
                },
            }), encoding="utf-8")
            prefs_path.chmod(0o644)
            self.assertTrue(restore_service.remap_restored_panel_prefs(saved, web, "dst-target"))
            remapped = json.loads(prefs_path.read_text(encoding="utf-8"))
            self.assertNotIn("src-primary", remapped["billing_plans"])
            self.assertIn("dst-target", remapped["billing_plans"])
            self.assertEqual(remapped["billing_plans"]["dst-target"]["monthly_quota_gb"], 500)
            self.assertIn("ext-node", remapped["billing_plans"])
            self.assertEqual(prefs_path.stat().st_mode & 0o777, 0o600)

    def test_p0_1_rehearsal_unshare_propagates_non_default_domain(self):
        """P0-1: non-example.com domain propagates via env & snapshot to unshare child and restore_service."""
        import restore_on_target
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            snap = work / "snapshot"
            (snap / "etc/vps-control").mkdir(parents=True)
            (snap / "var/lib/vps-web").mkdir(parents=True)
            (snap / "etc/vps-control/state.json").write_text(
                json.dumps({"endpoint": "node.ops.example.org", "version": "v26.2.6"}), encoding="utf-8"
            )
            (snap / "var/lib/vps-web/site.json").write_text(
                json.dumps({"domain": "ops.example.org", "origin": "https://ops.example.org"}), encoding="utf-8"
            )
            # 1) Snapshot fallback resolves ops.example.org when env/globals unset
            with patch.object(restore_on_target, "_INJECTED_DOMAIN", None), \
                    patch.object(restore_on_target, "_INJECTED_NODE_DOMAIN", None), \
                    patch.dict(os.environ, {"VPS_RESTORE_DOMAIN": "", "VPS_RESTORE_NODE_DOMAIN": ""}):
                dom, ndom = restore_on_target._resolve_runtime_domains(work)
            self.assertEqual((dom, ndom), ("ops.example.org", "node.ops.example.org"))

            # 2) Explicit env vars propagated to unshare child take priority
            with patch.object(restore_on_target, "_INJECTED_DOMAIN", None), \
                    patch.object(restore_on_target, "_INJECTED_NODE_DOMAIN", None), \
                    patch.dict(os.environ, {"VPS_RESTORE_DOMAIN": "custom.example.net", "VPS_RESTORE_NODE_DOMAIN": "node.custom.example.net"}):
                dom2, ndom2 = restore_on_target._resolve_runtime_domains(work)
            self.assertEqual((dom2, ndom2), ("custom.example.net", "node.custom.example.net"))

            # 3) restore_service._sync_domains_from_snapshot derives ops.example.org when uninjected
            orig_d, orig_n = restore_service.DOMAIN, restore_service.NODE_DOMAIN
            try:
                with patch.object(restore_service, "_INJECTED_DOMAIN", None), \
                        patch.dict(os.environ, {"VPS_RESTORE_DOMAIN": "", "VPS_RESTORE_NODE_DOMAIN": ""}):
                    restore_service.DOMAIN = "example.com"
                    restore_service.NODE_DOMAIN = "node.example.com"
                    d_sync, n_sync = restore_service._sync_domains_from_snapshot(snap)
                    self.assertEqual((d_sync, n_sync), ("ops.example.org", "node.ops.example.org"))
                    self.assertEqual(restore_service.DOMAIN, "ops.example.org")
                    self.assertEqual(restore_service.NODE_DOMAIN, "node.ops.example.org")
            finally:
                restore_service.DOMAIN, restore_service.NODE_DOMAIN = orig_d, orig_n

            # 4) Verify restore_on_target.py main() passes VPS_RESTORE_DOMAIN in unshare env
            rot_src = (BACKUP_DIR / "restore_on_target.py").read_text(encoding="utf-8")
            self.assertIn("VPS_RESTORE_DOMAIN=eff_domain", rot_src)
            self.assertIn("restore_service.DOMAIN = DOMAIN", rot_src)

    def test_p0_3_and_p1_6_vaultwarden_optional_ntfy_only_stack_and_conf_filtering(self):
        """P0-3 + P1-6: Pure ntfy stack (no Vaultwarden) passes backup, collect, verify, restore & remote summary; unrelated conf skipped."""
        import disaster_archive as d
        import restore_on_target
        import sqlite3

        ntfy_compose = (
            "services:\n"
            "  ntfy:\n"
            "    image: binwiederhier/ntfy:latest\n"
            "    container_name: infra-ntfy\n"
            "    ports:\n"
            "      - \"127.0.0.1:18081:80\"\n"
            "    volumes:\n"
            "      - /opt/infra/ntfy/lib:/var/lib/ntfy\n"
        )
        ntfy_nginx = (
            "server {\n"
            "    listen 127.0.0.1:8443 ssl;\n"
            "    http2 on;\n"
            "    server_name notify.ops.example.org;\n"
            "    ssl_certificate /etc/letsencrypt/live/notify.ops.example.org/fullchain.pem;\n"
            "    location / { proxy_pass http://127.0.0.1:18081; }\n"
            "}\n"
        )
        stream_txt = (
            "stream {\n"
            "    map $ssl_preread_server_name $b {\n"
            "        ops.example.org 127.0.0.1:8443;\n"
            "        notify.ops.example.org 127.0.0.1:8443;\n"
            "        default 127.0.0.1:9443;\n"
            "    }\n"
            "    server { listen 443; ssl_preread on; proxy_pass $b; }\n"
            "}\n"
        )

        # 1) Create real SQLite file for ntfy (no Vaultwarden DB, no .env, no vault.conf, no infra-backup.timer)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ntfy_db_path = root / "opt/infra/ntfy/lib/user.db"
            ntfy_db_path.parent.mkdir(parents=True)
            conn = sqlite3.connect(ntfy_db_path)
            conn.execute("CREATE TABLE users(id INT)")
            conn.commit()
            conn.close()
            ntfy_db_bytes = ntfy_db_path.read_bytes()

            # 2) restore_service.detect_infra_mode & check_infra_target pass without Vaultwarden
            work = root / "work"
            (work / "infra/opt/infra/ntfy/lib").mkdir(parents=True)
            (work / "infra/opt/infra/docker-compose.yml").write_text(ntfy_compose, encoding="utf-8")
            (work / "infra/opt/infra/ntfy/lib/user.db").write_bytes(ntfy_db_bytes)
            mode_info = restore_service.detect_infra_mode(work / "infra/opt/infra/docker-compose.yml")
            self.assertFalse(mode_info["has_vaultwarden"])
            self.assertEqual(mode_info["containers"], ("infra-ntfy",))
            fake_target = root / "empty_target"
            fake_target.mkdir()
            self.assertTrue(restore_service.check_infra_target(work, fake_target))

            # 3) restore_on_target.verify_isolated_infra_routing passes without vault.conf
            conf_d = root / "iso_conf_d"
            conf_d.mkdir()
            (conf_d / "apps-notify.conf").write_text(ntfy_nginx, encoding="utf-8")
            self.assertEqual(
                restore_on_target.verify_isolated_infra_routing(
                    work / "infra/opt/infra/docker-compose.yml",
                    stream_txt,
                    domain="ops.example.org",
                    conf_dir=conf_d,
                    detect_fn=restore_service.detect_infra_mode,
                ),
                "nginx",
            )

            # 4) backup_offsite.merge_local_metadata omits 'vault' and uses generic provider
            raw_tar_buf = io.BytesIO()
            with tarfile.open(fileobj=raw_tar_buf, mode="w:gz") as tf:
                def _add(mname, raw):
                    ti = tarfile.TarInfo(mname)
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
                _add("etc/vps-control/state.json", json.dumps(dict(sample_full_state(), endpoint="node.ops.example.org")).encode())
                _add("meta/vps-inventory.json", json.dumps({"infra_present": True, "services": {}}).encode())
                _add("opt/infra/docker-compose.yml", ntfy_compose.encode())
                _add("etc/nginx/conf.d/apps-notify.conf", ntfy_nginx.encode())
            merged_bytes = backup_offsite.merge_local_metadata(raw_tar_buf.getvalue(), "198.51.100.10", "node.ops.example.org")
            with tarfile.open(fileobj=io.BytesIO(merged_bytes), mode="r:gz") as tf:
                dns_doc = json.load(tf.extractfile("meta/dns-records.json"))
            self.assertEqual(dns_doc["provider"], "generic")
            self.assertEqual({r["host"] for r in dns_doc["records"]}, {"@", "node", "notify"})
            self.assertNotIn("vault", {r["host"] for r in dns_doc["records"]})

            # 5) disaster_archive.collect_fixed_sources (P1-6) skips unrelated conf without 127.0.0.1:8080,
            #    collect_infra_sources succeeds without .env / backup-infra.sh, and verify_authenticated_archive passes!
            fs_root = root / "fs_root"
            st = dict(sample_full_state(), endpoint="node.ops.example.org")
            entries = {
                "etc/vps-control/state.json": json.dumps(st).encode(),
                "etc/vps-control/listener.json": json.dumps({"listen": "127.0.0.1", "port": 9443}).encode(),
                "etc/vps-control/xray.json": b"{}",
                "etc/vps-control/usage.json": json.dumps(sample_full_usage(st)).encode(),
                "var/lib/vps-web/admin.json": json.dumps(hosted.password_record("InitPass1234")).encode(),
                "var/lib/vps-web/hosts.json": json.dumps({"hosts": [{"id": "h1", "local": True}]}).encode(),
                "etc/nginx/nginx.conf": b"events{}\n",
                "etc/nginx/conf.d/custom-panel.conf": b"server { server_name ops.example.org; location / { proxy_pass http://127.0.0.1:8080; } }\n",
                "etc/nginx/conf.d/unrelated-status.conf": b"server { listen 127.0.0.1:9999; location /stub_status {} }\n",
                "etc/nginx/conf.d/apps-notify.conf": ntfy_nginx.encode(),
                "etc/nginx/streams-enabled/vps-stream.conf": stream_txt.encode(),
                "etc/systemd/system/vps-web.service": b"[Service]\n",
                "etc/systemd/system/vps-xray.service": b"[Service]\n",
                "usr/local/sbin/vps-control-helper": b"#!/bin/sh\n",
                "etc/sudoers.d/vps-control-web": b"vps-web ALL=NOPASSWD: /usr/local/sbin/vps-control-helper\n",
                "opt/infra/docker-compose.yml": ntfy_compose.encode(),
            }
            meta = d.synthetic_metadata(
                {"infra_present": True, "services": {}, "infra_sqlite_files": ["/opt/infra/ntfy/lib/user.db"]},
                st, "node.ops.example.org", "198.51.100.10", ["notify.ops.example.org"],
                has_vaultwarden=False,
            )
            for mname, mraw in meta.items():
                entries[mname] = mraw
            for ename, content in entries.items():
                p = fs_root / ename
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)
            for dom in ("ops.example.org", "notify.ops.example.org"):
                live = fs_root / "etc/letsencrypt/live" / dom
                arch = fs_root / "etc/letsencrypt/archive" / dom
                live.mkdir(parents=True)
                arch.mkdir(parents=True)
                for kind in ("cert", "chain", "fullchain", "privkey"):
                    (arch / f"{kind}1.pem").write_bytes(b"synthetic-cert-" + dom.encode())
                    (live / f"{kind}.pem").symlink_to(f"../../archive/{dom}/{kind}1.pem")
            runtime = ["app.py", "hosted.py", "remote.py", "web/index.html"]
            for rname in runtime:
                rp = fs_root / "opt/vps-control" / rname
                rp.parent.mkdir(parents=True, exist_ok=True)
                rp.write_bytes(b"# synthetic\n")
            (fs_root / "usr/local/bin").mkdir(parents=True)
            (fs_root / "usr/local/bin/xray").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 12)
            fd = os.open(fs_root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                collected = d.collect_fixed_sources(fd, domain="ops.example.org", runtime_files=runtime, include_infra=True)
                self.assertIn("etc/nginx/conf.d/custom-panel.conf", collected)
                self.assertNotIn("etc/nginx/conf.d/unrelated-status.conf", collected)
                self.assertIn("opt/infra/docker-compose.yml", collected)
                self.assertIn("etc/nginx/conf.d/apps-notify.conf", collected)
                ntfy_conn = sqlite3.connect(ntfy_db_path)
                try:
                    with d.export_encrypted_archive(
                        collected, {"opt/infra/ntfy/lib/user.db": ntfy_conn},
                        "x86_64", "node.ops.example.org", b"test-secret",
                    ) as enc:
                        ver = d.verify_authenticated_archive(enc, b"test-secret", "node.ops.example.org")
                        self.assertTrue(ver["ok"], ver["schema_checks"])
                        self.assertTrue(ver["schema_checks"]["infra_stack_complete"])
                        self.assertTrue(ver["schema_checks"]["dns_has_site_and_node_records"])
                finally:
                    ntfy_conn.close()
            finally:
                os.close(fd)

            # 6) remote.py reports has_vaultwarden=False and omits 'vault' from subdomains/domains
            with patch.object(remote, "INFRA_COMPOSE_FILE", work / "infra/opt/infra/docker-compose.yml"), \
                    patch.object(remote, "STATE", fs_root / "etc/vps-control/state.json"):
                parsed_cmp = remote.parse_infra_compose()
                self.assertFalse(parsed_cmp["has_vaultwarden"])
                self.assertEqual(parsed_cmp["containers"], ("infra-ntfy",))
                subs = remote._discover_infra_subdomains(conf_dir=conf_d, base_domain="ops.example.org", has_vaultwarden=False)
                self.assertEqual(subs, ["notify"])
                doms = remote._discover_infra_domains(conf_dir=conf_d, has_vaultwarden=False)
                self.assertEqual([x["domain"] for x in doms], ["notify.ops.example.org"])


if __name__ == "__main__":
    unittest.main()
