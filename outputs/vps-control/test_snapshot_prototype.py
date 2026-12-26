import os
import sqlite3
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from unittest import mock
from pathlib import Path
import snapshot_prototype as p

MEMBER = p.INFRA_DATABASE_MEMBERS[0]
REAL_VALIDATOR_COMMAND = p._validator_command

class Tests(unittest.TestCase):
    def setUp(self):
        if not sys.platform.startswith('linux'):
            # Functional protocol tests only: macOS does not enforce Linux RLIMIT_AS.
            code = "import sqlite3,sys;c=sqlite3.connect(':memory:');c.deserialize(sys.stdin.buffer.read());sys.exit(c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)])"
            patcher = mock.patch.object(p, '_validator_command', return_value=[sys.executable, '-I', '-c', code])
            patcher.start()
            self.addCleanup(patcher.stop)

    def child(self, code, *args):
        return subprocess.Popen(
            [sys.executable, '-B', '-c', code, *map(str, args)],
            stdout=subprocess.PIPE,
            cwd=str(Path(__file__).resolve().parent),
        )

    def test_wal(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'synthetic.sqlite3'
            writer = sqlite3.connect(path)
            try:
                writer.execute('PRAGMA journal_mode=WAL')
                writer.execute('PRAGMA wal_autocheckpoint=0')
                writer.execute('CREATE TABLE sample (n INTEGER)')
                writer.execute('INSERT INTO sample VALUES (1)')
                writer.commit()
                writer.execute('BEGIN')
                writer.execute('INSERT INTO sample VALUES (2)')
                code = '''import sqlite3,sys
from pathlib import Path
from snapshot_prototype import synthetic_frame
import snapshot_prototype as proto
proto._require_limit=lambda: None  # Simulated only; this host is not Linux.
p=Path(sys.argv[1])
present=Path(str(p)+'-wal').is_file() and Path(str(p)+'-shm').is_file()
c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True)
try: sys.stdout.buffer.write(synthetic_frame(c,sys.argv[2],sidecars_present=present))
finally: c.close()
'''
                child = self.child(code, path, MEMBER)
                data = p.receive_synthetic(child, MEMBER, timeout=5)
                reader = sqlite3.connect(':memory:')
                try:
                    reader.deserialize(data)
                    self.assertEqual(reader.execute('SELECT n FROM sample').fetchall(), [(1,)])
                finally:
                    reader.close()
            finally:
                writer.close()

    def test_rejects_missing_sidecars_and_size(self):
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('CREATE TABLE x(n)')
            with mock.patch.object(p, '_require_limit'):
                for kwargs in ({'sidecars_present':False}, {'sidecars_present':True, 'max_bytes':100}):
                    with self.assertRaises(ValueError): p.synthetic_frame(conn, MEMBER, **kwargs)
            with self.assertRaises(ValueError): p.synthetic_frame(conn, 'bad', sidecars_present=True)
        finally:
            conn.close()

    def test_receiver_failure_and_cleanup(self):
        for code, timeout, error in [('import sys; sys.stdout.buffer.write(b"x"*10000)',5,ValueError), ('import time; time.sleep(10)',0.1,TimeoutError), ('raise SystemExit(1)',5,ValueError), ('print("x")',5,ValueError)]:
            child = self.child(code)
            with self.assertRaises(error): p.receive_synthetic(child, MEMBER, timeout=timeout, max_bytes=100)
            self.assertIsNotNone(child.poll())
            self.assertTrue(child.stdout.closed)

    def test_wrong_member(self):
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('CREATE TABLE x(n)')
            with mock.patch.object(p, '_require_limit'):
                frame = p.synthetic_frame(conn, p.INFRA_DATABASE_MEMBERS[1], sidecars_present=True)
        finally:
            conn.close()
        child = self.child('import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))', frame.hex())
        with self.assertRaises(ValueError): p.receive_synthetic(child, MEMBER, timeout=5)

    def test_maximum_frame_parent_allocation(self):
        size = p.MAX_MEMBER_BYTES
        code = """import struct,sys
n=sys.argv[1].encode(); size=int(sys.argv[2])
sys.stdout.buffer.write(struct.pack('!HQ',len(n),size)+n)
block=b'x'*65536
for _ in range(size//len(block)): sys.stdout.buffer.write(block)
"""
        child = self.child(code, MEMBER, size)
        sink = [sys.executable, '-c', 'import sys;\nwhile sys.stdin.buffer.read(65536): pass']
        tracemalloc.start()
        try:
            with mock.patch.object(p, '_validator_command', return_value=sink):
                result = p.receive_synthetic(child, MEMBER, timeout=30)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(result), size)
        self.assertLess(peak, size + 3 * 1024 * 1024)
        print('synthetic parent tracemalloc peak:', peak)

    def test_trailing_data_is_rejected(self):
        code = "import struct,sys;n=sys.argv[1].encode();sys.stdout.buffer.write(struct.pack('!HQ',len(n),0)+n+b'x')"
        child = self.child(code, MEMBER)
        with self.assertRaises(ValueError):
            p.receive_synthetic(child, MEMBER, timeout=5)
        self.assertIsNotNone(child.poll())

    def test_declared_size_above_limit_rejected(self):
        code = "import struct,sys;n=sys.argv[1].encode();sys.stdout.buffer.write(struct.pack('!HQ',len(n),int(sys.argv[2])))"
        child = self.child(code, MEMBER, p.MAX_MEMBER_BYTES + 1)
        with self.assertRaises(ValueError):
            p.receive_synthetic(child, MEMBER, timeout=5)
        self.assertIsNotNone(child.poll())

    def test_validation_timeout(self):
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('CREATE TABLE x(n)')
            with mock.patch.object(p, '_require_limit'):
                frame = p.synthetic_frame(conn, MEMBER, sidecars_present=True)
        finally:
            conn.close()
        child = self.child('import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))', frame.hex())
        with mock.patch.object(p, '_validator_command', return_value=[sys.executable, '-c', 'import time;time.sleep(10)']):
            with self.assertRaises(TimeoutError): p.receive_synthetic(child, MEMBER, timeout=0.3)
        self.assertIsNotNone(child.poll())
        self.assertTrue(child.stdout.closed)

    @unittest.skipIf(sys.platform.startswith('linux'), 'non-Linux fail-closed check')
    def test_real_validator_rejects_non_linux(self):
        child = subprocess.Popen(REAL_VALIDATOR_COMMAND(), stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        child.communicate(b'synthetic', timeout=5)
        self.assertNotEqual(child.returncode, 0)

    def test_validator_failure_is_reaped_and_receiver_limits_unchanged(self):
        import resource
        before = resource.getrlimit(resource.RLIMIT_AS)
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('CREATE TABLE x(n)')
            with mock.patch.object(p, '_require_limit'):
                frame = p.synthetic_frame(conn, MEMBER, sidecars_present=True)
        finally:
            conn.close()
        child = self.child('import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))', frame.hex())
        spawned = []
        real_popen = subprocess.Popen
        def capture(*args, **kwargs):
            validator = real_popen(*args, **kwargs)
            spawned.append(validator)
            return validator
        with mock.patch.object(p, '_validator_command', return_value=[sys.executable, '-c', 'raise MemoryError']), mock.patch.object(p.subprocess, 'Popen', side_effect=capture):
            with self.assertRaises(ValueError):
                p.receive_synthetic(child, MEMBER, timeout=5)
        self.assertIsNotNone(child.poll())
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll())
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), before)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux RLIMIT_AS enforcement only')
    def test_linux_kernel_enforces_address_limit(self):
        code = '''from snapshot_prototype import _require_limit
_require_limit()
try:
    x=bytearray(768*1024*1024)
except MemoryError:
    raise SystemExit(0)
raise SystemExit(1)
'''
        child = self.child(code)
        self.assertEqual(child.wait(timeout=5), 0)
        child.stdout.close()

@unittest.skipUnless(
    sys.platform.startswith('linux')
    and hasattr(os, 'geteuid') and os.geteuid() != 0
    and os.environ.get('VPS_SYNTHETIC_LINUX_INTEGRATION') == '1',
    'requires opt-in unprivileged isolated Linux synthetic environment',
)
class LinuxIntegrationTests(unittest.TestCase):
    """Run only in an independently isolated, offline Linux test environment."""

    def child(self, code, *args):
        return subprocess.Popen(
            [sys.executable, '-B', '-c', code, *map(str, args)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=str(Path(__file__).resolve().parent),
        )

    def test_real_wal_snapshot_and_validator(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'synthetic.sqlite3'
            writer = sqlite3.connect(path)
            try:
                writer.execute('PRAGMA journal_mode=WAL')
                writer.execute('PRAGMA wal_autocheckpoint=0')
                writer.execute('CREATE TABLE sample(n INTEGER)')
                writer.execute('INSERT INTO sample VALUES (1)')
                writer.commit()
                writer.execute('BEGIN')
                writer.execute('INSERT INTO sample VALUES (2)')
                self.assertTrue(Path(str(path) + '-wal').is_file())
                self.assertTrue(Path(str(path) + '-shm').is_file())
                code = """import sqlite3,sys
from pathlib import Path
from snapshot_prototype import synthetic_frame
p=Path(sys.argv[1])
present=Path(str(p)+'-wal').is_file() and Path(str(p)+'-shm').is_file()
c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True)
try: sys.stdout.buffer.write(synthetic_frame(c,sys.argv[2],sidecars_present=present))
finally: c.close()
"""
                child = self.child(code, path, MEMBER)
                result = p.receive_synthetic(child, MEMBER, timeout=10)
                restored = sqlite3.connect(':memory:')
                try:
                    restored.deserialize(result)
                    self.assertEqual(restored.execute('SELECT n FROM sample').fetchall(), [(1,)])
                    self.assertEqual(restored.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
                finally:
                    restored.close()
                self.assertIsNotNone(child.poll())
            finally:
                writer.close()

    def test_real_validator_rejects_bad_payload(self):
        code = "import struct,sys;n=sys.argv[1].encode();sys.stdout.buffer.write(struct.pack('!HQ',len(n),1024)+n+b'x'*1024)"
        child = self.child(code, MEMBER)
        with self.assertRaises(ValueError):
            p.receive_synthetic(child, MEMBER, timeout=10)
        self.assertIsNotNone(child.poll())
        self.assertTrue(child.stdout.closed)

    def test_size_and_timeout_reap(self):
        oversized = self.child("import struct,sys;n=sys.argv[1].encode();sys.stdout.buffer.write(struct.pack('!HQ',len(n),int(sys.argv[2])))", MEMBER, p.MAX_MEMBER_BYTES + 1)
        with self.assertRaises(ValueError):
            p.receive_synthetic(oversized, MEMBER, timeout=10)
        self.assertIsNotNone(oversized.poll())
        slow = self.child('import time;time.sleep(30)')
        with self.assertRaises(TimeoutError):
            p.receive_synthetic(slow, MEMBER, timeout=0.2)
        self.assertIsNotNone(slow.poll())
        self.assertTrue(slow.stdout.closed)


if __name__ == '__main__': unittest.main()
