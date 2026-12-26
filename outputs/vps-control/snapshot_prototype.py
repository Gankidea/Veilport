"""Synthetic-only online snapshot protocol; no production collection entry point.

An actual Linux deployment needs an independently verified per-service sandbox,
fixed inode mounts and WAL lock compatibility. This module does not establish or
assert those properties; it accepts already-open synthetic connections only.
"""
import selectors
import os
import sqlite3
import struct
import time
import subprocess
import sys

from disaster_archive import INFRA_DATABASE_MEMBERS, MAX_MEMBER_BYTES, snapshot_sqlite

_HEADER = struct.Struct('!HQ')
_MAX_ADDRESS_SPACE = 512 * 1024 * 1024


def _require_limit():
    """Permanently bound this dedicated Linux worker before snapshot allocation."""
    if not sys.platform.startswith('linux'):
        raise RuntimeError('snapshot resource limit requires Linux')
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limits = [value for value in (soft, hard) if value != resource.RLIM_INFINITY]
    limit = min([_MAX_ADDRESS_SPACE, *limits])
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    if soft == resource.RLIM_INFINITY or hard == resource.RLIM_INFINITY or soft > _MAX_ADDRESS_SPACE or hard > _MAX_ADDRESS_SPACE:
        raise RuntimeError('snapshot worker lacks address-space limit')


def synthetic_frame(connection, member, *, sidecars_present, max_bytes=MAX_MEMBER_BYTES):
    """Serialize a synthetic connection; the caller owns its lifetime."""
    if member not in INFRA_DATABASE_MEMBERS or sidecars_present is not True:
        raise ValueError('invalid member or missing WAL sidecars')
    if not 0 < max_bytes <= MAX_MEMBER_BYTES:
        raise ValueError('invalid size limit')
    _require_limit()
    payload = snapshot_sqlite(connection, max_bytes=max_bytes)
    name = member.encode('ascii')
    return _HEADER.pack(len(name), len(payload)) + name + payload


def receive_synthetic(process, member, *, timeout, max_bytes=MAX_MEMBER_BYTES):
    """Read one bounded frame from a dedicated child; kill and reap on failure."""
    selector = selectors.DefaultSelector()
    try:
        if member not in INFRA_DATABASE_MEMBERS or not 0 < max_bytes <= MAX_MEMBER_BYTES or timeout <= 0:
            raise ValueError('invalid receive parameters')
        deadline = time.monotonic() + timeout
        selector.register(process.stdout, selectors.EVENT_READ)
        def read_part(size):
            data = bytearray(size)
            pos = 0
            while pos < size:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError('snapshot timed out')
                chunk = os.read(process.stdout.fileno(), min(65536, size - pos))
                if not chunk:
                    raise ValueError('incomplete snapshot frame')
                data[pos:pos + len(chunk)] = chunk
                pos += len(chunk)
            return data
        name_len, size = _HEADER.unpack(read_part(_HEADER.size))
        expected_name = member.encode('ascii')
        if name_len != len(expected_name) or size > max_bytes:
            raise ValueError('invalid snapshot frame')
        if read_part(name_len) != expected_name:
            raise ValueError('unexpected snapshot member')
        payload = read_part(size)
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not selector.select(remaining):
            raise TimeoutError('snapshot timed out')
        if os.read(process.stdout.fileno(), 1):
            raise ValueError('trailing snapshot data')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('snapshot timed out')
        try:
            status = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError('snapshot timed out') from exc
        if status != 0:
            raise ValueError('snapshot process failed')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('snapshot timed out')
        validator = subprocess.Popen(_validator_command(), stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            try:
                validator.communicate(memoryview(payload), timeout=remaining)
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError('snapshot validation timed out') from exc
            if validator.returncode != 0:
                raise ValueError('invalid snapshot')
        finally:
            if validator.poll() is None:
                validator.kill()
            validator.communicate()
        if time.monotonic() >= deadline:
            raise TimeoutError('snapshot timed out')
        return payload
    finally:
        selector.close()
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout is not None:
            process.stdout.close()


def _validator_command():
    # This is a fresh process: never change the receiver's resource limits.
    # Set both limits before importing SQLite or reading any payload bytes.
    program = '''import sys
if not sys.platform.startswith('linux'):
    raise SystemExit(1)
import resource
cap = 512 * 1024 * 1024
soft, hard = resource.getrlimit(resource.RLIMIT_AS)
limits = [v for v in (soft, hard) if v != resource.RLIM_INFINITY]
cap = min([cap, *limits])
resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
if resource.getrlimit(resource.RLIMIT_AS) != (cap, cap):
    raise SystemExit(1)
import sqlite3
c = sqlite3.connect(':memory:')
try:
    data = bytearray()
    while True:
        chunk = sys.stdin.buffer.read(65536)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > 64 * 1024 * 1024:
            raise SystemExit(1)
    c.deserialize(data)
    if c.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
        raise SystemExit(1)
finally:
    c.close()
'''
    return [sys.executable, '-I', '-B', '-c', program]
