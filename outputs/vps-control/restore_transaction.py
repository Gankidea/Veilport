"""Isolated restore transaction orchestration; no production backend is registered."""
import gzip
import hashlib
import tarfile
import hmac
import json
import re
import os
import tempfile
import secrets
import stat
from contextlib import ExitStack

_ALLOWED_PREFIXES = ("etc/vps-control/", "etc/nginx/", "etc/letsencrypt/", "opt/vps-control/", "opt/infra/", "var/lib/vps-web/")
_ALLOWED_FILES = {"usr/local/bin/xray", "etc/nftables.conf", "etc/sysctl.d/99-vps-control-bbr.conf"}


def _allowed(name):
    if not isinstance(name, str) or not name or name.startswith("/") or "\\" in name:
        return False
    if any(part in ("", ".", "..") for part in name.split("/")):
        return False
    if name.startswith(("root/.ssh/", "etc/ssh/", "var/lib/vps-web/keys/")) or name == "var/lib/vps-web/hosts.json":
        return False
    return name in _ALLOWED_FILES or name.startswith(_ALLOWED_PREFIXES)


def _digest(source):
    source.seek(0)
    result = hashlib.sha256()
    while block := source.read(65536): result.update(block)
    source.seek(0)
    return result.hexdigest()


def execute_restore(source, expected_sha256, verified_target, confirmed_target, members, backend):
    """Run only with an explicitly supplied isolated backend; never invokes system commands."""
    if (not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
            or not isinstance(verified_target, str) or not verified_target
            or not isinstance(confirmed_target, str) or not hmac.compare_digest(verified_target, confirmed_target)):
        raise ValueError("恢复目标或验真凭据无效")
    if not isinstance(members, (list, tuple)) or not members or len(set(members)) != len(members) or any(not _allowed(name) for name in members):
        raise ValueError("恢复范围包含不允许的路径")
    with tempfile.TemporaryDirectory(prefix="vps-restore-snapshot-") as directory:
        path = os.path.join(directory, "ciphertext")
        with open(path, "xb") as writer:
            source.seek(0)
            size = 0
            while block := source.read(65536):
                size += len(block)
                if size > 100 * 1024 * 1024:
                    raise ValueError("灾备包超过大小限制")
                writer.write(block)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        os.unlink(path)
        with os.fdopen(fd, "rb") as private_source:
            return _execute_snapshot(private_source, expected_sha256, verified_target, tuple(members), backend)


def _execute_snapshot(source, expected_sha256, verified_target, members, backend):
    if not hmac.compare_digest(_digest(source), expected_sha256):
        raise ValueError("验真归档已变化")
    if backend.verify(source, expected_sha256, verified_target, tuple(members)) is not True:
        raise ValueError("归档或目标未通过验真")
    snapshot = backend.snapshot(verified_target, tuple(members))
    if snapshot is None or backend.verify_snapshot(snapshot, verified_target, tuple(members)) is not True:
        raise RuntimeError("回滚快照不可用")
    if not hmac.compare_digest(_digest(source), expected_sha256):
        raise ValueError("验真归档已变化")
    try:
        backend.apply(source, verified_target, tuple(members))
        if backend.health(verified_target) is not True:
            raise RuntimeError("恢复后验活失败")
        return {"state": "completed"}
    except Exception as error:
        try:
            backend.rollback(snapshot, verified_target, tuple(members))
            if backend.verify_rollback(snapshot, verified_target, tuple(members)) is not True:
                raise RuntimeError("回滚验真失败")
        except Exception:
            return {"state": "rollback_failed", "error_type": type(error).__name__}
        return {"state": "rolled_back", "error_type": type(error).__name__}


def execute_authenticated_restore(source, password, node_domain, expected_sha256,
                                  verified_target, confirmed_target, members, backend):
    """Authenticate the private snapshot and restrict requested members before apply."""
    import disaster_archive

    class VerifiedBackend:
        def __getattr__(self, name):
            return getattr(backend, name)

        def verify(self, snapshot, digest, target, requested):
            report = disaster_archive.verify_authenticated_archive(snapshot, password, node_domain)
            available = {item["name"] for item in report["members"]}
            if not set(requested).issubset(available):
                return False
            snapshot.seek(0)
            return backend.verify(snapshot, digest, target, requested)

        def apply(self, snapshot, target, requested):
            wanted = set(requested)
            seen = set()
            snapshot.seek(0)
            with disaster_archive.authenticated_decryption(snapshot, password) as plaintext:
                with gzip.GzipFile(fileobj=plaintext, mode="rb") as compressed:
                    limited = disaster_archive.LimitedReader(compressed)
                    with tarfile.open(fileobj=limited, mode="r|") as archive:
                        for item in disaster_archive.validate_archive_members(archive):
                            if item.name not in wanted:
                                continue
                            if not _allowed(item.name) or item.size > disaster_archive.MAX_MEMBER_BYTES:
                                raise ValueError("恢复成员不安全")
                            member = archive.extractfile(item)
                            content = member.read(item.size + 1)
                            if len(content) != item.size:
                                raise ValueError("恢复成员长度不匹配")
                            backend._write(item.name, (content, item.mode & 0o777))
                            seen.add(item.name)
                    while limited.read(65536): pass
            if seen != wanted:
                raise ValueError("恢复成员缺失")

    return execute_restore(source, expected_sha256, verified_target, confirmed_target,
                           members, VerifiedBackend())


class IsolatedDirectoryBackend:
    """Test-only backend. No production registration or service operations."""
    def __init__(self, root_fd, target, entries, health_check):
        self.root_fd, self.target, self.entries, self.health_check = root_fd, target, entries, health_check
        self._expected = {}
        self._parents = {}

    def _parent(self, name):
        if not _allowed(name): raise ValueError("恢复范围无效")
        parts = name.split("/"); fd = os.dup(self.root_fd)
        try:
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd); fd = child
            return fd, parts[-1]
        except BaseException:
            os.close(fd); raise

    def _read(self, name):
        parent, basename = self._parent(name)
        try:
            try: fd = os.open(basename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            except FileNotFoundError: return None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 64 * 1024 * 1024: raise ValueError("文件类型或大小无效")
                with os.fdopen(fd, "rb") as source:
                    fd = -1
                    return (source.read(), stat.S_IMODE(info.st_mode))
            finally:
                if fd >= 0: os.close(fd)
        finally: os.close(parent)

    def _write(self, name, value):
        parent, basename = self._parent(name); temp = ".vps-restore-" + secrets.token_hex(12)
        try:
            parent_info = os.fstat(parent)
            if (parent_info.st_dev, parent_info.st_ino) != self._parents.get(name):
                raise ValueError("恢复目录已变化")
            if name not in self._expected or self._read(name) != self._expected[name]:
                raise ValueError("恢复文件已被并发修改")
            try:
                existing = os.stat(basename, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISREG(existing.st_mode): raise ValueError("目标文件类型无效")
            except FileNotFoundError: pass
            if value is None:
                try: os.unlink(basename, dir_fd=parent)
                except FileNotFoundError: pass
                self._expected[name] = None
                return
            data, mode = value
            if not isinstance(data, bytes) or type(mode) is not int or mode & ~0o777 or len(data) > 64 * 1024 * 1024: raise ValueError("恢复文件无效")
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    output.write(data); output.flush(); os.fchmod(output.fileno(), mode); os.fsync(output.fileno())
                if self._read(name) != self._expected[name]:
                    raise ValueError("恢复文件已被并发修改")
                current_parent, _ = self._parent(name)
                try:
                    current_info = os.fstat(current_parent)
                    if (current_info.st_dev, current_info.st_ino) != self._parents[name]:
                        raise ValueError("恢复目录已变化")
                finally: os.close(current_parent)
                os.replace(temp, basename, src_dir_fd=parent, dst_dir_fd=parent)
                self._expected[name] = value
            finally:
                try: os.unlink(temp, dir_fd=parent)
                except FileNotFoundError: pass
        finally: os.close(parent)

    def verify(self, source, digest, target, members):
        # A dirfd alone does not prevent an attacker moving directories or
        # modifying files concurrently. No exclusive filesystem boundary is
        # available here, so this prototype must fail closed.
        return False

    def snapshot(self, target, members):
        snapshot = {}
        for name in members:
            parent, _ = self._parent(name)
            try:
                info = os.fstat(parent)
                self._parents[name] = (info.st_dev, info.st_ino)
            finally: os.close(parent)
            snapshot[name] = self._read(name)
        self._expected = dict(snapshot)
        return snapshot
    def verify_snapshot(self, snapshot, target, members): return all(self._read(name) == snapshot[name] for name in members)
    def apply(self, source, target, members):
        for name in members: self._write(name, self.entries[name])
    def health(self, target): return self.health_check()
    def rollback(self, snapshot, target, members):
        for name in reversed(members): self._write(name, snapshot[name])
    def verify_rollback(self, snapshot, target, members): return self.verify_snapshot(snapshot, target, members)


class SimulatedRestoreScheduler:
    """Simulated scheduler; snapshots are valid only during the executor call."""
    def __init__(self, directory, *, exclusive=False, executor=None):
        self.directory, self.exclusive, self.executor = directory, exclusive, executor

    def _path(self, job_id):
        if not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-f]{32}", job_id):
            raise ValueError("任务标识无效")
        return os.path.join(self.directory, job_id + ".json")

    def _read_record(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8") as file:
            return json.load(file)

    def status(self, job_id):
        return {"state": self._read_record(self._path(job_id))["state"]}

    def submit(self, job_id, proof, credential):
        if self.exclusive is not True or self.executor is None:
            raise RuntimeError("恢复独占边界不可用")
        import disaster_archive
        target = proof.get("target")
        confirmed = proof.get("confirmed_target")
        members = proof.get("members")
        if (not isinstance(target, str) or not target or not isinstance(confirmed, str)
                or not hmac.compare_digest(target, confirmed)
                or not isinstance(members, (list, tuple)) or not members
                or len(set(members)) != len(members) or any(not _allowed(m) for m in members)):
            raise ValueError("恢复目标或范围无效")
        members = tuple(members)
        domain = proof.get("node_domain")
        entries = []
        for key in ("restore", "rollback"):
            entry = proof.get(key)
            if not isinstance(entry, dict):
                raise ValueError("缺少灾备快照")
            if key == "rollback" and entry.get("target") != target:
                raise ValueError("回滚快照目标不匹配")
            entries.append((entry.get("source"), entry.get("sha256")))
        path = self._path(job_id)
        with ExitStack() as stack:
            snapshots = []
            for source, expected in entries:
                if (not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)
                        or source is None):
                    raise ValueError("快照凭据无效")
                directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="vps-schedule-"))
                snapshot_path = os.path.join(directory, "ciphertext")
                with open(snapshot_path, "xb") as writer:
                    source.seek(0)
                    size = 0
                    while block := source.read(65536):
                        size += len(block)
                        if size > 100 * 1024 * 1024:
                            raise ValueError("灾备包超过大小限制")
                        writer.write(block)
                fd = os.open(snapshot_path, os.O_RDONLY | os.O_NOFOLLOW)
                os.unlink(snapshot_path)
                snapshot = stack.enter_context(os.fdopen(fd, "rb"))
                if not hmac.compare_digest(_digest(snapshot), expected):
                    raise ValueError("快照摘要不匹配")
                report = disaster_archive.verify_authenticated_archive(snapshot, credential, domain)
                available = {item["name"] for item in report["members"]}
                if not set(members).issubset(available):
                    raise ValueError("快照缺少恢复范围")
                snapshot.seek(0)
                snapshots.append(snapshot)
            worker_token = secrets.token_hex(32)
            token_hash = hashlib.sha256(worker_token.encode()).hexdigest()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump({"state": "accepted", "worker_hash": token_hash}, file)
            cmd = ["systemd-run", "--unit=vps-disaster-restore-" + job_id,
                   "--property=MemoryMax=512M", "--property=CollectMode=inactive-or-failed",
                   "/usr/local/sbin/vps-disaster-helper"]
            try:
                self.executor(cmd, credential, worker_token, target, tuple(members), *snapshots)
            except Exception:
                try:
                    if self.status(job_id).get("state") == "accepted":
                        self._advance(job_id, worker_token, "dispatch_failed")
                except Exception:
                    pass
                raise RuntimeError("恢复任务调度失败") from None
        return {"job_id": job_id, "state": "accepted"}

    def _advance(self, job_id, worker_token, state):
        import fcntl
        path = self._path(job_id)
        lock_path = os.path.join(self.directory, ".scheduler.lock")
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            record = self._read_record(path)
            token_hash = hashlib.sha256(str(worker_token).encode()).hexdigest()
            if not hmac.compare_digest(record["worker_hash"], token_hash):
                raise PermissionError("任务状态凭据无效")
            transitions = {"accepted": {"running", "dispatch_failed"},
                           "running": {"completed", "rolled_back", "rollback_failed"}}
            if state not in transitions.get(record["state"], set()):
                raise ValueError("任务状态顺序无效")
            temporary = path + "." + secrets.token_hex(8) + ".tmp"
            try:
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    json.dump({"state": state, "worker_hash": record["worker_hash"]}, file)
                    file.flush(); os.fsync(file.fileno())
                os.replace(temporary, path)
            finally:
                try: os.unlink(temporary)
                except FileNotFoundError: pass
        finally:
            os.close(lock_fd)
