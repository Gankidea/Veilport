"""Retire one inventory entry after checking ownership, dependencies and revocation."""
import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

import dnspod
import host_store
import measurements_store
import panel_prefs
import runtime_env


@contextmanager
def inventory_lock(ctx, *, write=True, wait=False):
    """Serialize writers across HTTP servers, the enrollment CLI and SSH helpers."""
    if not write:
        yield
        return
    if not ctx.is_hosted_mode():
        ctx.DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if ctx.DATA.is_symlink():
        raise ValueError('主机清单目录异常')
    if os.name == 'nt':
        import msvcrt
        fd = os.open(ctx.DATA / '.inventory.lock', os.O_RDWR | os.O_CREAT | os.O_TEMPORARY, 0o600)
    else:
        import fcntl
        fd = os.open(ctx.DATA, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            if os.name == 'nt':
                msvcrt.locking(fd, msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError):
            raise ValueError('正在更新主机或订阅，请稍后重试') from None
        yield
    finally:
        os.close(fd)


def _file(path):
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1)):
        raise ValueError(f"清理路径异常，已停止处理 {path.name}")
    return path.is_file()


def _read(path, kind=dict):
    if not _file(path):
        raise ValueError(f"缺失 {path.name}，无法确认归属")
    try:
        value = json.loads(path.read_bytes())
    except ValueError:
        raise ValueError(f"{path.name} 读取失败，请先核对记录") from None
    if not isinstance(value, kind):
        raise ValueError(f"{path.name} 格式错误，请先核对记录")
    return value


def _depends(row, host_id):
    if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k] for k in ('host_id', 'source_id')):
        raise ValueError("个人订阅分配记录异常，未撤销授权")
    return host_id in (row['host_id'], row['source_id'])


def _check_dependencies(root, host_id, others):
    for host in others:
        receipt = host.get('web_access') or {}
        if host_id in (receipt.get('panel_id'), (receipt.get('previous') or {}).get('panel_id')):
            raise ValueError("该网站仍有发给其他 VPS 的授权，请先撤销")
    default = root / 'subscription-host.json'
    if _file(default):
        selected = _read(default).get('host_id')
        if not isinstance(selected, str) or not selected:
            raise ValueError("全站订阅默认来源记录异常，未撤销授权")
        if selected == host_id:
            raise ValueError("该机是全站订阅默认来源，请先切换到其他 VPS")
    routes = root / 'subscription-routes.json'
    if _file(routes) and any(_depends(row, host_id) for row in _read(routes).values()):
        raise ValueError("仍有个人订阅依赖此机，请先切换订阅来源，再移除主机")


def _replace(path, content, *, create_only=False):
    if not content:
        path.unlink(missing_ok=True)
        return
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
        if create_only:
            os.link(name, path)
        else:
            os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _identity(ctx, host):
    identity = ctx.managed_key_path(host)
    if host.get('managed_identity') and identity is None:
        raise ValueError("找不到托管密钥的安全路径，已暂停清理")
    if identity:
        if identity.parent.is_symlink() or identity.parent.resolve() != ctx.DATA.resolve() / 'keys':
            raise ValueError("密钥目录不能是符号链接")
        _file(identity)
        _file(identity.with_suffix('.pub'))
    return identity


def enrollment_record(ctx, path):
    record = _read(path)
    identity = _identity(ctx, record['host'])
    if not identity or path.name != 'enrollment-' + identity.name + '.json':
        raise ValueError('接入记录与专用密钥不匹配')
    record['host']['identity'] = str(identity)
    return record


def _filtered_files(root, target, others):
    host_id, alias = target['id'], target.get('host_key_alias')
    def filtered(path, original, kept):
        if len(kept) != len(original):
            yield path, json.dumps(kept, ensure_ascii=False, indent=2).encode() if kept else None

    for pattern in ('hosts.before-meta-sync-*.json', 'hosts.before-web-*.json'):
        for path in root.glob(pattern):
            data = _read(path)
            rows = data['hosts']
            kept = [h for h in rows if h['id'] != host_id]
            if len(rows) != len(kept):
                yield path, json.dumps(dict(data, hosts=kept), ensure_ascii=False).encode() if kept else None
    for path in root.glob('subscription-host.json.before-*'):
        if _read(path).get('host_id') == host_id:
            yield path, None
    for path in root.glob('subscription-routes.json.before-*'):
        routes = _read(path)
        yield from filtered(path, routes, {k: r for k, r in routes.items() if not _depends(r, host_id)})
    if alias and not any(h.get('host_key_alias') == alias for h in others):
        for path in (root / 'known_hosts', *root.glob('known_hosts.before-web-*')):
            if _file(path):
                lines = path.read_bytes().splitlines(keepends=True)
                kept = [line for line in lines if line.split()[:1] != [alias.encode()]]
                if len(kept) != len(lines):
                    yield path, b''.join(kept) if any(line.strip() for line in kept) else None
    path = root / 'probe-history.jsonl'
    address = target.get('host')
    if _file(path) and address and not any(h.get('host') == address for h in others):
        lines = path.read_bytes().splitlines(keepends=True)
        kept = [l for l in lines if l.strip() and json.loads(l).get('target_ip') != address]
        if len(kept) != len(lines):
            yield path, b''.join(kept)


def migration_files(ctx, select, *, completed=None):
    """Collect only verified private snapshots. Remove reports last for retryability."""
    root = ctx.DATA
    reports, snapshots, protected = {}, set(), set()
    for path in (*root.glob('website-migration-*.json'), root / 'last-website-rehearsal.json'):
        if not _file(path):
            continue
        row = _read(path)
        if (completed is not None and path.name.startswith('website-migration-')
                and row.get('state') == 'completed' and (row.get('handover') or {}).get('ok') is True):
            completed[path] = row
        archive = Path(row['archive']) if row.get('archive') else None
        if not select(row):
            if archive:
                protected.add(archive.resolve())
            continue
        rehearsal = path.name == 'last-website-rehearsal.json'
        # A first preflight only reads the two hosts. A retry may already own a snapshot or a staged site.
        preflight_only = (row.get('state') == 'failed' and row.get('phase') == 'preflight'
                          and row.get('steps') == [] and not path.name.startswith('website-migration-grants-')
                          and row.keys() <= {'state', 'phase', 'source_id', 'target_id', 'binding',
                                              'steps', 'updated_at', 'error'})
        if not rehearsal and not preflight_only and (
                row.get('state') != 'completed' or (row.get('handover') or {}).get('ok') is not True):
            raise ValueError("整站迁移或交接尚未完成，请先核对并完成交接")
        if archive:
            if (archive.parent.resolve() != root.resolve() or
                    not re.fullmatch(r'offsite-backup-\d{8}-\d{6}-[0-9a-f]{8}\.tar\.gz\.enc', archive.name)):
                raise ValueError("迁移快照路径不属于项目，已停止清理")
            if _file(archive):
                if 'archive_sha256' not in row:
                    password = root / 'backup-passphrase.txt'
                    _file(password)
                    tool = ctx.backup_tool()
                    tool.check_source(tool.decrypt_bytes(archive, password), row['source_id'])
                elif hashlib.sha256(archive.read_bytes()).hexdigest() != row['archive_sha256']:
                    raise ValueError("迁移或演练快照摘要不匹配，请先核验归档")
                snapshots.add(archive.resolve())
        reports[path] = row
    return [*sorted(snapshots - protected), *reports], reports


def _admin_transfer(root, host_id, hosts, completed, changes):
    # A middle VPS may retire before the machine holding the original password.
    previous, following = {}, {}
    for row in completed.values():
        src, dst = row.get('source_id'), row.get('target_id')
        following.setdefault(src, set()).add(dst)
        previous.setdefault(dst, set()).add(src)
    if host_id not in following:
        return set()
    chain = {host_id}
    for edges in (previous, following):
        current = host_id
        while current in edges:
            choices = edges[current]
            if len(choices) != 1:
                raise ValueError("无法确认接替站管理员资料归属，请先核对")
            current = next(iter(choices))
            if (current in chain or current not in hosts or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', current)
                    or len(previous.get(current, ())) > 1 or len(following.get(current, ())) > 1):
                raise ValueError("无法确认接替站管理员资料归属，请先核对")
            chain.add(current)
    dest = root / f'first-website-{current}.txt'
    paths = {root / f'first-website-{hid}.txt' for hid in chain}
    existing = [path for path in paths if _file(path)]
    if existing:
        original = _read(existing[0])
        if any(_read(path) != original for path in existing[1:]):
            raise ValueError("两站的管理员资料不同，请先核对接替站凭据")
        if dest not in existing:
            changes[dest] = existing[0].read_bytes()
    return paths | {path for path, row in completed.items() if row.get('source_id') in chain}


def _prepare(ctx, value, target, *, grant_verified=False):
    root, host_id = ctx.DATA, target['id']
    _file(root / 'hosts.json')
    # Validate path safety up front without pinning fast-local files across long SSH windows.
    for fast_name in ('panel-prefs.json', 'measurements.json', 'device-measurements.json'):
        _file(root / fast_name)
    for pending_name in ('hosts.json.pending', 'subscription-host.pending', 'subscription-routes.pending'):
        if _file(root / pending_name):
            raise ValueError('存在未完成的主机或订阅写入，请先核对记录')
    if target.get('local'):
        raise ValueError("当前托管本机不可删除，可编辑名称")
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', host_id):
        raise ValueError("主机标识格式错误")
    others = [h for h in value['hosts'] if h['id'] != host_id]
    if len(value['hosts']) - len(others) > 1:
        raise ValueError("主机标识重复，无法确认清理范围")
    _check_dependencies(root, host_id, others)
    identity = _identity(ctx, target)
    if identity and _file(identity):
        for field in ('revocation', 'retirement'):
            receipt = target.get(field) or {}
            digest = receipt.get('identity_sha256')
            if receipt.get('state') == 'revoked' and not digest:
                raise ValueError("旧撤钥记录缺少密钥摘要，请先核对当前密钥归属")
            if digest and hashlib.sha256(identity.read_bytes()).hexdigest() != digest:
                raise ValueError("原授权密钥已变化，已停止清理")
    pending, remove = [], []
    for pattern in ('enrollment-key-*.json', 'web-grant-pending-*.json'):
        for path in root.glob(pattern):
            enrollment = path.name.startswith('enrollment-')
            row = enrollment_record(ctx, path) if enrollment else _read(path)
            host = row['host'] if enrollment else row
            same_key = identity and Path(host.get('identity', '')).resolve() == identity
            if host.get('id') == host_id or (enrollment and same_key and host.get('host') == target.get('host')):
                same_endpoint = all(host.get(k) == target.get(k) for k in ('host', 'port', 'host_key_alias'))
                confirmed = (row.get('state') == 'revoked' if enrollment else
                             ctx.is_hosted_mode() and path.name == f'web-grant-pending-{host_id}.json'
                             and grant_verified)
                if not same_key or not same_endpoint or not confirmed:
                    raise ValueError("目标仍有待确认的接入或授权，请先核对")
                remove.append(path)
            else:
                pending.append(host)
    if identity and any(Path(h.get('identity', '')).resolve() == identity for h in others + pending):
        raise ValueError("其他主机或待确认接入还在使用这把密钥，已停止清理")
    changes = dict(_filtered_files(root, target, others + pending))
    update_keys = None
    watched = set()
    if not ctx.is_hosted_mode():
        completed = {}
        files, _ = migration_files(ctx, lambda row: host_id in (
            row.get('source_id'), row.get('target_id')) or host_id in row.get('binding', {}), completed=completed)
        watched = _admin_transfer(root, host_id, {h['id'] for h in others}, completed, changes)
        credential = root / f'first-website-{host_id}.txt'
        if _file(credential):
            remove.append(credential)
        remove.extend(files)
        tag = hashlib.sha256(host_id.encode()).hexdigest()[:16]
        for path in (root / f'node-{tag}-current.json.enc', root / f'offsite-{tag}-current.tar.gz.enc'):
            if _file(path):
                tool = ctx.backup_tool()
                password = root / 'backup-passphrase.txt'
                _file(password)
                if path.name.startswith('node-'):
                    data = json.loads(tool.decrypt_bytes(path, password, require_authenticated=True))
                    if not isinstance(data, dict) or data.get('host_id') != host_id:
                        raise ValueError("节点备份与所选主机不匹配，未清理")
                else:
                    tool.check_source(tool.decrypt_bytes(path, password), host_id)
                remove.append(path)
        if identity and _file(root / 'ssh-keys-current.tar.gz.enc'):
            update_keys = ctx.backup_tool().prepare_key_retirement(root, identity)

    keys = [identity.with_suffix('.pub'), identity] if identity else []
    def versions():
        result = {}
        for path in {*changes, *remove, *keys, *watched}:
            if _file(path):
                stat = path.stat()
                result[path] = stat.st_dev, stat.st_ino, stat.st_size, stat.st_ctime_ns
        return result

    before = versions()
    def check():
        if ctx.load_hosts() != value or versions() != before:
            raise ValueError("主机清单或待清理文件已变化，请重新核对")
        _check_dependencies(root, host_id, others)

    def finish():
        check()
        if update_keys:
            update_keys()
        for path, content in changes.items():
            _replace(path, content, create_only=path in watched)
        # Clean up fast-local stores in fixed lock order: LOCK -> inventory_lock -> PREFS_LOCK -> _STORE_LOCK.
        prefs_lock = getattr(ctx, 'PREFS_LOCK', None)
        if prefs_lock is not None:
            with prefs_lock:
                panel_prefs.cleanup_orphaned_billing_plans(root, host_id)
                measurements_store.remove_host_measurements(root, host_id)
        else:
            panel_prefs.cleanup_orphaned_billing_plans(root, host_id)
            measurements_store.remove_host_measurements(root, host_id)
        # Close ControlMaster socket before deleting key files so the socket path matches the original key fingerprint.
        host_store.close_ssh_mux(ctx, target, force=True)
        # A pending grant may be the only proof of ownership left on a retry.
        for path in [*keys, *remove]:
            path.unlink(missing_ok=True)
        result = dict(value, hosts=others)
        ctx.save_hosts(result)
        return result
    return check, finish


def check_retirement(ctx, source, verifier=None):
    """Preflight the legacy online key-revocation path without removing any file."""
    value = ctx.load_hosts()
    target = next((h for h in value['hosts'] if h['id'] == source['id']), None)
    if not target or target != source or target.get('web_access') or not _identity(ctx, target):
        raise ValueError("旧机记录、托管密钥或网站授权待核对，请先撤销网站授权")
    _prepare(ctx, value, target)
    if ctx.ssh_run(verifier or source, {'action': 'website_presence'}).get('presence') != 'absent':
        raise ValueError("旧机仍有网站或网站状态未确认")


def retire(ctx, value, body):
    target = next((h for h in value['hosts'] if h['id'] == body.get('host_id')), None)
    if target is None:
        raise ValueError("主机不存在")
    destroyed = 'destroyed_host' in body
    verifier = dict(target)
    if destroyed:
        runtime_env.require_local_mode("已销毁主机清理仅限本地面板")
        if not target.get('host') or body['destroyed_host'] != target['host'] or body.get('verification_identity'):
            raise ValueError("请核对已销毁主机的完整地址")
    if body.get('verification_identity'):
        runtime_env.require_local_mode("独立管理密钥复核请在 Mac 本地面板执行")
        path = Path(body['verification_identity']).expanduser().resolve()
        if not path.is_file():
            raise ValueError("找不到独立复核私钥")
        verifier['identity'] = str(path)
    check, finish = _prepare(ctx, value, target)
    revoked = any(target.get(k, {}).get('state') == 'revoked' for k in ('revocation', 'retirement'))
    if destroyed:
        domain = runtime_env.site_domain(data_dir=ctx.DATA) or (dnspod.load_config(ctx.DATA) or {}).get('domain') or ''
        if domain:
            for name in (domain, 'node.' + domain, 'v6.' + domain):
                if name == target['host'] or target['host'] in ctx.public_addresses(name):
                    raise ValueError("主站或节点域名仍指向此 VPS，请先验证切换结果")
    elif not revoked and (target.get('host') or target.get('host_key_alias')):
        status = ctx.ssh_run(verifier, {'action': 'website_presence'})
        if status.get('presence') != 'absent':
            raise ValueError("这是网站服务器或网站状态未确认，请先完成整站迁移或核实部署状态")
    check()
    if target.get('web_access'):
        import web_access
        web_access.revoke(ctx.host_by_id(target['web_access']['panel_id']), target, destroyed=destroyed)
        target.pop('web_access')
        check()
    identity = ctx.managed_key_path(target)
    if identity and not revoked and not destroyed:
        digest = hashlib.sha256(identity.read_bytes()).hexdigest()
        def mark(state):
            if ctx.load_hosts() != value:
                raise ValueError("主机清单已变化，请核对撤权状态")
            target['revocation'] = {'state': state, 'updated_at': int(time.time()), 'identity_sha256': digest}
            ctx.save_hosts(value)
        mark('pending')
        try:
            ctx.revoke_managed_key(verifier, identity)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            host_store.close_ssh_mux(ctx, target, force=True)
            if verifier.get('identity') != target.get('identity'):
                host_store.close_ssh_mux(ctx, verifier, force=True)
            mark('unknown')
            raise
        host_store.close_ssh_mux(ctx, target, force=True)
        if verifier.get('identity') != target.get('identity'):
            host_store.close_ssh_mux(ctx, verifier, force=True)
        mark('revoked')
    try:
        return finish()
    finally:
        if verifier.get('identity') != target.get('identity'):
            host_store.close_ssh_mux(ctx, verifier, force=True)


def remove_grant(ctx, expected, *, apply):
    """Run as the hosted service account. Never remove an unrelated grant or Mac key."""
    with inventory_lock(ctx):
        _remove_grant(ctx, expected, apply=apply)


def _remove_grant(ctx, expected, *, apply):
    host_id = expected['id']
    if not ctx.is_hosted_mode() or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', host_id):
        raise ValueError("网站授权标识异常")
    value = ctx.load_hosts()
    target = next((h for h in value['hosts'] if h['id'] == host_id), None)
    key = ctx.DATA.resolve() / 'keys' / ('mac-grant-' + host_id)
    pending = ctx.DATA / f'web-grant-pending-{host_id}.json'
    registered = target is not None
    if not registered and _file(pending):
        target = _read(pending)
    if not target:
        if key.parent.is_symlink() or _file(key) or _file(key.with_suffix('.pub')):
            raise ValueError("网站授权记录缺失，请核对遗留密钥归属")
        return
    if (not target.get('managed_identity') or target.get('identity') != str(key)
            or any(target.get(k) != expected.get(k) for k in ('id', 'host', 'port', 'host_key_alias'))):
        raise ValueError("网站记录与本次授权不匹配，已停止清理")
    _identity(ctx, target)
    fields = expected.get('public_key', '').split()[:2]
    if len(fields) != 2 or fields[0] != 'ssh-ed25519':
        raise ValueError("网站授权公钥不完整")
    public = key.with_suffix('.pub')
    marker = {'state': 'pending', 'public_key': ' '.join(fields)}
    if _file(public) and public.read_text().split()[:2] != fields:
        raise ValueError("网站授权密钥已变化，已停止清理")
    if _file(key):
        if host_store.managed_public_key(ctx, key).split() != fields:
            raise ValueError("网站授权密钥已变化，已停止清理")
    elif not public.exists() and target.get('revocation') != marker:
        raise ValueError("网站授权密钥缺失，请核对记录后重试")
    _, finish = _prepare(ctx, value, target, grant_verified=True)
    if apply:
        if target.get('revocation') != marker:
            raise ValueError("网站授权预检已过期，请重新撤销")
        finish()
    else:
        target['revocation'] = marker
        if registered:
            ctx.save_hosts(value)
        else:
            runtime_env.atomic_write_json(pending, target)
