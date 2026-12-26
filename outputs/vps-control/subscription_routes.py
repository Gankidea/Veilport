"""Explicit default and per-person subscription sources, owned by each public panel."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import secrets
import subprocess
import time

import app
import runtime_env

RESOLVE_CACHE_TTL_SEC = 15.0
_RESOLVE_CACHE = runtime_env.TTLCache(default_ttl=RESOLVE_CACHE_TTL_SEC, max_entries=64)


def invalidate_resolve_cache():
    _RESOLVE_CACHE.clear()


def _routing_files_stamp():
    stamps = []
    for name in ('subscription-routes.json', 'subscription-host.json', 'hosts.json'):
        p = app.DATA / name
        try:
            st = p.stat()
            stamps.append((name, st.st_mtime_ns, st.st_size))
        except OSError:
            stamps.append((name, 0, 0))
    return tuple(stamps)


def routes():
    path = app.DATA / 'subscription-routes.json'
    return json.loads(path.read_text()) if path.exists() else {}


def save(path, value):
    backup = path.with_name(path.name + '.before-current')
    if path.is_symlink() or backup.is_symlink():
        raise ValueError('订阅清单路径异常')
    if path.exists():
        app.atomic_write_json(backup, json.loads(path.read_text()))
    # A failed legacy rotation must not trigger a rollback of an already published user.
    for previous in path.parent.glob(path.name + '.before-*'):
        if previous.name.removeprefix(path.name + '.before-').isdigit() and not previous.is_symlink():
            previous.unlink(missing_ok=True)
    app.atomic_write_json(path, value)
    invalidate_resolve_cache()


def default_source():
    path = app.DATA / 'subscription-host.json'
    if path.exists():
        return app.host_by_id(json.loads(path.read_text())['host_id'])
    host = next((h for h in app.load_hosts()['hosts'] if h.get('local')), None)
    if host is None:
        raise ValueError('订阅服务尚未配置')
    return host


def published_default(node, host):
    path = app.DATA / 'subscription-host.json'
    if path.exists():
        published = json.loads(path.read_text())
        if published['host_id'] == host['id'] and published.get('endpoint'):
            return dict(node, endpoint=published['endpoint'])
    return node


def available(host):
    expires = host.get('key_expires_at')
    return not host.get('revocation') and not host.get('retirement') and (expires is None or expires > time.time())


def _host_usage_entry(host, status):
    node = status.get('node')
    installed = bool(status.get('installed'))
    if not installed or not node:
        return {
            'host_id': host['id'],
            'name': host.get('name') or host.get('host') or host['id'],
            'local': bool(host.get('local')),
            'state': 'not_installed',
            'error': None,
            'monitor_enabled': False,
            'usage_summary': None,
            'users': [],
        }
    monitor_enabled = bool(node.get('monitor_enabled'))
    users = [
        {k: v for k, v in user.items() if k != 'subscription_token'}
        for user in (node.get('users') or [])
    ]
    return {
        'host_id': host['id'],
        'name': host.get('name') or host.get('host') or host['id'],
        'local': bool(host.get('local')),
        'state': 'ok' if monitor_enabled else 'monitor_off',
        'error': None,
        'monitor_enabled': monitor_enabled,
        'usage_summary': status.get('usage_summary'),
        'users': users,
    }


def _collect_host_usage(host):
    if not available(host):
        return {
            'host_id': host['id'],
            'name': host.get('name') or host.get('host') or host['id'],
            'local': bool(host.get('local')),
            'state': 'unauthorized',
            'error': '网站授权不可用或已撤销',
            'monitor_enabled': False,
            'usage_summary': None,
            'users': [],
        }
    try:
        status = app.ssh_run(host, {'action': 'status'})
    except Exception:
        return {
            'host_id': host['id'],
            'name': host.get('name') or host.get('host') or host['id'],
            'local': bool(host.get('local')),
            'state': 'unavailable',
            'error': '暂时无法连接该 VPS 读取状态',
            'monitor_enabled': False,
            'usage_summary': None,
            'users': [],
        }
    return _host_usage_entry(host, status)


def settings():
    if not app.is_hosted_mode():
        raise ValueError('请在公网面板分配公开订阅来源')
    source = default_source()
    status = app.ssh_run(source, {'action': 'status'})
    node = status.get('node')
    configuration = {'installed': status['installed'], 'usage_summary': status.get('usage_summary')}
    if node:
        node = published_default(node, source)
        configuration['node'] = {
            k: node[k]
            for k in ('endpoint', 'ipv6_endpoint', 'port', 'sni', 'monitor_enabled',
                      'auto_enforce_limits', 'monthly_auto_reset', 'monthly_reset_day')
            if k in node
        }
        configuration['node']['users'] = [
            {k: v for k, v in user.items() if k != 'subscription_token'} for user in node['users']
        ]
    all_hosts = app.load_hosts()['hosts']
    others = [h for h in all_hosts if h['id'] != source['id']]
    other_entries = {}
    if others:
        with ThreadPoolExecutor(max_workers=min(4, len(others))) as pool:
            futures = [(h['id'], pool.submit(_collect_host_usage, h)) for h in others]
            for hid, fut in futures:
                other_entries[hid] = fut.result()
    usage_by_host = [
        _host_usage_entry(h, status) if h['id'] == source['id'] else other_entries[h['id']]
        for h in all_hosts
    ]
    return {'default_host_id': source['id'], 'configuration': configuration,
            'target_ids': [h['id'] for h in all_hosts if available(h)],
            'routes': {uid: {k: row[k] for k in ('host_id', 'source_id', 'deleting') if k in row}
                       for uid, row in routes().items()},
            'usage_by_host': usage_by_host}


def publish(target, source=None, user_id=None, inherit=False):
    if not app.is_hosted_mode():
        raise ValueError('请在公网面板确认订阅来源')
    if not available(target) or not available(app.host_by_id(target['id'])):
        raise ValueError('所选 VPS 的网站授权不可用')
    default = default_source()
    value = routes()
    if user_id:
        previous = value.get(user_id)
        expected_source = previous['source_id'] if previous else default['id']
        if source is None or source['id'] != expected_source:
            raise ValueError('原配置所在主机与当前分配不一致，请刷新配置列表后重试')
        inherit = inherit or (target['id'] == default['id'] == source['id'])
        if inherit and (target['id'] != default['id'] or source['id'] != default['id']):
            raise ValueError('原配置不在默认 VPS，无法改为跟随默认')
    else:
        source = default
    status = app.ssh_run(target, {'action': 'status'})
    if not status['installed'] or not status['active']:
        raise ValueError('该主机没有正在运行的节点')
    origin = app.ssh_run(source, {'action': 'backup'})
    users = [u for u in origin['users'] if not user_id or u['id'] == user_id]
    if not users:
        raise ValueError('原配置不存在，请刷新配置列表后重试')
    if user_id and not users[0].get('subscription_token'):
        raise ValueError('请先从「导入配置」生成此配置的订阅')
    candidates = {u['id']: u for u in app.ssh_run(target, {'action': 'backup'})['users']}
    importing = bool(user_id and user_id not in candidates)
    import_user = None
    if importing:
        import_user = {k: v for k, v in users[0].items() if k not in ('enforced_suspended', 'enforced_reason')}
    if importing and any(u.get('subscription_token') == users[0]['subscription_token'] for u in candidates.values()):
        raise ValueError('目标 VPS 的订阅凭据已被其他配置使用')
    route = None
    try:
        if importing:
            app.ssh_run(target, {'action': 'import_subscription_user', 'user': import_user})
            saved = app.ssh_run(target, {'action': 'backup'})
            candidates = {u['id']: u for u in saved['users']}
        for user in users:
            if not user.get('subscription_token'):
                continue
            candidate = candidates.get(user['id'], {})
            if (candidate.get('subscription_token') != user['subscription_token'] or
                    candidate.get('enabled') != user.get('enabled')):
                raise ValueError('目标机与原订阅的凭据或启用状态不一致，已阻止切换')
        node = dict(status['node'])
        endpoint = node['endpoint'] if target.get('local') else target['host']
        node['endpoint'] = endpoint
        if user_id and users[0]['enabled']:
            node['users'] = [candidates[user_id]]
        test = app.probe_entries(node, target['host'])
        for path in test['paths']:
            if not path['ok']:
                reason = path.get('error') or '真实出口与所选 VPS 不一致'
                raise ValueError(f"{path['label']}验证失败，{reason}，未发布订阅")
        if user_id:
            if inherit:
                value.pop(user_id, None)
            else:
                row = value[user_id] = {'host_id': target['id'], 'source_id': source['id'], 'endpoint': endpoint,
                                        'token_hash': hashlib.sha256(users[0]['subscription_token'].encode()).hexdigest()}
                route = {k: row[k] for k in ('host_id', 'source_id')}
            save(app.DATA / 'subscription-routes.json', value)
        else:
            for row in value.values():
                if row['source_id'] == source['id']:
                    row['source_id'] = target['id']
            route_path = app.DATA / 'subscription-routes.json'
            if value:
                save(route_path, value)
            try:
                save(app.DATA / 'subscription-host.json', {'host_id': target['id'], 'endpoint': endpoint})
            except (ValueError, OSError):
                if value:
                    try:
                        route_path.with_name(route_path.name + '.before-current').replace(route_path)
                    except OSError:
                        raise ValueError('默认订阅保存失败，个人订阅来源未能回退，请核对分配') from None
                raise
    except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        if importing:
            try:
                app.ssh_run(target, {'action': 'rollback_subscription_import', 'user': import_user})
            except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError):
                raise RuntimeError('原订阅仍指向原 VPS，目标 VPS 的临时导入未能确认清理') from None
        if isinstance(error, ValueError):
            raise
        raise RuntimeError('无法验证或保存所选 VPS，原订阅分配保持不变') from None
    return {'test': test, 'host_id': target['id'], 'user_id': user_id, 'route': route}


def resolve(token, *, use_cache=True):
    digest = hashlib.sha256(token.encode()).hexdigest()
    cache_key = (digest, str(app.DATA), _routing_files_stamp())
    gen = _RESOLVE_CACHE.generation() if use_cache else None
    if use_cache:
        cached = _RESOLVE_CACHE.get(cache_key)
        if cached is not None:
            return cached
    assignments = routes()
    matches = [(uid, r) for uid, r in assignments.items() if r['token_hash'] == digest]
    if matches:
        if len(matches) != 1 or matches[0][1].get('deleting'):
            raise ValueError('订阅分配待核对')
        uid, row = matches[0]
        original = app.ssh_run(app.host_by_id(row['source_id']), {'action': 'subscription_config', 'token': token})
        host = app.host_by_id(row['host_id'])
        node = (original if host['id'] == row['source_id'] else
                app.ssh_run(host, {'action': 'subscription_config', 'token': token}))
        if node['users'][0]['id'] != uid or original['users'][0]['id'] != uid:
            raise ValueError('订阅用户不一致')
        node = dict(node, endpoint=row['endpoint'])
    else:
        host = default_source()
        node = app.ssh_run(host, {'action': 'subscription_config', 'token': token})
        # A reset may have reached the authority before the assignment was saved.
        if node['users'][0]['id'] in assignments:
            raise ValueError('个人订阅同步未完成，请核对分配')
        node = published_default(node, host)
    name = host.get('name') or node['name']
    resolved = dict(node, name=name, subscription_name=name)
    if use_cache:
        _RESOLVE_CACHE.set(cache_key, resolved, ttl=RESOLVE_CACHE_TTL_SEC, expected_gen=gen)
    return resolved


_FAILURES = (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError)


def _lookup(host, uid):
    users = app.ssh_run(host, {'action': 'backup'})['users']
    return users, next((u for u in users if u['id'] == uid), None)


def _digest(user):
    return hashlib.sha256(user['subscription_token'].encode()).hexdigest()


def _delete_assigned(assignments, uid, copies):
    # Once deletion starts, never recreate revoked credentials after a lost reply.
    path = app.DATA / 'subscription-routes.json'
    row = assignments[uid]
    for host, users, user in copies:
        if user and not any(u['enabled'] and u['id'] != uid for u in users):
            raise ValueError('每台 VPS 至少保留一位其他已启用用户，未删除')
    row['deleting'] = True
    save(path, assignments)
    result = None
    try:
        for host, _, user in copies:
            if user:
                result = app.ssh_run(host, {'action':'delete_user', 'user_id':uid, 'expected_user':user})
        del assignments[uid]
        save(path, assignments)
    except _FAILURES:
        raise RuntimeError('删除未确认，订阅已暂停分发。请恢复连接并重试删除。') from None
    return result or app.ssh_run(copies[-1][0], {'action':'status'})


def change_user(host, request):
    uid = request['user_id']
    assignments = routes()
    row = assignments.get(uid)
    if not row or host['id'] not in (row['source_id'], row['host_id']):
        try:
            return app.ssh_run(host, request)
        finally:
            invalidate_resolve_cache()
    op = request['action']
    if row.get('deleting') and op != 'delete_user':
        raise ValueError('请先完成此前中断的删除')
    copies = []
    for hid in dict.fromkeys((row['host_id'], row['source_id'])):
        server = app.host_by_id(hid)
        users, user = _lookup(server, uid)
        if user is None:
            if op != 'delete_user':
                raise ValueError('跨机配置缺失，请先核对分配')
        elif not user.get('subscription_token') or _digest(user) != row['token_hash']:
            raise ValueError('订阅凭据已变化，请核对分配')
        copies.append((server, users, user))
    if op == 'delete_user':
        return _delete_assigned(assignments, uid, copies)
    original = copies[-1][2]
    if op == 'subscription_reset':
        if not original['enabled']:
            raise ValueError('用户已停用')
        token = secrets.token_urlsafe(32)
        change = {'action':'set_subscription_token', 'user_id':uid, 'token':token}
    elif op == 'toggle_user':
        change = {'action':'set_user_enabled', 'user_id':uid,
                  'enabled':request.get('enabled', not original['enabled'])}
    else:
        change = request
    written = []
    try:
        for server, _, user in copies:
            written.append((server, user))
            result = app.ssh_run(server, dict(change, expected_user=user))
        if op == 'subscription_reset':
            row['token_hash'] = hashlib.sha256(token.encode()).hexdigest()
            save(app.DATA / 'subscription-routes.json', assignments)
            return {'token':token}
        invalidate_resolve_cache()
        return result
    except _FAILURES:
        uncertain = False
        def _norm_user(u):
            if not isinstance(u, dict):
                return u
            cleaned = {k: v for k, v in u.items() if k not in ('enforced_suspended', 'enforced_reason')}
            if cleaned.get('max_online_ips') == 0:
                cleaned.pop('max_online_ips', None)
            return cleaned
        for server, before in reversed(written):
            try:
                _, current = _lookup(server, uid)
                if current == before:
                    continue
                if op == 'subscription_reset':
                    expected = dict(before, subscription_token=token)
                    undo = dict(change, token=before['subscription_token'])
                elif op == 'toggle_user':
                    expected = dict(before, enabled=change['enabled'])
                    undo = dict(change, enabled=before['enabled'])
                else:
                    fields = ('name', 'note', 'quota_gb', 'expires_at', 'monitor', 'max_online_ips')
                    expected = dict(before, **{k:change[k] for k in fields if k in change})
                    undo = {'action':'update_user', 'user_id':uid, **{k:before[k] for k in fields if k in before}}
                    if 'max_online_ips' in change and 'max_online_ips' not in before:
                        undo['max_online_ips'] = 0
                if _norm_user(current) != _norm_user(expected):
                    uncertain = True
                    continue
                app.ssh_run(server, dict(undo, expected_user=current))
            except _FAILURES:
                uncertain = True
        invalidate_resolve_cache()
        if uncertain:
            raise RuntimeError('跨机更新未完全确认，请核对源机和目标机状态') from None
        raise
