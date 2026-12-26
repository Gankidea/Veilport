#!/usr/bin/env python3
"""Recover the website onto an explicitly selected, pinned VPS; never switch DNS."""
import argparse
import getpass
import hashlib
import io
import json
import secrets
import shlex
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PROJECT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(PROJECT/'outputs/vps-control'),str(PROJECT/'outputs/vps-backup')]
import app
import backup_offsite as backup
import rehearse_restore as rehearsal
import restore_service
import hosted
import retirement
import runtime_env
import web_access
from verify_site import verify_site


def snapshot(archive, *, admin_password=None, disaster=False):
    plain=backup.decrypt_bytes(archive,app.DATA/'backup-passphrase.txt',require_authenticated=disaster)
    with tarfile.open(fileobj=io.BytesIO(plain)) as saved:
        state=json.load(saved.extractfile('etc/vps-control/state.json'))
        admin=json.load(saved.extractfile('var/lib/vps-web/admin.json'))
        inventory=json.load(saved.extractfile('var/lib/vps-web/hosts.json'))['hosts']
        host_id=next(h['id'] for h in inventory if h.get('local'))
    node_domain=(state.get('endpoint') or '').strip().lower().rstrip('.')
    if not node_domain:
        raise ValueError('归档 state.json 缺少 endpoint，无法推导站点域名')
    checked=backup.verify_archive(plain, node_domain)
    if not checked['ok'] or (disaster and not checked['disaster_bundle']):
        raise ValueError('加密备份未通过校验')
    password=rehearsal.archive_admin_password(host_id,admin,admin_password)
    domain=node_domain[5:] if node_domain[:5] in ('node.','node-') else node_domain
    return state,password,domain,node_domain


def archive_subscription_plan(archive, target):
    plain=backup.decrypt_bytes(archive,app.DATA/'backup-passphrase.txt')
    with tempfile.TemporaryDirectory() as tmp:
        saved=Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(plain), mode='r:gz') as tf:
            for member_name in (
                'var/lib/vps-web/hosts.json',
                'var/lib/vps-web/subscription-host.json',
                'var/lib/vps-web/subscription-routes.json',
                'etc/vps-control/state.json',
            ):
                try:
                    item=tf.getmember(member_name)
                except KeyError:
                    continue
                if item.isfile():
                    dest=saved/member_name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(tf.extractfile(item).read())
        state=json.loads((saved/'etc/vps-control/state.json').read_text()) if (saved/'etc/vps-control/state.json').is_file() else {}
        return restore_service.plan_subscription_migration(saved, target, node_endpoint=state.get('endpoint'))


def inspect_cross_host_plan(archive, target):
    plan=archive_subscription_plan(archive, target)
    ext_ids=plan['external_host_ids']
    if not ext_ids:
        return plan
    ext_hosts={}
    host_users={}
    for hid in ext_ids:
        ext=app.host_by_id(hid)
        if ext['id']==target['id'] or ext['host']==target['host']:
            raise ValueError('跨机订阅来源主机不能与目标机相同')
        if not ext.get('host_key_alias'):
            raise ValueError(f'第三方节点 {ext.get("name") or hid} 缺少已固定的 SSH 指纹，拒绝迁移')
        ext_hosts[hid]=ext
        node_backup=app.ssh_run(ext, {'action':'backup'})
        host_users[hid]={u['id']:u for u in node_backup.get('users', [])}
    # Load local node backup from archive to verify source/destination token consistency.
    plain=backup.decrypt_bytes(archive,app.DATA/'backup-passphrase.txt')
    with tarfile.open(fileobj=io.BytesIO(plain), mode='r:gz') as tf:
        local_state=json.load(tf.extractfile('etc/vps-control/state.json'))
    host_users[target['id']]={u['id']:u for u in local_state.get('users', [])}
    for uid, row in plan['routes'].items():
        src_u=host_users.get(row['source_id'], {}).get(uid)
        dst_u=host_users.get(row['host_id'], {}).get(uid)
        if not src_u or not dst_u:
            raise ValueError(f'跨机订阅用户 {uid} 在源或目标节点上缺失，拒绝迁移')
        if bool(src_u.get('enabled')) != bool(dst_u.get('enabled')):
            raise ValueError(f'跨机订阅用户 {uid} 启用状态不一致，拒绝迁移')
        token=src_u.get('subscription_token') or ''
        if not token or hashlib.sha256(token.encode()).hexdigest() != row.get('token_hash') or dst_u.get('subscription_token') != token:
            raise ValueError(f'跨机订阅用户 {uid} 令牌与原站路由哈希不匹配，拒绝迁移')
    if plan['sub_host']:
        def_id=plan['sub_host']['host_id']
        def_status=app.ssh_run(ext_hosts[def_id], {'action':'status'})
        if not def_status.get('installed') or not def_status.get('active'):
            raise ValueError(f'默认外部订阅节点 {def_id} 未安装或未运行')
        plan['default_external_users']=list(host_users[def_id].values())
    plan['external_hosts']=ext_hosts
    return plan


def write_remote_subscription_files(target, sub_host, routes, *, clear=False):
    expected = {"subscription-host.json": sub_host, "subscription-routes.json": routes or None}
    script = web_access._PANEL + 'expected=' + repr(expected) + '\nclear=' + repr(clear) + '\n'
    script += 'target=' + repr({k: target[k] for k in ("id", "host", "port")}) + '\n' + r"""
marker=pathlib.Path('/etc/vps-control/staged-website.json')
if not regular(marker): raise ValueError('目标已结束预部署，拒绝更改订阅')
stage=json.loads(marker.read_text())
if stage['state']!='awaiting_verification' or any(stage['target'].get(k)!=v for k,v in target.items()):
    raise ValueError('预部署主机不匹配')
for name,value in expected.items():
    path=root/name
    if regular(path) and (value is None or json.loads(path.read_text())!=value):
        raise ValueError('目标路由已变化，保留现有配置')
for name,value in expected.items():
    if clear:
        (root/name).unlink(missing_ok=True)
    elif value is not None:
        atomic(root/name,json.dumps(value,ensure_ascii=False))
print('{}')
"""
    res=subprocess.run(app.ssh_command(target)+['python3 -'],input=script,text=True,capture_output=True,timeout=30)
    if res.returncode:
        raise RuntimeError(('清理' if clear else '写入')+'新站跨机订阅路由失败：'+res.stderr[-400:])


def clear_remote_subscription_files(target, plan):
    write_remote_subscription_files(target, plan['sub_host'], plan['routes'], clear=True)


def grant_journal(target, *, retry=False):
    tag = hashlib.sha256(target['id'].encode()).hexdigest()[:24]
    prefix = 'website-migration-retry-' if retry else 'website-migration-grants-'
    path = app.DATA / (prefix + tag + '.json')
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1)):
        raise ValueError('跨机授权回执路径异常')
    return path


def grant_binding(source, target, archive, plan):
    return {'state': 'pending_grants', 'source_id': source['id'], 'target_id': target['id'],
            'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
            'binding': {h['id']: [h['host'], h['port'], h.get('host_key_alias')]
                        for h in (source, target, *plan['external_hosts'].values())}}


def rollback_grants(target, plan, path, record):
    if record['routes_started']:
        clear_remote_subscription_files(target, plan)
        record['routes_started'] = False
        runtime_env.atomic_write_json(path, record)
    errors = []
    if 'creating' in record:
        creating = record['creating']
        hid = creating['host_id']
        try:
            web_access.cancel_unpublished_grant(target, plan['external_hosts'][hid], creating['request'])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            errors.append(f'{hid} {error}')
        else:
            del record['creating']
            runtime_env.atomic_write_json(path, record)
    grants = record['public_keys']
    for hid in reversed(list(grants)):
        try:
            web_access.rollback_migration_grant(target, plan['external_hosts'][hid], grants[hid])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            errors.append(f'{hid} {error}')
        else:
            del grants[hid]
            runtime_env.atomic_write_json(path, record)
    if errors:
        raise RuntimeError('；'.join(errors))
    if record.get('stage_backup'):
        runtime_env.atomic_write_json(grant_journal(target, retry=True), dict(record, state='rolled_back'))
    path.unlink(missing_ok=True)


def retry_grant_rollback(source, target, archive):
    path = grant_journal(target)
    record = json.loads(path.read_text())
    plan = archive_subscription_plan(archive, target)
    plan['external_hosts'] = {hid: app.host_by_id(hid) for hid in plan['external_host_ids']}
    expected = grant_binding(source, target, archive, plan)
    if 'creating' in record:
        creating = record['creating']
        if (not isinstance(creating, dict) or creating.get('host_id') not in plan['external_hosts']
                or not isinstance(creating.get('request'), str) or record.get('routes_started')
                or creating['host_id'] in (record.get('public_keys') or {})):
            raise ValueError('未确认的密钥创建记录无效')
    if (any(record.get(k) != v for k, v in expected.items())
            or not isinstance(record.get('routes_started'), bool)
            or not isinstance(record.get('public_keys'), dict)
            or not record['public_keys'].keys() <= plan['external_hosts'].keys()):
        raise ValueError('迁移回执与归档、主机或固定指纹不匹配')
    rollback_grants(target, plan, path, record)
    return {'rolled_back': True}


def _verification_subscriptions(target, state, plan):
    # The portal selects routes by token, not UUID. Two hosts can share a UUID.
    local = target['id']
    default = plan.get('sub_host') or {'host_id': local}
    users = {local: state['users']}
    if plan.get('default_external_users') is not None:
        users[default['host_id']] = plan['default_external_users']

    def source_users(hid):
        if hid not in users:
            users[hid] = app.ssh_run(app.host_by_id(hid), {'action': 'backup'})['users']
        return users[hid]

    routed = {}
    for uid, row in plan['routes'].items():
        user = next((u for u in source_users(row['source_id']) if u['id'] == uid), None)
        token = (user or {}).get('subscription_token')
        if not token or hashlib.sha256(token.encode()).hexdigest() != row['token_hash'] or token in routed:
            raise ValueError('原订阅路由与来源用户凭据不一致')
        routed[token] = user, row
    selected = list(routed.values())
    selected.extend((u, default) for u in source_users(default['host_id'])
                    if u.get('subscription_token') not in routed)
    nodes = {}
    subscriptions = []
    for user, row in selected:
        if not user.get('enabled') or not user.get('subscription_token'):
            continue
        hid = row['host_id']
        if hid not in nodes:
            host = target if hid == local else app.host_by_id(hid)
            live = app.ssh_run(host, {'action': 'status'})['node']
            if hid == local and live.get('public_ipv4') and live['public_ipv4'] != target['host']:
                raise ValueError('目标机当前公网 IPv4 与选定地址不一致')
            # Only live addresses from the selected host may replace the two managed names.
            expected = state if hid == local else live
            nodes[hid] = {k: expected[k] for k in ('endpoint', 'ipv6_endpoint', 'port', 'sni',
                                                   'public_key', 'short_id') if k in expected}
            nodes[hid].update(public_ipv4=live.get('public_ipv4'), public_ipv6=live.get('public_ipv6'))
        node = nodes[hid]
        subscriptions.append((user, dict(node, endpoint=row.get('endpoint') or node['endpoint'])))
    return subscriptions


def verify(target,archive,plan=None,*,admin_password=None,disaster=False,defer_infra_start=False):
    state,password,domain,node_domain=snapshot(archive,admin_password=admin_password,disaster=disaster)
    if plan is None:
        plan=archive_subscription_plan(archive, target)
    info=app.ssh_run(target,{'action':'inspect_retirement'})
    infra_subs = [str(s).strip().lower() for s in (info.get('infra_subdomains') or ())]
    has_infra = bool(infra_subs)
    has_vault = 'vault' in infra_subs
    vault_domain = (f'vault.{domain}' if (has_vault and not defer_infra_start) else None)
    extra_app_domains = [
        f'{sub}.{domain}'
        for sub in infra_subs
        if sub not in ('', '@', 'node', 'v6', 'vault')
    ] if (has_infra and not defer_infra_start) else []
    verify_kwargs = {'subscriptions': _verification_subscriptions(target, state, plan), 'all_formats': True}
    if vault_domain:
        verify_kwargs['vault_domain'] = vault_domain
    if extra_app_domains:
        verify_kwargs['app_domains'] = extra_app_domains
    checks=verify_site(target['host'],state,password,domain,**verify_kwargs)
    node=dict(state,endpoint=target['host'],public_ipv4=target['host'],public_ipv6=info.get('public_ipv6') or '')
    trace=app.probe(node)
    expected_exits=app.client_export.expected_exit_ips(node, target['host'])
    if not app.client_export.exit_ip_matches(trace['exit_ip'], expected_exits):
        raise RuntimeError('节点出口不是所选目标机，未通过验收')
    if not info['services_active']:
        raise RuntimeError('目标服务未全部运行')
    if has_infra and not defer_infra_start and not info.get('infra_active'):
        raise RuntimeError('目标基础设施容器（/opt/infra）未全部健康运行')
    if not plan.get('sub_host') and not info['local_subscription']:
        raise RuntimeError('目标订阅来源验收失败')
    if plan.get('sub_host'):
        script="import json,pathlib;p=pathlib.Path('/var/lib/vps-web/subscription-host.json');print(json.loads(p.read_text()).get('host_id') if p.is_file() else '')"
        actual_sub=subprocess.run(app.ssh_command(target)+['python3 -c '+shlex.quote(script)],capture_output=True,text=True,timeout=20).stdout.strip()
        if actual_sub != plan['sub_host']['host_id']:
            raise RuntimeError('新站默认外部订阅指向与迁移计划不一致')
    result=subprocess.run(app.ssh_command(target)+['systemctl is-enabled nginx vps-web vps-xray'],
                          capture_output=True,text=True,timeout=25)
    if result.returncode or result.stdout.splitlines()!=['enabled']*3:
        raise RuntimeError('目标持久服务未全部启用')
    checks.update({'shared_443':True,'exit_ip':trace['exit_ip'],'persistent_services':True})
    if has_infra:
        checks['infra_active'] = bool(info.get('infra_active'))
        checks['infra_deferred'] = bool(defer_infra_start)
    return checks


def stage(source,target,archive,*,disaster=False,admin_password=None,defer_infra_start=False):
    if source['id']==target['id'] or source['host']==target['host'] or target.get('local'):
        raise ValueError('源机和目标机必须不同')
    if not all(h.get('host_key_alias') for h in (source,target)):
        raise ValueError('两台主机均须固定已独立核对的指纹')
    state,password,domain,node_domain=snapshot(archive,admin_password=admin_password,disaster=disaster)
    path = grant_journal(target)
    if path.exists():
        raise ValueError('存在未完成的跨机授权，请先核对并执行 --mode rollback-grants')
    if grant_journal(target, retry=True).exists():
        raise ValueError('上次预部署已回退，请使用 --mode verify 复核后重建跨机授权')
    plan=inspect_cross_host_plan(archive, target)
    cross_host_plan=(
        {'mode':'stage','target_id':target['id'],'external_host_ids':plan['external_host_ids']}
        if plan['external_host_ids'] else None
    )
    binary=None if disaster else rehearsal.source_binary(source)
    payload=rehearsal.build_payload(archive,binary,target,cross_host_plan=cross_host_plan,admin_password=password)
    runner=Path(rehearsal.__file__).with_name('restore_service.py')
    script='DOMAIN='+repr(domain)+'\nNODE_DOMAIN='+repr(node_domain)+'\nDEFER_INFRA_START='+repr(bool(defer_infra_start))+'\n'+runner.read_text()
    result=subprocess.run(app.ssh_command(target)+['python3 -B -c '+shlex.quote(script)],
                          input=payload,capture_output=True,timeout=600)
    lines=result.stdout.decode(errors='replace').splitlines()
    if result.returncode:
        # Remote exceptions contain no payload; preserve backup and failure stage for recovery.
        raise RuntimeError('目标恢复失败：'+result.stderr.decode(errors='replace')[-800:]+' '+ ' '.join(lines)[-500:])
    restore_info=json.loads(lines[-1])
    if plan['external_host_ids']:
        checks = stage_grants(source, target, archive, plan, restore_info.get('backup'), admin_password, disaster, defer_infra_start=defer_infra_start)
        restore_info['cross_host_grants']=plan['external_host_ids']
        return {'restore':restore_info,'checks':checks}
    return {'restore':restore_info,'checks':verify(target,archive,plan=plan,admin_password=admin_password,disaster=disaster,defer_infra_start=defer_infra_start)}


def stage_grants(source, target, archive, plan, stage_backup, admin_password, disaster, *, defer_infra_start=False):
    path = grant_journal(target)
    record = dict(grant_binding(source, target, archive, plan), public_keys={}, routes_started=False,
                  stage_backup=stage_backup)
    def record_grant(hid, public):
        if public is None:
            record['creating'] = {'host_id': hid, 'request': secrets.token_hex(16)}
            runtime_env.atomic_write_json(path, record)
            return record['creating']['request']
        del record['creating']
        record['public_keys'][hid] = public
        runtime_env.atomic_write_json(path, record)
    try:
        for hid in plan['external_host_ids']:
            ext_host=plan['external_hosts'][hid]
            receipt=web_access.grant_for_migration(target, ext_host, record_grant)
            record['public_keys'][hid]=receipt['public_key']
        record['routes_started'] = True
        runtime_env.atomic_write_json(path, record)
        write_remote_subscription_files(target, plan['sub_host'], plan['routes'])
        checks=verify(target,archive,plan=plan,admin_password=admin_password,disaster=disaster,defer_infra_start=defer_infra_start)
    except Exception as err:
        try:
            rollback_grants(target, plan, path, record)
        except Exception as rollback_error:
            raise RuntimeError(f'跨机订阅授权或验证失败：{err}。回退未完成：{rollback_error}。'
                               '保留回执，请核对后使用 --mode rollback-grants 重试') from err
        raise RuntimeError(f'跨机订阅授权或验证失败，已回退新站跨机路由与临时授权：{err}') from err
    grant_journal(target, retry=True).unlink(missing_ok=True)
    path.unlink()
    return checks


def verify_or_resume(source, target, archive, *, admin_password=None, disaster=False, defer_infra_start=False):
    if grant_journal(target).exists():
        raise ValueError('跨机授权尚未完成，请先核对并执行 --mode rollback-grants')
    retry = grant_journal(target, retry=True)
    if not retry.exists():
        return verify(target, archive, admin_password=admin_password, disaster=disaster, defer_infra_start=defer_infra_start)
    record = json.loads(retry.read_text())
    report = app.migration_report(source, target)
    if report and (report.get('state') not in ('failed', 'interrupted', 'running')
                   or report.get('cutover_at') or report.get('archive_sha256') != record.get('archive_sha256')):
        raise ValueError('迁移已切换或记录不匹配，禁止重建跨机授权')
    plan = archive_subscription_plan(archive, target)
    plan['external_hosts'] = {hid: app.host_by_id(hid) for hid in plan['external_host_ids']}
    expected = dict(grant_binding(source, target, archive, plan), state='rolled_back',
                    public_keys={}, routes_started=False, stage_backup=record.get('stage_backup'))
    if (expected != record or not record['stage_backup'] or not plan['external_host_ids']
            or not source.get('host_key_alias') or not target.get('host_key_alias') or target.get('local')):
        raise ValueError('回退记录与归档、主机或固定指纹不匹配')
    _, _, domain, _ = snapshot(archive, admin_password=admin_password, disaster=disaster)
    plan = inspect_cross_host_plan(archive, target)
    checked = grant_binding(source, target, archive, plan)
    if any(checked[k] != record[k] for k in ('binding', 'archive_sha256')):
        raise ValueError('复核期间主机或归档发生变化')
    if set(app.public_addresses(domain)) != {source['host']}:
        raise ValueError('无法确认主站仍指向源机，停止重建跨机授权')
    identity = {k: target[k] for k in ('id', 'host', 'port')}
    script = web_access._PANEL + 'identity=' + repr(identity) + '\nbackup=' + repr(record['stage_backup'])
    script += '\nexternal=' + repr(plan['external_host_ids']) + '\n' + r"""
marker=pathlib.Path('/etc/vps-control/staged-website.json')
if not regular(marker) or not regular(hosts): raise ValueError('缺少预部署标记或清单')
stage=json.loads(marker.read_text())
inventory=json.loads(hosts.read_text())['hosts']
if (stage.get('state')!='awaiting_verification' or stage.get('backup')!=backup
    or stage.get('external_host_ids')!=external or len(inventory)!=1 or not inventory[0].get('local')
    or any(row.get(k)!=v for row in (stage['target'],inventory[0]) for k,v in identity.items())):
    raise ValueError('预部署标记或清单不匹配')
if any(regular(root/name) for name in ('subscription-host.json','subscription-routes.json')) or any(root.glob('web-grant-pending-*.json')):
    raise ValueError('目标已存在订阅路由或未完成授权，请先核对')
print('{}')
"""
    web_access.execute(target, script)
    return stage_grants(source, target, archive, plan, record['stage_backup'], admin_password, disaster, defer_infra_start=defer_infra_start)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',required=True)
    parser.add_argument('--target',required=True)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--mode',choices=['rehearse','stage','verify','rollback-grants'],default='rehearse')
    parser.add_argument('--disaster',action='store_true',help='使用认证灾备包，源机无需在线')
    parser.add_argument('--defer-infra-start',action='store_true',help='切流前延迟启动 /opt/infra 容器（防临期证书提前 ACME 续签）')
    parser.add_argument('--prompt-admin-password',action='store_true',help='交互输入原管理员密码')
    args=parser.parse_args()
    source,target=app.host_by_id(args.source),app.host_by_id(args.target)
    if source['id']==target['id'] or source['host']==target['host']:
        parser.error('源机和目标机必须不同')
    if args.prompt_admin_password and not sys.stdin.isatty():
        parser.error('管理员密码需在交互式终端输入')
    try:
        password=getpass.getpass('归档对应的管理员密码：') if args.prompt_admin_password else None
        if args.mode=='rehearse':
            if args.disaster:
                snapshot(args.archive,admin_password=password,disaster=True)
            plan=inspect_cross_host_plan(args.archive, target)
            cross=(
                {'mode':'rehearse','target_id':target['id'],'external_host_ids':plan['external_host_ids']}
                if plan['external_host_ids'] else None
            )
            result={'checks':rehearsal.rehearse(source,target,args.archive,cross_host_plan=cross,
                                                disaster=args.disaster,admin_password=password)}
        elif args.mode=='rollback-grants':
            with retirement.inventory_lock(app):
                result=retry_grant_rollback(app.host_by_id(args.source),app.host_by_id(args.target),args.archive)
        elif args.mode=='verify':
            result={'checks':verify_or_resume(source,target,args.archive,admin_password=password,disaster=args.disaster,defer_infra_start=args.defer_infra_start)}
        else:
            result=stage(source,target,args.archive,disaster=args.disaster,admin_password=password,defer_infra_start=args.defer_infra_start)
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as error:
        print(str(error),file=sys.stderr);return 1
    print(json.dumps(result,ensure_ascii=False))
    return 0


if __name__=='__main__': sys.exit(main())
