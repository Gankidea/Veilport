"""Mac authorizes a separate source-restricted key for a public panel; no original keys leave Mac."""
import json
import re
import subprocess

import app


def execute(panel, script):
    cmd = app.host_store.disable_ssh_mux_in_command(app.ssh_command(panel)) + ['python3 -']
    result = subprocess.run(cmd, input=script, text=True,
                            capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError('公网授权步骤未完成，保留记录供重试：' + result.stderr[-500:])
    return json.loads(result.stdout)


def save(target, receipt):
    value = app.load_hosts()
    host = next(h for h in value['hosts'] if h['id'] == target['id'])
    if receipt is None:
        host.pop('web_access', None)
    else:
        host['web_access'] = receipt
    app.save_hosts(value)


def remove_authorized_key_from_target(target, public_key):
    app.revoke_public_key(target, public_key)


def clear_previous(target, receipt):
    previous = receipt.get('previous')
    if not previous:
        return receipt
    if (previous.get('target_id') != target['id'] or previous.get('previous') or not previous.get('public_key')
            or previous['public_key'].split()[:2] == receipt['public_key'].split()[:2]):
        raise ValueError('旧授权记录不匹配，请核对后重试')
    if previous.get('state') != 'revoked':
        try:
            remove_authorized_key_from_target(target, previous['public_key'])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            raise RuntimeError('旧授权撤销失败，已保留回执，请重试：' + str(error)) from error
    clean = dict(receipt)
    clean.pop('previous')
    save(target, clean)
    return clean


_PANEL = r'''
import fcntl, hashlib, json, os, pathlib, pwd, stat, subprocess, tempfile, time
root=pathlib.Path('/var/lib/vps-web')
lock=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:
    raise ValueError('网站正在更新主机或订阅，请稍后重试') from None
account=pwd.getpwnam('vps-web')
def regular(path):
    try: info=path.lstat()
    except FileNotFoundError: return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError('拒绝处理链接或特殊文件 '+path.name)
    return True
def atomic(path,content):
    regular(path)
    fd,temp=tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd,'w') as stream:
            stream.write(content)
            stream.flush()
            os.fchown(fd,account.pw_uid,account.pw_gid)
            os.fchmod(fd,0o600)
        os.replace(temp,path)
    finally:
        pathlib.Path(temp).unlink(missing_ok=True)
def conflicts(a,b):
    return any(a.get(k) and a[k]==b.get(k) for k in ('id','host','host_key_alias','identity'))
def key_hashes(key):
    return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (key,key.with_suffix('.pub')) if regular(p)}
def check_pending(record,expected=None,*,cancelling=False):
    for pattern in ('web-grant-pending-*.json','enrollment-key-*.json'):
        for path in root.glob(pattern):
            regular(path)
            row=json.loads(path.read_text())
            if path.name.startswith('enrollment-'): row=row['host']
            if path==expected:
                if cancelling: continue
                if record.get('migration_request'):
                    if row.pop('migration_files',None)!=key_hashes(pathlib.Path(record['identity'])):
                        raise ValueError('预部署密钥已变化，停止提交')
                if row!=record: raise ValueError('待确认授权已变化，请先核对')
            elif conflicts(row,record):
                raise ValueError('存在冲突的待确认授权或接入')
hosts=root/'hosts.json'
'''

_GRANT = _PANEL + r'''
regular(hosts)
value=json.loads(hosts.read_text())
matches=[h for h in value['hosts'] if conflicts(h,record)]
if matches:
    existing=matches[0]
    if (len(matches)!=1 or existing.get('local') or existing.get('revocation') or existing.get('retirement')
        or any(existing.get(k)!=record[k] for k in ('id','host','port','user','identity','managed_identity','host_key_alias'))):
        raise ValueError('公网授权冲突或正在撤销，请先核对')
pending=root/('web-grant-pending-'+record['id']+'.json')
check_pending(record,pending)
p=pathlib.Path(record['identity'])
p.parent.mkdir(mode=0o700,exist_ok=True)
directory=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
os.fchown(directory,account.pw_uid,account.pw_gid)
os.fchmod(directory,0o700)
pub=p.with_suffix('.pub')
if regular(p)!=regular(pub): raise ValueError('网站授权密钥不完整')
known=root/'known_hosts'
existing_pins=[r for r in known.read_text().splitlines() if r.strip()] if regular(known) else []
if any(r.split()[0]==record['host_key_alias'] and r.strip()!=pin.strip() for r in existing_pins):
    raise ValueError('网站已保存的指纹不一致')
'''


def grant(panel, target, replace_old_panel=False, *, migration=None):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', target['id']):
        raise ValueError('主机标识格式错误')
    if panel['id'] == target['id'] or panel['host'] == target['host']:
        raise ValueError('网站本机无需外部 SSH 授权')
    old_wa = target.get('web_access') or {}
    if old_wa and (old_wa.get('target_id') != target['id'] or not old_wa.get('public_key')):
        raise ValueError('现有授权记录缺失或目标不匹配，请核对后重试')
    if old_wa.get('panel_id', panel['id']) != panel['id'] and not (replace_old_panel or migration):
        raise ValueError('目标已授权给另一公网面板，请先核对并撤销原授权')
    if migration and old_wa.get('panel_id') == panel['id']:
        raise ValueError('目标已有新站授权，不能当作临时授权回退')
    if not all(h.get('host_key_alias') for h in (panel, target)):
        raise ValueError('两台主机均须完成指纹确认并固定保存')
    if any(h.get('revocation') or h.get('retirement') for h in (panel, target)):
        raise ValueError('主机正在撤销授权，无法授权')
    if old_wa.get('previous'):
        if migration or old_wa.get('panel_id') != panel['id']:
            raise ValueError('请先完成原网站授权的清理或重试')
        if old_wa.get('state') == 'authorized':
            old_wa = clear_previous(target, old_wa)
    expiry = None  # 永久授权:网站跨机订阅更新长期有效;仍限来源 IP
    record = {k: target[k] for k in ('id', 'name', 'host', 'port', 'user', 'host_key_alias')}
    if target.get('host_key_trust'):
        record['host_key_trust'] = target['host_key_trust']
    record.update(identity='/var/lib/vps-web/keys/mac-grant-' + target['id'], managed_identity=True,
                  key_source=panel['host'], key_expires_at=expiry)
    pin = next((line for line in (app.DATA / 'known_hosts').read_text().splitlines()
                if line.split() and line.split()[0] == target['host_key_alias']), None)
    if pin is None:
        raise ValueError('未找到已验证的目标主机指纹记录')
    if migration:
        record['migration_request'] = migration(target['id'], None)
    prefix = 'record=' + repr(record) + '\npin=' + repr(pin) + '\n' + _GRANT
    public = execute(panel, prefix + 'migration=' + repr(bool(migration)) + '\n' + r'''
if migration and (matches or regular(pending) or regular(p)):
    raise ValueError('网站已有授权或未完成的授权，拒绝复用')
if not regular(p):
    if matches or regular(pending): raise ValueError('已登记的授权密钥缺失，请先核对')
    if migration: atomic(pending,json.dumps(record))
    subprocess.run(['runuser','-u','vps-web','--','ssh-keygen','-t','ed25519','-N','','-f',str(p)],capture_output=True,check=True)
if not regular(pub) or not regular(p): raise ValueError('网站授权密钥生成失败')
if migration: record['migration_files']=key_hashes(p)
atomic(pending,json.dumps(record))
print(json.dumps({'public_key':pub.read_text().strip()}))
''')['public_key']
    receipt = {'panel_id': panel['id'], 'target_id': target['id'], 'public_key': public,
               'state': 'unknown', 'expires_at': expiry}
    if migration:
        if old_wa and old_wa['public_key'].split()[:2] == public.split()[:2]:
            raise ValueError('新站公钥与原授权相同，拒绝覆盖')
        migration(target['id'], public)
    else:
        if old_wa.get('previous'):
            if old_wa['public_key'].split()[:2] != public.split()[:2]:
                raise ValueError('待确认授权的公钥已变化，请先核对并撤销原授权')
            receipt['previous'] = old_wa['previous']
        elif old_wa and old_wa['public_key'].split()[:2] != public.split()[:2]:
            receipt['previous'] = old_wa
        save(target, receipt)
    line = f'restrict,from="{panel["host"]}" ' + public
    script = 'line=' + repr(line) + '\n' + r'''
import fcntl, os, pathlib, shlex, tempfile
p=pathlib.Path('/root/.ssh/authorized_keys')
p.parent.mkdir(mode=0o700,exist_ok=True)
if p.parent.is_symlink():raise ValueError('SSH 目录不能是链接')
lock=os.open(p.parent/'.vps-control.lock',os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600)
fcntl.flock(lock,fcntl.LOCK_EX)
if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink!=1)):
    raise ValueError('authorized_keys must be a regular file')
key=line[line.index('ssh-ed25519 '):].split()[:2]
def matches(row):
    parts=shlex.split(row,comments=True)
    return any(parts[i:i+2]==key for i in range(len(parts)-1))
rows=[row for row in p.read_text().splitlines() if not matches(row)] if p.exists() else []
fd,temp=tempfile.mkstemp(dir=p.parent)
try:
    with os.fdopen(fd,'w') as stream:stream.write('\n'.join(rows+[line])+'\n')
    os.replace(temp,p)
finally:
    pathlib.Path(temp).unlink(missing_ok=True)
for old_bkp in p.parent.glob('authorized_keys.before-web-grant-*'):
    old_bkp.unlink(missing_ok=True)
print('{}')
'''
    execute(target, script)
    script = prefix + 'public=' + repr(public) + '\n' + r'''
if not regular(pending) or not regular(p) or pub.read_text().strip()!=public:
    raise ValueError('网站授权或密钥已变化，停止提交')
record.pop('migration_request',None)
if pin.strip() not in existing_pins:
    existing_pins.append(pin.strip())
atomic(known,'\n'.join(existing_pins)+'\n')
def _remote_origin_hint(root):
    site_file = root / 'site.json'
    if site_file.is_file() and not site_file.is_symlink():
        try:
            cfg = json.loads(site_file.read_text(encoding='utf-8'))
            if isinstance(cfg, dict) and str(cfg.get('origin') or '').startswith('https://'):
                return str(cfg['origin']).strip().rstrip('/')
        except Exception:
            pass
    unit = pathlib.Path('/etc/systemd/system/vps-web.service')
    if unit.is_file():
        for line in unit.read_text(encoding='utf-8', errors='replace').splitlines():
            if 'VPS_CONTROL_ORIGIN=' in line:
                val = line.split('VPS_CONTROL_ORIGIN=', 1)[1].strip().strip('"\'')
                if val.startswith('https://'):
                    return val.rstrip('/')
    return 'https://localhost'
env=dict(os.environ,VPS_CONTROL_DATA=str(root),VPS_CONTROL_ORIGIN=_remote_origin_hint(root))
probe='import app,json;print(json.dumps(app.ssh_run('+repr(record)+',{"action":"inspect_migration"})))'
subprocess.run(['runuser','-u','vps-web','--','python3','-B','-c',probe],cwd='/opt/vps-control',env=env,capture_output=True,check=True,timeout=35)
if matches:
    existing.update(record)
else:
    value['hosts'].append(record)
atomic(hosts,json.dumps(value,ensure_ascii=False))
pending.unlink()
for pattern in ('known_hosts.before-web-grant-*', 'hosts.before-web-grant-*.json'):
    for old_bkp in root.glob(pattern):
        old_bkp.unlink(missing_ok=True)
print(json.dumps({'authorized':True,'expires_at':record['key_expires_at']}))
'''
    result = execute(panel, script)
    if migration:
        return dict(receipt, state='authorized', authorized=True)
    receipt['state'] = 'authorized'
    save(target, receipt)
    clear_previous(target, receipt)
    return result


def _remove_grant(panel, target, public_key, *, apply):
    # Execute both phases as the service account. Mac private key paths never leave this machine.
    expected = {k: target.get(k) for k in ('id', 'host', 'port', 'host_key_alias')}
    expected['public_key'] = public_key
    program = ("import app,retirement; retirement.remove_grant(app, "
               + repr(expected) + ", apply=" + repr(apply) + ")")
    return execute(panel, 'program=' + repr(program) + '\n' + r'''
import os, pathlib, subprocess
if not pathlib.Path('/opt/vps-control/retirement.py').is_file():
    raise SystemExit('请先升级网站面板，现有授权和数据已保留')
def _remote_origin_hint(root):
    site_file = root / 'site.json'
    if site_file.is_file() and not site_file.is_symlink():
        try:
            import json as _j
            cfg = _j.loads(site_file.read_text(encoding='utf-8'))
            if isinstance(cfg, dict) and str(cfg.get('origin') or '').startswith('https://'):
                return str(cfg['origin']).strip().rstrip('/')
        except Exception:
            pass
    unit = pathlib.Path('/etc/systemd/system/vps-web.service')
    if unit.is_file():
        for line in unit.read_text(encoding='utf-8', errors='replace').splitlines():
            if 'VPS_CONTROL_ORIGIN=' in line:
                val = line.split('VPS_CONTROL_ORIGIN=', 1)[1].strip().strip('"\'')
                if val.startswith('https://'):
                    return val.rstrip('/')
    return 'https://localhost'
env=dict(os.environ,VPS_CONTROL_DATA='/var/lib/vps-web',VPS_CONTROL_ORIGIN=_remote_origin_hint(pathlib.Path('/var/lib/vps-web')))
subprocess.run(['runuser','-u','vps-web','--','python3','-B','-c',program],
               cwd='/opt/vps-control',env=env,check=True,timeout=30)
print('{}')
''')


def revoke(panel, target, *, destroyed=False):
    receipt = target.get('web_access')
    if not receipt or receipt['panel_id'] != panel['id'] or receipt['target_id'] != target['id']:
        raise ValueError('找不到该网站的授权记录')
    public = receipt['public_key']
    _remove_grant(panel, target, public, apply=False)
    if not destroyed:
        receipt = clear_previous(target, receipt)
    if not destroyed and receipt.get('state') != 'revoked':
        save(target, dict(receipt, state='unknown'))
        app.revoke_public_key(target, public)
        save(target, dict(receipt, state='revoked'))
    _remove_grant(panel, target, public, apply=True)
    save(target, None)
    return {'revoked': not destroyed, 'mac_key_preserved': True}


def sync_host_metadata(panel, target):
    """Sync non-credential display name to a website panel's hosts.json."""
    if not panel.get('host_key_alias'):
        raise ValueError('公网面板缺少已固定的 SSH 指纹，无法同步元数据')
    payload = {k: target.get(k) for k in ('id', 'host', 'name', 'port', 'host_key_alias')}
    if any(h.get('revocation') or h.get('retirement') for h in (panel, target)):
        raise ValueError('目标正在撤销授权，无法同步')
    script = 'meta=' + repr(payload) + '\npanel_is_target=' + repr(panel['id'] == target['id']) + '\n' + _PANEL + r'''
if not regular(hosts):
    print(json.dumps({'synced':False,'reason':'no_web_inventory'}));raise SystemExit(0)
original=hosts.read_text()
value=json.loads(original)
matches=[h for h in value['hosts'] if conflicts(h,meta)]
if not matches:
    print(json.dumps({'synced':False,'reason':'host_not_in_panel'}));raise SystemExit(0)
matched=matches[0]
if (len(matches)!=1 or bool(matched.get('local'))!=panel_is_target or matched.get('host')!=meta['host']
    or matched.get('revocation') or matched.get('retirement')
    or (not panel_is_target and any(matched.get(k)!=meta[k] for k in ('id','port','host_key_alias')))):
    raise ValueError('目标身份不匹配或正在撤销，无法同步')
check_pending(matched)
changed=matched.get('name')!=meta['name'] or 'expires_date' in matched
if changed:
    matched['name']=meta['name']
    matched.pop('expires_date',None)
    backup=root/('hosts.before-meta-sync-'+str(time.time_ns())+'.json')
    atomic(backup,original)
    atomic(hosts,json.dumps(value,ensure_ascii=False))
    for old in root.glob('hosts.before-meta-sync-*.json'):
        if old!=backup and regular(old): old.unlink()
print(json.dumps({'synced':True,'host_id':matched['id'],'changed':changed}))
'''
    res = execute(panel, script)
    if res.get('synced'):
        res['panel_id'] = panel['id']
    return res


def grant_for_migration(new_panel, third_party, record_grant):
    """Stage a restricted key without replacing the active panel's grant receipt."""
    return grant(new_panel, third_party, migration=record_grant)


def cancel_unpublished_grant(panel, target, request):
    """The first reply was lost before any authorized_keys update was possible."""
    if not re.fullmatch(r'[a-f0-9]{32}', request) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', target['id']):
        raise ValueError('跨机授权请求标识异常')
    expected = {k: target[k] for k in ('id', 'host', 'port', 'user', 'host_key_alias')}
    expected.update(key_source=panel['host'], managed_identity=True, migration_request=request)
    result = execute(panel, 'expected=' + repr(expected) + '\n' + _PANEL + r'''
key=root/'keys'/('mac-grant-'+expected['id'])
expected['identity']=str(key)
pending=root/('web-grant-pending-'+expected['id']+'.json')
if key.parent.is_symlink() or not regular(hosts) or any(conflicts(h,expected) for h in json.loads(hosts.read_text())['hosts']):
    raise ValueError('网站已登记该主机或路径异常，无法自动清理')
files=key_hashes(key)
if regular(pending):
    check_pending(expected,pending,cancelling=True)
    row=json.loads(pending.read_text())
    if (any(row.get(k)!=v for k,v in expected.items()) or row.get('revocation')
            or any(row.get('migration_files',{}).get(name)!=digest for name,digest in files.items())):
        raise ValueError('待确认授权归属或密钥已变化')
    key.with_suffix('.pub').unlink(missing_ok=True)
    key.unlink(missing_ok=True)
    pending.unlink()
elif files:
    raise ValueError('密钥缺少对应的待确认授权记录')
print(json.dumps({'cancelled':True}))
''')
    if result.get('cancelled') is not True:
        raise RuntimeError('未收到预部署密钥清理确认')


def rollback_migration_grant(new_panel, third_party, public_key):
    current = third_party.get('web_access') or {}
    if (current.get('panel_id') == new_panel['id'] or
            any(entry.get('public_key', '').split()[:2] == public_key.split()[:2]
                for entry in (current, current.get('previous') or {}))):
        raise ValueError('公钥已在现有授权中使用，拒绝回退')
    _remove_grant(new_panel, third_party, public_key, apply=False)
    app.revoke_public_key(third_party, public_key)
    _remove_grant(new_panel, third_party, public_key, apply=True)
    return {'revoked': True}
