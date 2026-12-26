"""Update an existing panel after a remote backup; never initialize a host."""
import argparse
import base64
import http.client
import io
import json
import re
import socket
import subprocess
import sys
import tarfile
import textwrap
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'outputs/vps-control'))
import app
import release_manifest

VERIFY_HELPERS = r'''
def _local_https_get(domain, path, timeout=5, accept='*/*'):
    connection = http.client.HTTPSConnection(domain, timeout=timeout)
    connection._create_connection = lambda _address, *args: socket.create_connection(('127.0.0.1', 443), *args)
    try:
        connection.request('GET', path, headers={'Host': domain, 'Accept': accept})
        resp = connection.getresponse()
        return resp.status, resp.read()
    finally:
        connection.close()


def _fetch_with_accept(get, domain, path, timeout=5, accept=None):
    if accept is None:
        return get(domain, path, timeout)
    try:
        return get(domain, path, timeout, accept=accept)
    except TypeError:
        return get(domain, path, timeout)


def _pick_probe_user(state_path, routes_path=None):
    state_file = Path(state_path)
    if not state_file.is_file():
        return None
    state = json.loads(state_file.read_text(encoding='utf-8'))
    deleting_ids = set()
    if routes_path is not None and Path(routes_path).is_file():
        try:
            routes = json.loads(Path(routes_path).read_text(encoding='utf-8'))
            if isinstance(routes, dict):
                deleting_ids = {uid for uid, row in routes.items() if isinstance(row, dict) and row.get('deleting')}
        except (OSError, ValueError):
            deleting_ids = set()
    for user in state.get('users', []):
        if not isinstance(user, dict):
            continue
        if user.get('enabled') is False or user.get('id') in deleting_ids:
            continue
        token = user.get('subscription_token')
        uid = user.get('id')
        if isinstance(token, str) and re.fullmatch(r'[A-Za-z0-9_-]{43}', token) and isinstance(uid, str) and uid:
            return {'id': uid, 'token': token}
    return None


def verify_panel_and_subscription(
    domain,
    state_path,
    *,
    routes_path=None,
    fetcher=None,
    attempts=6,
    sleep_seconds=1.0,
    vault_domain=None,
    vault_attempts=4,
    vault_sleep_seconds=0.5,
    vault_warning_only=False,
    panel_root=None,
    rollback_mode=False,
):
    get = fetcher or _local_https_get
    last_err = None
    for attempt in range(max(1, int(attempts))):
        try:
            status, body = get(domain, '/', 5)
            if status == 200 and body:
                break
            last_err = f'GET / 返回状态 {status}'
        except OSError as exc:
            last_err = str(exc)
        if attempt + 1 < attempts:
            time.sleep(sleep_seconds)
    else:
        raise RuntimeError(f'本机可信 HTTPS 页面未就绪: {last_err}')

    pages_checked = ['/']
    expected_pages = (
        ('/panel/login', '/sub-assets/shadowrocket.conf')
        if rollback_mode
        else (
            '/robots.txt',
            '/home-theme.js',
            '/theme-controls.js',
            '/home.css',
            '/home.js',
            '/api/public/home-ui',
            '/panel/login',
            '/sub-assets/sub.js',
            '/sub-assets/shadowrocket.conf',
        )
    )
    for page_path in expected_pages:
        status, body = get(domain, page_path, 5)
        if status != 200 or not body:
            raise RuntimeError(f'页面复验失败 ({page_path}): HTTP {status}')
        if page_path == '/api/public/home-ui':
            try:
                parsed_home = json.loads(body.decode('utf-8'))
            except Exception as exc:
                raise RuntimeError(f'页面复验失败 ({page_path}): 非合法 JSON') from exc
            if not isinstance(parsed_home, dict) or parsed_home.get('ok') is not True:
                raise RuntimeError(f'页面复验失败 ({page_path}): 缺少有效公开配置载荷')
        pages_checked.append(page_path)

    assets_checked = []
    if panel_root is not None and not rollback_mode:
        web_root = Path(panel_root) / 'web'
        for asset_name in ('ui-prefs.js', 'theme-controls.js', 'ui.js', 'ui-core.js', 'ui-usage.js', 'ui-views.js', 'sub.js', 'home.js'):
            asset_file = web_root / asset_name
            if not asset_file.is_file() or asset_file.stat().st_size == 0:
                raise RuntimeError(f'前端资产落盘复验失败 (/{asset_name})')
            assets_checked.append('/' + asset_name)

    vault_verified = False
    vault_warning = None
    if vault_domain:
        v_err = None
        v_tries = max(1, int(vault_attempts))
        for v_try in range(v_tries):
            try:
                v_status, v_body = get(vault_domain, '/alive', 5)
                if v_status != 200 or not v_body:
                    v_err = f'HTTP {v_status}'
                else:
                    try:
                        json.loads(v_body.decode('utf-8'))
                        vault_verified = True
                        break
                    except Exception:
                        v_err = '响应非合法 JSON'
            except OSError as exc:
                v_err = str(exc)
            if v_try + 1 < v_tries:
                time.sleep(vault_sleep_seconds)
        if not vault_verified:
            msg = f'密码库复验失败 ({vault_domain}/alive): {v_err}'
            if vault_warning_only:
                vault_warning = msg
            else:
                raise RuntimeError(msg)

    vault_meta = {}
    if vault_domain:
        vault_meta['vault_verified'] = vault_verified
        vault_meta['vault_domain'] = vault_domain
        if vault_warning:
            vault_meta['vault_warning'] = vault_warning

    probe_user = _pick_probe_user(state_path, routes_path=routes_path)
    if probe_user is None:
        return {
            'ok': True,
            'pages_checked': pages_checked,
            'assets_checked': assets_checked,
            'subscription_verified': False,
            'subscription_note': 'no_enabled_user',
            'formats_checked': [],
            **vault_meta,
        }

    uid = probe_user['id']
    token = probe_user['token']
    portal_verified = False
    if not rollback_mode:
        portal_status, portal_body = _fetch_with_accept(get, domain, f'/sub/{token}', 8, accept='text/html')
        if portal_status != 200 or not portal_body or b'sub-data' not in portal_body:
            raise RuntimeError(f'订阅向导 HTML 页复验失败 (/sub/<token>): HTTP {portal_status}')
        portal_verified = True
    formats_checked = []
    expected_formats = ('vless', 'shadowrocket', 'mihomo', 'singbox') if rollback_mode else ('vless', 'shadowrocket', 'mihomo', 'singbox', 'sr-rules')
    for fmt in expected_formats:
        status, body = get(domain, f'/sub/{token}?format={fmt}', 8)
        if status != 200 or not body:
            raise RuntimeError(f'订阅复验失败 (format={fmt}): HTTP {status}')
        if fmt == 'vless':
            text = body.decode('utf-8', 'replace')
            if 'vless://' not in text or uid not in text:
                raise RuntimeError(f'订阅复验失败 (format={fmt}): 缺少预期节点或用户标识')
        elif fmt == 'shadowrocket':
            try:
                decoded = base64.b64decode(body).decode('utf-8', 'replace')
            except Exception as exc:
                raise RuntimeError(f'订阅复验失败 (format={fmt}): Base64 解码失败') from exc
            if 'vless://' not in decoded or uid not in decoded:
                raise RuntimeError(f'订阅复验失败 (format={fmt}): 解码内容缺少预期节点或用户标识')
        elif fmt == 'mihomo':
            text = body.decode('utf-8', 'replace')
            if ('"proxies":' not in text and 'proxies:' not in text) or uid not in text:
                raise RuntimeError(f'订阅复验失败 (format={fmt}): 缺少 proxies 或用户标识')
        elif fmt == 'singbox':
            try:
                parsed = json.loads(body.decode('utf-8'))
            except Exception as exc:
                raise RuntimeError(f'订阅复验失败 (format={fmt}): JSON 解析失败') from exc
            if not isinstance(parsed, dict) or not parsed.get('outbounds') or uid not in json.dumps(parsed):
                raise RuntimeError(f'订阅复验失败 (format={fmt}): 缺少 outbounds 或用户标识')
        elif fmt == 'sr-rules':
            text = body.decode('utf-8', 'replace')
            if '[Rule]' not in text or 'FINAL,' not in text:
                raise RuntimeError(f'订阅复验失败 (format={fmt}): 缺少 [Rule] 或 FINAL 规则')
        formats_checked.append(fmt)

    return {
        'ok': True,
        'pages_checked': pages_checked,
        'assets_checked': assets_checked,
        'portal_verified': portal_verified,
        'rollback_mode': bool(rollback_mode),
        'subscription_verified': True,
        'formats_checked': formats_checked,
        **vault_meta,
    }
'''

exec(VERIFY_HELPERS, globals())

REPAIR_PERMISSIONS = r'''
import fcntl, os, pwd, re, stat
data_fd=os.open('/var/lib/vps-web',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    fcntl.flock(data_fd,fcntl.LOCK_EX)
    account=pwd.getpwnam('vps-web')
    legacy=re.compile(r'hosts\.before-(?:meta-sync|web-grant|web-revoke)-[0-9]+\.json|'
                      r'known_hosts\.before-web-grant-[0-9]+|web-grant-pending-[A-Za-z0-9_-]{1,64}\.json')
    for name in os.listdir(data_fd):
        if name not in ('hosts.json','known_hosts') and not legacy.fullmatch(name):
            continue
        info=os.stat(name,dir_fd=data_fd,follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
            continue
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=data_fd)
        try:
            current=os.fstat(fd)
            if not os.path.samestat(info,current) or current.st_nlink!=1:
                continue
            os.fchown(fd,account.pw_uid,account.pw_gid)
            os.fchmod(fd,0o600)
        finally:
            os.close(fd)
finally:
    os.close(data_fd)
'''


# Extract the exact location from the initial-install template so both paths stay aligned.
def verify_location_template():
    source = (Path(__file__).resolve().parents[1] / 'outputs/vps-backup/bootstrap_service.py').read_text()
    start = '    location = /panel/api/disaster/verify {\n'
    end = '    location = /panel/api/login {\n'
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError('初装 Nginx 模板不明确')
    block = source.split(start, 1)[1].split(end, 1)[0]
    if not block.endswith('    }\n'):
        raise ValueError('初装 Nginx 模板不完整')
    return start + block


NGINX_HELPERS = r'''
import os, shutil, stat, tempfile

def _nginx_tokens(text):
    # A conservative lexer: unsupported or unfinished syntax is rejected.
    pattern = re.compile(r"\s+|\#[^\n]*|[{};]|(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|(?:\\.|[^\s{};#\"'\\])+)")
    tokens=[]
    pos=0
    while pos < len(text):
        match=pattern.match(text,pos)
        if not match:
            raise ValueError('无法解析 Nginx 配置')
        word=match.group()
        if not word.isspace() and not word.startswith('#'):
            tokens.append((word,match.start(),match.end()))
        pos=match.end()
    return tokens

def _nginx_parse(text):
    tokens=_nginx_tokens(text)
    def group(index, nested):
        nodes=[]
        words=[]
        while index < len(tokens):
            word,start,end=tokens[index]
            if word == '}':
                if not nested or words:
                    raise ValueError('Nginx 块结构不明确')
                return nodes,index+1
            if word in (';', '{'):
                if not words:
                    raise ValueError('Nginx 指令不完整')
                if word == '{':
                    children,index=group(index+1,True)
                    nodes.append((words,children,tokens[index-1][2]))
                else:
                    nodes.append((words,None,end))
                    index+=1
                words=[]
            else:
                words.append((word,start,end))
                index+=1
        if nested or words:
            raise ValueError('Nginx 配置不完整')
        return nodes,index
    return group(0,False)[0]

def _args(node):
    return [part[0] for part in node[0]]

def migrate_nginx(text,domain,template):
    nodes=_nginx_parse(text)
    def reject_includes(items):
        for node in items:
            if _args(node)[0] == 'include':
                raise ValueError('包含外部配置，拒绝迁移')
            if node[1] is not None:
                reject_includes(node[1])
    reject_includes(nodes)
    servers=[n for n in nodes if _args(n)==['server'] and n[1] is not None]
    candidates=[]
    for server in servers:
        children=server[1]
        names=[_args(n)[1:] for n in children if _args(n)[0]=='server_name']
        listens=[_args(n)[1:] for n in children if _args(n)[0]=='listen']
        if [domain] in names and any(a[:1]==['127.0.0.1:8443'] and 'ssl' in a for a in listens):
            candidates.append(server)
    if len(candidates)!=1:
        raise ValueError('受管 HTTPS 站点不唯一')
    children=candidates[0][1]
    def locations(args):
        return [n for n in children if _args(n)==args and n[1] is not None]
    roots=locations(['location','/'])
    logins=locations(['location','=','/panel/api/login'])
    if len(roots)!=1 or len(logins)!=1:
        raise ValueError('受管面板 location 不唯一')
    for loc in (roots[0],logins[0]):
        if sum(_args(n)==['proxy_pass','http://127.0.0.1:8080'] for n in loc[1])!=1:
            raise ValueError('受管面板代理不明确')
    rendered=template.replace('example.com',domain)
    expected=_nginx_parse(rendered)
    targets=[['location','=','/panel/api/disaster/verify'], ['location','=','/panel/api/disaster/restore'], ['location','=','/panel/api/disaster/export']]
    if len(expected)!=3 or [_args(n) for n in expected]!=targets:
        raise ValueError('灾备上传与导出模板不合法')
    def signature(node):
        return (_args(node), None if node[1] is None else [signature(n) for n in node[1]])
    missing=[]
    for target, expected_node in zip(targets,expected):
        existing=locations(target)
        if len(existing)>1:
            raise ValueError('上传 location 不唯一')
        if existing:
            if signature(existing[0]) != signature(expected_node):
                raise ValueError('已有上传 location 与模板不一致')
        else:
            start=expected_node[0][0][1]
            line=rendered.rfind('\n',0,start)+1
            missing.append(rendered[line:expected_node[2]]+'\n')
    if not missing:
        return text
    start=logins[0][0][0][1]
    line=text.rfind('\n',0,start)+1
    if text[line:start].strip():
        raise ValueError('受管 location 布局不明确')
    return text[:line]+''.join(missing)+text[line:]

def _atomic_config(path,data,metadata):
    fd,name=tempfile.mkstemp(prefix='.vps-panel-',dir=str(path.parent))
    try:
        with os.fdopen(fd,'wb') as out:
            out.write(data)
            out.flush()
            os.fchown(out.fileno(),metadata.st_uid,metadata.st_gid)
            os.fchmod(out.fileno(),stat.S_IMODE(metadata.st_mode))
            os.fsync(out.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def apply_nginx_migration(path,backup,domain,template):
    metadata=path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError('站点配置不是独立普通文件')
    original=path.read_bytes()
    updated=migrate_nginx(original.decode('utf-8'),domain,template).encode('utf-8')
    if updated==original:
        return False
    shutil.copy2(path,backup)
    _atomic_config(path,updated,metadata)
    # The caller owns rollback from this point, including validation and reload.
    return metadata

def restore_nginx(path,backup,metadata,run=subprocess.run):
    _atomic_config(path,backup.read_bytes(),metadata)
    run(['nginx','-t'],check=True,timeout=30)
    run(['systemctl','reload','nginx'],check=True,timeout=30)
'''

exec(NGINX_HELPERS, globals())

REMOTE = r'''
import ast, base64, hashlib, http.client, io, json, pathlib, re, shutil, socket, subprocess, tarfile, tempfile, time
from pathlib import Path
P = pathlib.Path
''' + VERIFY_HELPERS + NGINX_HELPERS + r'''
root=P('/opt/vps-control')
if not (root/'hosted.py').is_file():
    raise RuntimeError('目标机没有已部署面板，拒绝初始化')
backup=P(tempfile.mkdtemp(prefix='vps-panel-update-',dir='/root'))
shutil.copytree(root,backup/'source')
shutil.copytree('/var/lib/vps-web',backup/'data',symlinks=True)
print(json.dumps({'backup':str(backup)}),flush=True)
state=P('/etc/vps-control/state.json')
routes_file=P('/var/lib/vps-web/subscription-routes.json')
before=hashlib.sha256(state.read_bytes()).hexdigest()
pids={s:subprocess.check_output(['systemctl','show',s,'-p','MainPID','--value']).strip() for s in ('nginx','vps-xray')}
def _detect_site_nginx_conf(domain):
    conf_dir=P('/etc/nginx/conf.d')
    candidates=[]
    if conf_dir.is_dir():
        for p in sorted(conf_dir.glob('*.conf')):
            if p.is_symlink() or not p.is_file():
                continue
            if p.name in ('vault.conf','vault-acme.conf') or p.name.startswith('apps-'):
                continue
            txt=p.read_text(encoding='utf-8',errors='replace')
            if '127.0.0.1:8080' in txt:
                score=100+(20 if domain in txt else 0)+(10 if p.name=='vps-site.conf' else 0)
                candidates.append((score,p))
    if candidates:
        candidates.sort(key=lambda item:(-item[0],item[1].name))
        return candidates[0][1]
    return conf_dir/'vps-site.conf'
nginx_site=_detect_site_nginx_conf(DOMAIN)
nginx_backup=backup/'nginx-site.conf'
nginx_changed=False
try:
    nginx_changed=apply_nginx_migration(nginx_site,nginx_backup,DOMAIN,NGINX_TEMPLATE)
    if nginx_changed:
        subprocess.run(['nginx','-t'],check=True,timeout=30)
        subprocess.run(['systemctl','reload','nginx'],check=True,timeout=30)
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(PAYLOAD)),mode='r:gz') as tf:
        for item in tf.getmembers():
            if item.name not in NAMES or not item.isfile():
                raise ValueError('更新包包含非法文件')
            content=tf.extractfile(item).read()
            if item.name.endswith('.py'):
                ast.parse(content)
            path=root/item.name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(content)
            path.chmod(0o755 if item.name=='askpass.py' else 0o644)
''' + textwrap.indent(REPAIR_PERMISSIONS, '    ') + r'''
    subprocess.run(['systemctl','restart','vps-web'],check=True,timeout=30)
    verification = verify_panel_and_subscription(DOMAIN, state, routes_path=routes_file, vault_domain=VAULT_DOMAIN, panel_root=root)
    assert all(subprocess.check_output(['systemctl','show',s,'-p','MainPID','--value']).strip()==pid for s,pid in pids.items())
    assert hashlib.sha256(state.read_bytes()).hexdigest()==before
    for old in sorted(P('/root').glob('vps-panel-update-*'), key=lambda p: p.stat().st_mtime, reverse=True):
        if old != backup:
            shutil.rmtree(old, ignore_errors=True)
except Exception as exc:
    nginx_rollback_error=None
    if nginx_changed:
        try:
            restore_nginx(nginx_site,nginx_backup,nginx_changed)
        except Exception as rb_exc:
            nginx_rollback_error=str(rb_exc)
    for name in NAMES:
        if (backup/'source'/name).exists():
            shutil.copy2(backup/'source'/name,root/name)
        else:
            (root/name).unlink(missing_ok=True)
    try:
        subprocess.run(['systemctl','restart','vps-web'],check=True,timeout=30)
        rollback_check = verify_panel_and_subscription(
            DOMAIN, state, routes_path=routes_file, vault_domain=VAULT_DOMAIN, vault_warning_only=True, rollback_mode=True
        )
    except Exception as rb_exc:
        print(json.dumps({'rolled_back':True,'rollback_verified':False,'backup':str(backup),'rollback_error':str(rb_exc)}),flush=True)
        detail=f'面板回滚复验失败: {rb_exc}'
        if nginx_rollback_error:
            detail+=f'; Nginx 回滚失败: {nginx_rollback_error}'
        raise RuntimeError(f'发布失败且回滚失败（已保留备份 {backup}）: {detail}') from exc
    if nginx_rollback_error:
        raise RuntimeError(f'Nginx 回滚失败（已保留备份 {backup}）: {nginx_rollback_error}') from exc
    print(json.dumps({'rolled_back':True,'rollback_verified':True,'backup':str(backup),'verification':rollback_check}),flush=True)
    raise
print(json.dumps({'updated':True,'backup':str(backup),'node_unchanged':True,'verification':verification}))
'''


DOMAIN_RE = re.compile(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$')


def resolve_vault_domain(domain: str, vault_domain: str | None = None, *, skip_vault_check: bool = False) -> str | None:
    clean_domain = (domain or '').strip().lower().rstrip('.')
    if not DOMAIN_RE.fullmatch(clean_domain):
        raise ValueError(f'非法主域名格式: {domain!r}')
    if skip_vault_check:
        return None
    if vault_domain:
        clean_vault = vault_domain.strip().lower().rstrip('.')
        if not DOMAIN_RE.fullmatch(clean_vault):
            raise ValueError(f'非法密码库域名格式: {vault_domain!r}')
        return clean_vault
    return None


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',required=True)
    parser.add_argument('--domain',default=None,help='站点主域名（留空时读取 site.json / VPS_CONTROL_ORIGIN）')
    parser.add_argument('--vault-domain',default=None,help='可选：发布后联动复验的密码库域名（例如 vault.example.com）')
    parser.add_argument('--skip-vault-check',action='store_true',help='跳过密码库 /alive 回归检查')
    args=parser.parse_args()
    import runtime_env
    resolved_domain = (args.domain or runtime_env.site_domain(data_dir=app.DATA) or '').strip().lower().rstrip('.')
    if not resolved_domain:
        raise ValueError('必须通过 --domain 指定主域名，或先在本地配置 site.json / VPS_CONTROL_ORIGIN')
    vault_domain = resolve_vault_domain(resolved_domain, args.vault_domain, skip_vault_check=args.skip_vault_check)
    host=app.host_by_id(args.target)
    names=release_manifest.panel_runtime_files(app.BASE)
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w:gz') as tf:
        for name in names:
            tf.add(app.BASE/name,arcname=name)
    script=(
        'PAYLOAD='+repr(base64.b64encode(out.getvalue()).decode())
        +'\nNAMES='+repr(names)
        +'\nDOMAIN='+repr(resolved_domain)
        +'\nVAULT_DOMAIN='+repr(vault_domain)
        +'\nNGINX_TEMPLATE='+repr(verify_location_template())
        +'\n'+REMOTE
    )
    return subprocess.run(app.ssh_command(host)+['python3 -'],input=script,text=True,timeout=100).returncode


if __name__=='__main__':
    sys.exit(main())
