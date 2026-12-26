"""First website deployment after pinned SSH/node enrollment; target and payload are supplied by Mac."""

import base64, hashlib, io, json, os, pathlib, platform, pwd, re, shutil, socket, subprocess, sys, tarfile, tempfile, time, urllib.request
P = pathlib.Path
DOMAIN = globals().get('DOMAIN', 'example.com')
NODE_DOMAIN = globals().get('NODE_DOMAIN', 'node.' + DOMAIN)
def run(args, timeout=90):
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout)[-2500:])
    return result.stdout.strip()
def stage(message):
    print(message, flush=True)
def nginx_supports_http2_directive():
    ver = subprocess.run(['nginx', '-v'], text=True, capture_output=True, timeout=10)
    raw = (ver.stderr or ver.stdout or '').strip()
    m = re.search(r'nginx/(\d+)\.(\d+)\.(\d+)', raw)
    if not m:
        return True
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) >= (1, 25, 1)
if P('/opt/vps-control/hosted.py').exists() or P('/var/lib/vps-web/admin.json').exists():
    raise ValueError('目标已有网站，请用更新或整站迁移入口，拒绝初始化')
if not P('/etc/vps-control/state.json').is_file():
    raise ValueError('请先在所选主机部署节点')
os_rel = platform.freedesktop_os_release()
is_debian_12_13 = (
    (os_rel.get('ID', '').strip().lower() == 'debian' and os_rel.get('VERSION_ID', '').strip().split('.')[0] in ('12', '13'))
    or os_rel.get('PRETTY_NAME', '').startswith(('Debian GNU/Linux 12', 'Debian GNU/Linux 13'))
)
if not is_debian_12_13:
    raise ValueError('首次整站部署目前仅支持 Debian 12 或 Debian 13')
if P('/etc/nginx').exists():
    raise ValueError('目标已有 Nginx 配置，拒绝覆盖；请先核对现有网站')
for port in (80,8080,8443,9443):
    with socket.socket() as sock:
        try:sock.bind(('0.0.0.0',port))
        except OSError:raise ValueError('目标端口已占用，拒绝首次建站') from None
if json.loads(P('/etc/vps-control/state.json').read_text())['port']!=443:
    raise ValueError('首次建站需要节点公网端口 443')
for host in (DOMAIN, NODE_DOMAIN):
    data=json.load(urllib.request.urlopen('https://dns.google/resolve?name='+host+'&type=A', timeout=15))
    assert {record.get('data') for record in data.get('Answer', []) if record.get('type')==1} == {TARGET['host']}, host+' DNS 尚未唯一指向目标'
if VALIDATE_ONLY:
    print(json.dumps({'eligible':True,'target':TARGET['host'],'dns_verified':True}));sys.exit(0)
backup=P(tempfile.mkdtemp(prefix='vps-before-first-website-',dir='/root'))
for name in ('/etc/vps-control','/etc/nginx','/etc/letsencrypt','/etc/sudoers.d/vps-control-web','/etc/systemd/system/vps-web.service'):
    path=P(name)
    if path.exists():
        dest=backup/name.lstrip('/');dest.parent.mkdir(parents=True,exist_ok=True)
        if path.is_dir():shutil.copytree(path,dest,symlinks=True)
        else:shutil.copy2(path,dest)
stage('备份：'+str(backup))
stage('DNS 已生效；安装官方 Debian 软件包。')
run(['apt-get','update','-qq'], 300)
run(['apt-get','install','-y','-qq','certbot','sudo'], 300)
# --reinstall + --force-confmiss restores nginx.conf even if a prior purge left nginx
# marked installed but its config directory removed (a real blank-target failure mode).
run(['apt-get','install','-y','-qq','--reinstall','-o','Dpkg::Options::=--force-confmiss','nginx','libnginx-mod-stream'], 300)
if not P('/etc/nginx/nginx.conf').is_file():
    raise ValueError('nginx 安装后仍缺 nginx.conf，目标软件包状态异常，请先修复 apt/dpkg')
run(['id','-u','vps-web']) if subprocess.run(['id','-u','vps-web'], capture_output=True).returncode == 0 else run(['useradd','--system','--create-home','--home-dir','/var/lib/vps-web','--shell','/usr/sbin/nologin','vps-web'])
user=pwd.getpwnam('vps-web')
root=P('/opt/vps-control')
root.mkdir(exist_ok=True, mode=0o755)
with tarfile.open(fileobj=io.BytesIO(base64.b64decode(ARCHIVE)), mode='r:gz') as archive:
    archive.extractall(root, filter='data')
for path in root.rglob('*'):
    os.chown(path,0,0)
    path.chmod(0o755 if path.is_dir() or path.name == 'askpass.py' else 0o644)
data=P('/var/lib/vps-web')
data.mkdir(exist_ok=True, mode=0o700)
data.chmod(0o700)
os.chown(data,user.pw_uid,user.pw_gid)
sys.path.insert(0,str(root))
os.environ['VPS_CONTROL_DATA']=str(data)
import app, hosted, remote
if not (data/'admin.json').exists():
    remote.atomic(data/'admin.json', hosted.password_record(PASSWORD))
if not (data/'hosts.json').exists():
    remote.atomic(data/'hosts.json', {'hosts':[dict(TARGET,identity='',local=True)]})
remote.atomic(data/'site.json', {'domain': DOMAIN, 'origin': 'https://' + DOMAIN, 'node_domain': NODE_DOMAIN, 'updated_at': int(time.time())})
for path in data.iterdir():
    if path.is_file():
        os.chown(path,user.pw_uid,user.pw_gid)
        path.chmod(0o600)
state=json.loads(remote.STATE.read_text())
binary=data/'bin'/state['version']
binary.mkdir(parents=True,exist_ok=True)
if not (binary/'xray').exists():
    (binary/'xray').symlink_to('/usr/local/bin/xray')
for path in (data/'bin',binary):
    os.chown(path,user.pw_uid,user.pw_gid)
    path.chmod(0o700)
helper=P('/usr/local/sbin/vps-control-helper')
helper.write_text("""#!/usr/bin/python3
import fcntl, json, sys
sys.path.insert(0, '/opt/vps-control')
import remote
try:
    request = json.load(sys.stdin)
    if not isinstance(request, dict):
        raise ValueError('请求格式错误')
    with open('/run/vps-control.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = remote.run(request)
    print(json.dumps({'ok': True, 'data': result}, ensure_ascii=False))
except Exception as error:
    print(json.dumps({'ok': False, 'error': str(error)}, ensure_ascii=False))
""")
helper.chmod(0o755)
sudoers=P('/etc/sudoers.d/vps-control-web')
sudoers.write_text('vps-web ALL=(root) NOPASSWD: /usr/local/sbin/vps-control-helper ""\n')
sudoers.chmod(0o440)
run(['visudo','-cf',str(sudoers)])
unit=P('/etc/systemd/system/vps-web.service')
unit.write_text("""[Unit]
Description=Veilport remote node console
After=network-online.target
Wants=network-online.target
[Service]
User=vps-web
Group=vps-web
WorkingDirectory=/opt/vps-control
Environment=VPS_CONTROL_DATA=/var/lib/vps-web
Environment=VPS_CONTROL_ORIGIN=https://example.com
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 /opt/vps-control/hosted.py
Restart=on-failure
RestartSec=3
PrivateTmp=true
ProtectHome=true
UMask=0077
MemoryMax=192M
TasksMax=64
[Install]
WantedBy=multi-user.target
""".replace('example.com', DOMAIN))
run(['systemctl','daemon-reload'])
run(['systemctl','enable','--now','vps-web'])
run(['systemctl','restart','vps-web'])
stage('网页后台已启动；准备 HTTPS 证书。')
for name in ('xray.json','state.json','listener.json'):
    path=remote.ROOT/name
    if path.exists():
        shutil.copy2(path,backup/name)
shutil.copy2('/etc/nginx/nginx.conf',backup/'nginx.conf')
default=P('/etc/nginx/sites-enabled/default')
if default.is_symlink():
    default.unlink()
acme=P('/var/www/vps-acme/.well-known/acme-challenge')
acme.mkdir(parents=True,exist_ok=True)
site=P('/etc/nginx/conf.d/vps-site.conf')
has_ipv6=P('/proc/net/if_inet6').exists()
listen_v6_80='    listen [::]:80;\n' if has_ipv6 else ''
http=("""server {
    listen 80;
"""+listen_v6_80+"""    server_name example.com;
    access_log off;
    location /.well-known/acme-challenge/ { root /var/www/vps-acme; }
    location / { return 301 https://example.com$request_uri; }
}
""").replace('example.com', DOMAIN)
site.write_text(http)
nginx_recovery=P('/etc/systemd/system/nginx.service.d/50-vps-recovery.conf')
if not nginx_recovery.exists():
    nginx_recovery.parent.mkdir(parents=True,exist_ok=True)
    nginx_recovery.write_text('[Service]\nRestart=on-failure\nRestartSec=5s\n')
run(['systemctl','daemon-reload'])
run(['nginx','-t'])
run(['systemctl','enable','--now','nginx'])
run(['systemctl','reload','nginx'])
cert=P('/etc/letsencrypt/live/'+DOMAIN+'/fullchain.pem')
if not cert.exists():
    run(['certbot','certonly','--webroot','-w','/var/www/vps-acme','-d',DOMAIN,'--non-interactive','--agree-tos','--register-unsafely-without-email','--key-type','ecdsa'],300)
stage('HTTPS 证书已签发；准备共享 443 端口。')
listen_https_block = (
    '    listen 127.0.0.1:8443 ssl;\n    http2 on;\n'
    if nginx_supports_http2_directive()
    else '    listen 127.0.0.1:8443 ssl http2;\n'
)
site.write_text("""limit_req_zone $binary_remote_addr zone=vps_login:1m rate=5r/m;
limit_req_zone $binary_remote_addr zone=vps_sub:1m rate=30r/m;
""" + http + ("""server {
"""+listen_https_block+"""    server_name example.com;
    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:VeilportTLS:2m;
    access_log off;
    error_log /var/log/nginx/vps-site-error.log crit;
    client_max_body_size 512k;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location = /panel/api/disaster/verify {
        client_max_body_size 100m;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 620s;
        limit_req zone=vps_login burst=4 nodelay;
        limit_req_status 429;
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }
    location = /panel/api/disaster/restore {
        client_max_body_size 100m;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 620s;
        limit_req zone=vps_login burst=4 nodelay;
        limit_req_status 429;
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }
    location = /panel/api/disaster/export {
        proxy_buffering off;
        proxy_read_timeout 620s;
        limit_req zone=vps_login burst=4 nodelay;
        limit_req_status 429;
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }
    location = /panel/api/login {
        limit_req zone=vps_login burst=4 nodelay;
        limit_req_status 429;
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }
    location /sub/ {
        limit_req zone=vps_sub burst=10 nodelay;
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }
    location / {
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 620s;
    }
}
""").replace('example.com', DOMAIN))
stream_dir=P('/etc/nginx/streams-enabled')
stream_dir.mkdir(exist_ok=True)
conf=P('/etc/nginx/nginx.conf')
include='include /etc/nginx/streams-enabled/*.conf;'
if include not in conf.read_text():
    conf.write_text(conf.read_text()+'\n'+include+'\n')
stream=stream_dir/'vps-stream.conf'
listen_v6='        listen [::]:443 fastopen=256 so_keepalive=30s:15s:4;\n' if has_ipv6 else ''
stream.write_text(("""stream {
    map $ssl_preread_server_name $veilport_sni_backend {
        example.com 127.0.0.1:8443;
        default 127.0.0.1:9443;
    }
    server {
        listen 443 fastopen=256 so_keepalive=30s:15s:4;
"""+listen_v6+"""        ssl_preread on;
        proxy_pass $veilport_sni_backend;
        proxy_connect_timeout 10s;
        proxy_timeout 1h;
        proxy_buffer_size 64k;
        proxy_socket_keepalive on;
        tcp_nodelay on;
    }
}
""").replace('example.com', DOMAIN))
run(['nginx','-t'])
try:
    remote.atomic(remote.ROOT/'listener.json',{'listen':'127.0.0.1','port':9443})
    state['endpoint']=NODE_DOMAIN
    remote.apply(state)
    run(['systemctl','reload','nginx'])
    time.sleep(2)
    run(['curl','--fail','--silent','--resolve',DOMAIN+':443:127.0.0.1','https://'+DOMAIN+'/'],20)
except Exception:
    stage('切换失败，恢复原节点监听。')
    stream.unlink(missing_ok=True)
    run(['systemctl','stop','nginx'])
    for name in ('xray.json','state.json'):
        shutil.copy2(backup/name,remote.ROOT/name)
    listener=remote.ROOT/'listener.json'
    if (backup/'listener.json').exists():
        shutil.copy2(backup/'listener.json',listener)
    else:
        listener.unlink(missing_ok=True)
    run(['systemctl','restart','vps-xray'])
    raise
hook=P('/etc/letsencrypt/renewal-hooks/deploy/reload-nginx')
hook.parent.mkdir(parents=True,exist_ok=True)
hook.write_text('#!/bin/sh\n/usr/sbin/nginx -t && /bin/systemctl reload nginx\n')
hook.chmod(0o755)
run(['systemctl','enable','--now','certbot.timer'])
stage('部署完成：HTTPS、远程控制台、订阅与代理服务均已启动。')
print(json.dumps({'backup':str(backup),'services':run(['systemctl','is-active','vps-web','vps-xray','nginx']),'memory':run(['free','-m'])}))
