#!/usr/bin/env python3
"""Run the website restoration inside a disposable network and mount namespace."""
import http.client
import json
import os
import pwd
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path

_INJECTED_DOMAIN = globals().get('DOMAIN')
_INJECTED_NODE_DOMAIN = globals().get('NODE_DOMAIN')
DOMAIN = (
    str(_INJECTED_DOMAIN or os.environ.get('VPS_RESTORE_DOMAIN') or 'example.com')
    .strip().lower().rstrip('.')
)
NODE_DOMAIN = (
    str(_INJECTED_NODE_DOMAIN or os.environ.get('VPS_RESTORE_NODE_DOMAIN') or ('node.' + DOMAIN))
    .strip().lower().rstrip('.')
)


def _derive_domains_from_snapshot(snapshot_dir):
    """Derive (domain, node_domain) from snapshot site.json / state.json endpoint."""
    snap = Path(snapshot_dir)
    site_dom = ''
    site_path = snap / 'var/lib/vps-web/site.json'
    if site_path.is_file() and not site_path.is_symlink():
        try:
            site_dom = str(json.loads(site_path.read_text(encoding='utf-8')).get('domain') or '').strip().lower().rstrip('.')
        except (OSError, ValueError, TypeError):
            site_dom = ''
    ep = ''
    state_path = snap / 'etc/vps-control/state.json'
    if state_path.is_file() and not state_path.is_symlink():
        try:
            ep = str(json.loads(state_path.read_text(encoding='utf-8')).get('endpoint') or '').strip().lower().rstrip('.')
        except (OSError, ValueError, TypeError):
            ep = ''
    derived_node = ep
    derived_dom = site_dom
    if not derived_dom and ep:
        derived_dom = ep[5:] if ep[:5] in ('node.', 'node-') else ep
    if derived_dom and not derived_node:
        derived_node = 'node.' + derived_dom
    return derived_dom, derived_node


def _resolve_runtime_domains(work_dir=None):
    """Resolve effective (domain, node_domain): globals -> os.environ -> snapshot state.json."""
    dom = str(_INJECTED_DOMAIN or '').strip().lower().rstrip('.')
    ndom = str(_INJECTED_NODE_DOMAIN or '').strip().lower().rstrip('.')
    if not dom:
        dom = str(os.environ.get('VPS_RESTORE_DOMAIN') or '').strip().lower().rstrip('.')
    if not ndom:
        ndom = str(os.environ.get('VPS_RESTORE_NODE_DOMAIN') or '').strip().lower().rstrip('.')
    if (not dom or not ndom) and work_dir is not None:
        s_dom, s_node = _derive_domains_from_snapshot(Path(work_dir) / 'snapshot')
        if not dom and s_dom:
            dom = s_dom
        if not ndom and s_node:
            ndom = s_node
    if not dom:
        dom = DOMAIN or 'example.com'
    if not ndom:
        ndom = 'node.' + dom
    return dom, ndom


def verify_isolated_infra_routing(
    compose_path,
    stream_text,
    *,
    domain=DOMAIN,
    conf_dir=Path('/etc/nginx/conf.d'),
    detect_fn=None,
):
    compose_file = Path(compose_path)
    if not compose_file.is_file():
        return None
    if detect_fn is None:
        import restore_service
        detect_fn = restore_service.detect_infra_mode
    mode_info = detect_fn(compose_file)
    mode = mode_info.get('mode') if isinstance(mode_info, dict) else None
    vault_host = 'vault.' + domain
    conf_root = Path(conf_dir)
    if mode == 'caddy':
        if not (conf_root / 'vault-acme.conf').is_file():
            raise RuntimeError('隔离演练缺少 /etc/nginx/conf.d/vault-acme.conf')
        if vault_host not in stream_text or '127.0.0.1:18443' not in stream_text:
            raise RuntimeError(f'隔离演练 Nginx 443 Stream 缺少 {vault_host} -> 127.0.0.1:18443 分流配置')
    elif mode == 'nginx':
        import re
        has_vaultwarden = mode_info.get('has_vaultwarden', True)
        if has_vaultwarden:
            if not (conf_root / 'vault.conf').is_file():
                raise RuntimeError('隔离演练缺少 /etc/nginx/conf.d/vault.conf')
            if not re.search(rf'\b{re.escape(vault_host)}\s+127\.0\.0\.1:8443\s*;', stream_text):
                raise RuntimeError(f'隔离演练 Nginx 443 Stream 缺少 {vault_host} -> 127.0.0.1:8443 分流配置')
        app_proxy_ports = set()
        for app_conf in sorted(conf_root.glob('apps-*.conf')):
            if not app_conf.is_file() or app_conf.is_symlink():
                continue
            conf_txt = app_conf.read_text(encoding='utf-8', errors='replace')
            sm = re.search(r'\bserver_name\s+([^;]+);', conf_txt)
            app_host = None
            if sm:
                for tok in sm.group(1).split():
                    cand = tok.strip().lower().rstrip('.')
                    if '.' in cand:
                        app_host = cand
                        break
            if not app_host:
                raise RuntimeError(f'隔离演练 {app_conf.name} 缺少有效 server_name')
            if not re.search(rf'\b{re.escape(app_host)}\s+127\.0\.0\.1:8443\s*;', stream_text):
                raise RuntimeError(f'隔离演练 Nginx 443 Stream 缺少 {app_host} -> 127.0.0.1:8443 分流配置')
            for pm in re.finditer(r'proxy_pass\s+http://127\.0\.0\.1:(\d{2,5})\b', conf_txt):
                app_proxy_ports.add(int(pm.group(1)))
        for svc in (mode_info.get('services') or ()):
            if svc.get('service') == 'vaultwarden':
                continue
            svc_ports = set(svc.get('ports') or ())
            if svc_ports and not (svc_ports & app_proxy_ports):
                raise RuntimeError(
                    f'隔离演练缺少服务 {svc.get("service")} (端口 {sorted(svc_ports)}) 对应的 /etc/nginx/conf.d/apps-*.conf 路由'
                )
    else:
        raise RuntimeError(f'隔离演练无法识别 /opt/infra/docker-compose.yml 架构模式: {mode!r}')
    return mode


def isolated(work, tools):
    packages=tools/"packages"
    snapshot=work/"snapshot"
    def run(*args,**kwargs):
        return subprocess.run(args,check=True,timeout=20,**kwargs)
    def stage(message):
        print(message,flush=True)
    run("mount","--make-rprivate","/")
    run("ip","link","set","lo","up")
    assert run("ip","-o","link","show",capture_output=True,text=True).stdout.count("\n")==1
    layers=work/"layers"
    layers.mkdir()
    run("mount","-t","tmpfs","-o","size=96m,mode=0700,exec","tmpfs",str(layers))
    for n,destination in enumerate(("/etc","/opt","/usr/local","/var/lib","/var/log","/var/www","/root")):
        target=Path(destination)
        if not target.is_dir():
            if destination=="/var/www":
                continue
            raise RuntimeError("Required Linux directory missing: "+destination)
        layer=layers/str(n)
        for name in ("upper","work","merged"):
            (layer/name).mkdir(parents=True)
        opts=f"lowerdir={destination},upperdir={layer/'upper'},workdir={layer/'work'}"
        run("mount","-t","overlay","overlay","-o",opts,str(layer/"merged"))
        run("mount","--bind",str(layer/"merged"),destination)
    run("mount","-t","tmpfs","-o","size=8m,mode=0755","tmpfs","/run")
    if os.getpid()!=1 or Path('/run/systemd/private').exists() or Path('/run/dbus/system_bus_socket').exists():
        raise RuntimeError('演练未与宿主 PID/systemd 隔离，拒绝继续')
    os.environ.pop('DBUS_SYSTEM_BUS_ADDRESS',None)
    # Exercise the same restoration code and paths used by the persistent recovery task.
    global DOMAIN, NODE_DOMAIN
    DOMAIN, NODE_DOMAIN = _resolve_runtime_domains(work)
    os.environ['VPS_RESTORE_DOMAIN'] = DOMAIN
    os.environ['VPS_RESTORE_NODE_DOMAIN'] = NODE_DOMAIN
    sys.path.insert(0,str(work))
    import restore_service
    restore_service.DOMAIN = DOMAIN
    restore_service.NODE_DOMAIN = NODE_DOMAIN
    restore_service.restore(work,json.loads((work/'target.json').read_text()),packages)
    cross_plan = work / "cross-host-plan.json"
    if cross_plan.is_file():
        ext = json.loads(cross_plan.read_text()).get("external_host_ids", [])
        if ext:
            stage(f"已核验 {len(ext)} 台第三方跨机节点映射，待持久阶段为新站重建独立受限授权。")
    node_dir=Path('/etc/vps-control')
    web_data=Path('/var/lib/vps-web')
    cert=Path('/etc/letsencrypt/live/'+DOMAIN+'/fullchain.pem')
    nginx=str(packages/'usr/sbin/nginx')
    stream_dir=Path('/etc/nginx/streams-enabled')
    stream=next((p for p in sorted(stream_dir.glob('*.conf')) if p.is_file() and not p.is_symlink() and ('ssl_preread' in p.read_text(encoding='utf-8', errors='replace') or '127.0.0.1:9443' in p.read_text(encoding='utf-8', errors='replace'))), stream_dir/'vps-stream.conf')
    stream_text = stream.read_text()
    verify_isolated_infra_routing(
        Path('/opt/infra/docker-compose.yml'),
        stream_text,
        domain=DOMAIN,
        conf_dir=Path('/etc/nginx/conf.d'),
        detect_fn=restore_service.detect_infra_mode,
    )
    stream.write_text(stream_text.replace('stream {',"stream {\n    log_format rehearsal '$ssl_preread_server_name $upstream_addr';\n    access_log /var/log/nginx/rehearsal-stream.log rehearsal;",1))
    stage("归档配置已恢复；Nginx、Xray、sudo 和 systemd 单元定义校验通过。")
    processes=[]
    def start(label,*command,env=None,cwd=None):
        logfile=(work/(label+".log")).open("wb")
        try:
            child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=logfile,stderr=logfile,
                                   cwd=cwd,env=env,start_new_session=True)
        finally:
            logfile.close()
        processes.append((label,child))
        return child
    def wait_port(port,process):
        until=time.monotonic()+10
        while time.monotonic()<until:
            if process.poll() is not None:
                raise RuntimeError(f"Service on {port} exited ({process.returncode})")
            try:
                with socket.create_connection(("127.0.0.1",port),0.3):
                    return
            except OSError:
                time.sleep(.15)
        raise RuntimeError(f"Service on {port} failed readiness")
    def stop(child):
        if child.poll() is not None:
            return
        os.killpg(child.pid,signal.SIGTERM)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL)
            child.wait(timeout=5)
    def closed(port):
        try:
            with socket.create_connection(("127.0.0.1",port),.5):
                return False
        except ConnectionRefusedError:
            return True
    lookup=socket.getaddrinfo
    socket.getaddrinfo=lambda host,*a,**k: lookup("127.0.0.1" if host==DOMAIN else host,*a,**k)
    trust=ssl.create_default_context()
    def request(path,method="GET",body=None,headers=None,context=trust):
        conn=http.client.HTTPSConnection(DOMAIN,443,timeout=10,context=context)
        try:
            conn.request(method,path,None if body is None else json.dumps(body),headers or {})
            answer=conn.getresponse()
            return answer.status,answer.read(),dict(answer.getheaders())
        except Exception:
            raise RuntimeError("Isolated HTTPS request failed") from None
        finally:
            conn.close()
    try:
        xray=start("xray","runuser","-u","vps-xray","--","/usr/local/bin/xray","run","-config","/etc/vps-control/xray.json")
        wait_port(9443,xray)
        web=start("web","runuser","-u","vps-web","--","env","VPS_CONTROL_DATA=/var/lib/vps-web",
                  "VPS_CONTROL_ORIGIN=https://"+DOMAIN+"","python3","-B","/opt/vps-control/hosted.py",cwd="/opt/vps-control")
        wait_port(8080,web)
        edge=start("nginx",nginx,"-c","/etc/nginx/nginx.conf","-g","daemon off;")
        wait_port(443,edge)
        plain_http=http.client.HTTPConnection("127.0.0.1",80,timeout=5)
        plain_http.request("GET","/",headers={"Host":DOMAIN})
        res=plain_http.getresponse()
        assert res.status==301 and res.getheader("Location")=="https://"+DOMAIN+"/"
        plain_http.close()
        status,_,headers=request("/")
        assert status==200 and headers.get("Strict-Transport-Security")
        assert request("/panel/login")[0]==200 and request("/panel/")[0]==303
        assert request("/panel/api/login","POST",{},{"Origin":"https://untrusted.example"})[0]==403
        stage("HTTPS 域名校验、跳转、HSTS 和匿名保护通过。")
        login = work / "test-login"
        archived_login = login.is_file()
        if archived_login:
            admin = login.read_text().strip()
        else:
            raise RuntimeError("缺少可验证的原管理员密码，不能完成原登录验收")
        auth={"Origin":"https://"+DOMAIN,"Content-Type":"application/json"}
        status,body,headers=request("/panel/api/login","POST",{"username":"admin","password":admin},auth)
        assert status==200,"Archived administrator login failed"
        assert all(flag in headers["Set-Cookie"] for flag in ("Secure","HttpOnly","SameSite=Strict"))
        auth.update({"Cookie":headers["Set-Cookie"].split(";",1)[0],"X-CSRF-Token":json.loads(body)["data"]["csrf"]})
        panel=request("/panel/",headers=auth)
        assert panel[0]==200 and b'data-enroll-step' in panel[1] and b'id="host-form"' not in panel[1] and b'guide-start-command' in panel[1]
        assert request("/panel/ui.js",headers=auth)[0]==200
        status,body,_=request("/panel/api/hosts","POST",{},auth)
        assert status==200 and any(h.get("local") for h in json.loads(body)["data"]["hosts"])
        state=json.loads((node_dir/"state.json").read_text())
        eligible=[u for u in state["users"] if u.get("enabled") and u.get("subscription_token")]
        assert eligible
        for user in eligible:
            token=user["subscription_token"]
            status,body,_=request("/sub/"+token+"?format=vless")
            reply=urllib.parse.urlsplit(body.decode().strip())
            assert status==200 and reply.scheme=="vless" and reply.hostname==state["endpoint"]
            assert reply.username==user["id"]
        assert request("/sub/"+"X"*43)[0]==404
        assert request("/panel/api/logout","POST",{},auth)[0]==200
        assert request("/panel/",headers=auth)[0]==303
        stage(f"{'原管理员' if archived_login else '演练管理员'}登录、主机清单和 {len(eligible)} 条归档订阅通过 HTTPS。")
        try:
            with socket.create_connection(("127.0.0.1",443),2) as plain:
                plain.settimeout(2)
                context=ssl.create_default_context()
                with context.wrap_socket(plain,server_hostname=NODE_DOMAIN):
                    pass
        except (OSError,ssl.SSLError):
            pass
        stream_log=Path("/var/log/nginx/rehearsal-stream.log")
        for _ in range(10):
            if NODE_DOMAIN+" 127.0.0.1:9443" in stream_log.read_text():
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Xray SNI upstream was not observed")
        stage("共享 443 的网站和节点 SNI 分流通过。")
    finally:
        for label,process in reversed(processes):
            if process.poll() not in (None,0) and (work/(label+".log")).exists():
                stage(label+" process exited before cleanup")
            stop(process)
        assert all(closed(port) for port in (80,443,8080,8443,9443))
        stage("回退通过，五个演练端口均已关闭。")

def prepare_nginx(tools):
    for directory in ("lists", "cache", "packages"):
        (tools / directory).mkdir()
    apt = ["apt-get", "-o", f"Dir::State::lists={tools/'lists'}",
           "-o", f"Dir::Cache={tools/'cache'}"]
    try:
        subprocess.run(apt + ["update"], cwd=tools, capture_output=True, check=True, timeout=65)
        subprocess.run(apt + ["download", "nginx", "nginx-common", "libnginx-mod-stream"],
                       cwd=tools, capture_output=True, check=True, timeout=40)
    except (subprocess.SubprocessError, OSError) as error:
        raise RuntimeError("目标机临时软件包索引或 Nginx 下载失败") from error
    for package in tools.glob("*.deb"):
        subprocess.run(["dpkg-deb", "-x", str(package), str(tools/"packages")],
                       check=True, timeout=20)


def main():
    if os.geteuid() != 0:
        raise RuntimeError("隔离恢复需要目标机的 root SSH 账号")
    if Path("/opt/vps-control").exists() or Path("/var/lib/vps-web/admin.json").exists():
        raise RuntimeError("目标机已有网站，拒绝在在用网站运行隔离演练")
    subprocess.run(["unshare", "--mount", "--net", "--pid", "--fork", "true"],
                   check=True, timeout=10)
    with tempfile.TemporaryDirectory(prefix="vps-restore-tools-", dir="/var/tmp") as tools_dir, \
            tempfile.TemporaryDirectory(prefix="vps-restore-", dir="/dev/shm") as scratch:
        work, tools = Path(scratch), Path(tools_dir)
        tools.chmod(0o755)
        prepare_nginx(tools)
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as archive:
            archive.extractall(work, filter="data")
        shutil.copy2(work/"xray", tools/"xray")
        archived = json.loads((work/"snapshot/etc/vps-control/state.json").read_text())["version"]
        version = subprocess.run([str(tools/"xray"), "version"], check=True, timeout=12,
                                 capture_output=True, text=True).stdout.split()[1]
        if "v" + version != archived:
            raise ValueError("源机 Xray 程序版本与归档不一致")
        eff_domain, eff_node_domain = _resolve_runtime_domains(work)
        child_env = dict(os.environ, VPS_RESTORE_DOMAIN=eff_domain, VPS_RESTORE_NODE_DOMAIN=eff_node_domain)
        subprocess.run(["unshare", "--mount", "--net", "--pid", "--mount-proc",
                        "--fork", "--kill-child", sys.executable,
                        "-B", str(work/"restore_on_target.py"), "isolated", scratch, tools_dir],
                       check=True, timeout=135, env=child_env)
    print("临时配置、证书及工具已清理。", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "isolated":
        isolated(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        main()
