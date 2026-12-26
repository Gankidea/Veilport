#!/usr/bin/env python3
"""Restore a staged website on an empty Debian 12/13 host. No DNS or source-host changes."""
import errno
import http.client
import time
import json
import os
import platform
import pwd
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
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


def _sync_domains_from_snapshot(saved):
    """Resolve effective (DOMAIN, NODE_DOMAIN) from globals -> env -> snapshot site.json/state.json."""
    global DOMAIN, NODE_DOMAIN
    if _INJECTED_DOMAIN:
        return DOMAIN, NODE_DOMAIN
    env_dom = str(os.environ.get('VPS_RESTORE_DOMAIN') or '').strip().lower().rstrip('.')
    env_node = str(os.environ.get('VPS_RESTORE_NODE_DOMAIN') or '').strip().lower().rstrip('.')
    if env_dom:
        DOMAIN = env_dom
        NODE_DOMAIN = env_node or ('node.' + DOMAIN)
        return DOMAIN, NODE_DOMAIN
    if DOMAIN and DOMAIN != 'example.com':
        NODE_DOMAIN = NODE_DOMAIN or ('node.' + DOMAIN)
        return DOMAIN, NODE_DOMAIN
    snap = Path(saved)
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
    derived_dom = site_dom or (ep[5:] if ep[:5] in ('node.', 'node-') else ep)
    if derived_dom:
        DOMAIN = derived_dom
        NODE_DOMAIN = ep or ('node.' + DOMAIN)
    return DOMAIN, NODE_DOMAIN
DEFER_INFRA_START = bool(globals().get('DEFER_INFRA_START', False))
ROUTE_UNIT = 'etc/systemd/system/vps-route-tuning.service'
BBR_SYSCTL = 'etc/sysctl.d/99-vps-control-bbr.conf'
INFRA_REQUIRED_FILES = (
    'opt/infra/docker-compose.yml',
    'opt/infra/vaultwarden/data/db.sqlite3',
    'opt/infra/.env',
    'opt/infra/backup-infra.sh',
)
INFRA_REQUIRED_CONTAINERS = ('infra-vaultwarden',)
INFRA_PRIVATE_FILES = {'.env', '.backup-passphrase'}
HARDENING_FILES = (
    'etc/nginx/conf.d/vault.conf',
    'etc/nginx/conf.d/vault-acme.conf',
    'etc/nftables.conf',
    'etc/gai.conf',
    'etc/docker/daemon.json',
    'etc/apt/sources.list.d/docker.list',
    'etc/apt/keyrings/docker.asc',
    'etc/fail2ban/jail.local',
    'etc/fail2ban/jail.d/sshd.local',
    'etc/systemd/system/infra-backup.service',
    'etc/systemd/system/infra-backup.timer',
)


OPTIONAL_WEB_DATA_FILES = (
    'var/lib/vps-web/site.json',
    'var/lib/vps-web/measurements.json',
    'var/lib/vps-web/device-measurements.json',
    'var/lib/vps-web/panel-prefs.json',
    'var/lib/vps-web/home-ui.json',
    'var/lib/vps-web/home.custom.html',
    'var/lib/vps-web/alert-config.json',
    'var/lib/vps-web/totp.json',
    'var/lib/vps-web/passkeys.json',
    'var/lib/vps-web/audit.log.jsonl',
)


def remap_restored_panel_prefs(saved_root, web_dir, target_id):
    """Remap source primary host billing plan to the restored target host ID."""
    target_id = str(target_id or '').strip()
    if not target_id:
        return False
    prefs_path = Path(web_dir) / 'panel-prefs.json'
    if prefs_path.is_symlink() or not prefs_path.is_file():
        return False
    saved_hosts_path = Path(saved_root) / 'var/lib/vps-web/hosts.json'
    if saved_hosts_path.is_symlink() or not saved_hosts_path.is_file():
        return False
    try:
        saved_hosts = json.loads(saved_hosts_path.read_text(encoding='utf-8'))
        prefs = json.loads(prefs_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    if not isinstance(saved_hosts, dict) or not isinstance(prefs, dict):
        return False
    plans = prefs.get('billing_plans')
    if not isinstance(plans, dict) or not plans:
        return False
    hosts_list = [h for h in (saved_hosts.get('hosts') or []) if isinstance(h, dict) and isinstance(h.get('id'), str)]
    source_id = next((h['id'] for h in hosts_list if h.get('local')), None)
    if not source_id and len(hosts_list) == 1:
        source_id = hosts_list[0]['id']
    if not source_id or source_id == target_id or source_id not in plans:
        return False
    updated_plans = dict(plans)
    source_plan = updated_plans.pop(source_id)
    updated_plans.setdefault(target_id, source_plan)
    prefs['billing_plans'] = updated_plans
    fd, tmp_name = tempfile.mkstemp(dir=str(prefs_path.parent), prefix='.panel-prefs-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(prefs, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, prefs_path)
    finally:
        Path(tmp_name).unlink(missing_ok=True)
    return True


DEFAULT_SERVICE_HEALTH_PATHS = {
    'vaultwarden': '/alive',
    'ntfy': '/v1/health',
    'goatcounter': '/status',
}


def parse_compose_services(compose_text):
    """Parse services from /opt/infra/docker-compose.yml into structured entries."""
    services = []
    in_services = False
    svc_indent = None
    cur = None
    in_section = None
    prop_indent = None

    for raw_line in compose_text.splitlines():
        cleaned = raw_line.split('#', 1)[0].rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(' '))
        stripped = cleaned.lstrip(' ')
        if indent == 0:
            if re.fullmatch(r'services\s*:', stripped):
                in_services = True
                cur = None
                continue
            if in_services:
                break
            continue
        if not in_services:
            continue
        if svc_indent is None:
            svc_indent = indent
        if indent == svc_indent:
            m = re.fullmatch(r'([A-Za-z0-9._-]+)\s*:', stripped)
            if m:
                svc_name = m.group(1)
                cur = {
                    'service': svc_name,
                    'container': f'infra-{svc_name}',
                    'ports': [],
                    'volumes': [],
                    'health_path': DEFAULT_SERVICE_HEALTH_PATHS.get(svc_name, '/'),
                }
                services.append(cur)
                in_section = None
                prop_indent = None
            continue
        if cur is None:
            continue
        if prop_indent is None:
            prop_indent = indent
        if indent == prop_indent:
            key, sep, rest = stripped.partition(':')
            if not sep:
                continue
            key = key.strip()
            rest = rest.strip().strip('"\'')
            if key == 'container_name' and rest:
                cur['container'] = rest
                in_section = None
            elif key in ('ports', 'volumes', 'healthcheck'):
                in_section = key
            else:
                in_section = None
        elif indent > prop_indent:
            if in_section == 'ports':
                for pm in re.finditer(r'127\.0\.0\.1:(\d{2,5}):\d{1,5}', stripped):
                    p = int(pm.group(1))
                    if p not in cur['ports']:
                        cur['ports'].append(p)
            elif in_section == 'volumes' and stripped.startswith('-'):
                item = stripped[1:].strip().strip('"\'')
                if ':' in item:
                    host_p = item.split(':', 1)[0].strip()
                    if host_p and host_p not in cur['volumes']:
                        cur['volumes'].append(host_p)
            elif in_section == 'healthcheck':
                hm = re.search(r'http://(?:127\.0\.0\.1|localhost)(?::\d+)?(/[A-Za-z0-9._~/-]*)', stripped)
                if hm:
                    cur['health_path'] = hm.group(1)
    return services


def _extract_vaultwarden_port(compose_text):
    services = parse_compose_services(compose_text)
    for svc in services:
        if svc['service'] == 'vaultwarden' and svc['ports']:
            return svc['ports'][0]
    port_match = re.search(r'127\.0\.0\.1:(\d{4,5}):\d{2,5}', compose_text)
    return int(port_match.group(1)) if port_match else 18000


def detect_infra_mode(compose_path):
    """Detect whether /opt/infra/docker-compose.yml is unified zero-Caddy (nginx) or legacy (caddy)."""
    path = Path(compose_path)
    if not path.is_file():
        return {
            'mode': None, 'containers': (), 'services': [], 'ports': (),
            'vault_backend_port': 18000, 'vault_https_port': 443,
        }
    text = path.read_text(encoding='utf-8', errors='replace')
    services = parse_compose_services(text)
    names = []
    for svc in services:
        if svc['container'] not in names:
            names.append(svc['container'])
    for raw_line in text.splitlines():
        line = raw_line.split('#', 1)[0].strip()
        m = re.match(r'^container_name\s*:\s*["\']?([A-Za-z0-9._-]+)["\']?$', line)
        if m and m.group(1) not in names:
            names.append(m.group(1))
    has_caddy = any('caddy' in n.lower() for n in names) or bool(re.search(r'(?m)^\s{2}caddy\s*:', text))
    if not names:
        names = ['infra-caddy', 'infra-vaultwarden'] if has_caddy else ['infra-vaultwarden']
    all_ports = tuple(sorted({p for svc in services for p in svc['ports']}))
    has_vaultwarden = (
        any(s.get('service') == 'vaultwarden' or s.get('container') == 'infra-vaultwarden' for s in services)
        or bool(re.search(r'(?i)\binfra-vaultwarden\b', text))
    )
    if has_caddy:
        return {
            'mode': 'caddy',
            'containers': tuple(names),
            'services': services,
            'ports': all_ports,
            'has_vaultwarden': has_vaultwarden or True,
            'vault_backend_port': 18443,
            'vault_https_port': 18443,
        }
    backend_port = _extract_vaultwarden_port(text)
    return {
        'mode': 'nginx',
        'containers': tuple(names),
        'services': services,
        'ports': all_ports,
        'has_vaultwarden': has_vaultwarden,
        'vault_backend_port': backend_port,
        'vault_https_port': 443,
    }


def _check_sqlite_ok(path):
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=10)
    try:
        row = conn.execute('PRAGMA integrity_check').fetchone()
        if not row or row[0] != 'ok':
            raise ValueError(f'SQLite 完整性校验未通过: {path}')
    finally:
        conn.close()


def check_infra_target(work, root):
    infra_src = work / 'infra' / 'opt/infra'
    if not (infra_src / 'docker-compose.yml').is_file():
        return False
    target_infra = root / 'opt/infra'
    if target_infra.exists() or target_infra.is_symlink():
        raise ValueError('目标机已有 /opt/infra 服务目录，拒绝覆盖')
    mode_info = detect_infra_mode(infra_src / 'docker-compose.yml')
    req_files = INFRA_REQUIRED_FILES if mode_info.get('has_vaultwarden', True) else ('opt/infra/docker-compose.yml',)
    for rel in req_files:
        src = work / 'infra' / rel
        if not src.is_file() or src.stat().st_size == 0:
            raise ValueError(f'灾备载荷缺少必需 Infra 文件: {rel}')
    if mode_info['mode'] == 'caddy':
        caddyfile = work / 'infra' / 'opt/infra/caddy/Caddyfile'
        if not caddyfile.is_file() or caddyfile.stat().st_size == 0:
            raise ValueError('灾备载荷含 infra-caddy 但缺少必需文件: opt/infra/caddy/Caddyfile')
    for db in sorted(infra_src.rglob('*')):
        if not db.is_file() or db.is_symlink():
            continue
        if db.name.endswith('.sqlite3'):
            _check_sqlite_ok(db)
        elif db.name.endswith('.db') and db.stat().st_size >= 16:
            with db.open('rb') as fh:
                if fh.read(16) == b'SQLite format 3\x00':
                    _check_sqlite_ok(db)
    return True


def stage_infra_stack(work, root):
    infra_src = work / 'infra' / 'opt/infra'
    if not (infra_src / 'docker-compose.yml').is_file():
        return False
    target_infra = root / 'opt/infra'
    created_root = False
    try:
        target_infra.mkdir(mode=0o755, parents=True, exist_ok=False)
        created_root = True
        for src in sorted(infra_src.rglob('*')):
            if not src.is_file() or src.is_symlink():
                continue
            rel = src.relative_to(infra_src)
            if '..' in rel.parts:
                raise ValueError('Infra 归档路径非法')
            dst = target_infra / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            if dst.name in INFRA_PRIVATE_FILES:
                dst.chmod(0o600)
            elif dst.name == 'backup-infra.sh':
                dst.chmod(0o700)
        mode_info = detect_infra_mode(target_infra / 'docker-compose.yml')
        priv_dirs = ['backups']
        if mode_info.get('has_vaultwarden', True):
            priv_dirs.append('vaultwarden/data')
        if mode_info['mode'] == 'caddy':
            priv_dirs.extend(['caddy/data/caddy', 'caddy/config/caddy'])
        for priv_dir in priv_dirs:
            d = target_infra / priv_dir
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o700)
        # Ensure persistent bind-mount directories exist for additional apps (e.g. ntfy, goatcounter)
        for svc in mode_info.get('services') or ():
            svc_name = svc.get('service')
            for vol_host in svc.get('volumes') or ():
                rel_vol = None
                if vol_host.startswith('/opt/infra/'):
                    rel_vol = vol_host[len('/opt/infra/'):].strip('/')
                elif vol_host.startswith('./'):
                    rel_vol = vol_host[2:].strip('/')
                if not rel_vol or '..' in Path(rel_vol).parts:
                    continue
                vdir = target_infra / rel_vol
                vdir.mkdir(parents=True, exist_ok=True)
                if svc_name == 'goatcounter':
                    vdir.chmod(0o750)
                    if os.geteuid() == 0:
                        try:
                            os.chown(vdir, 1000, 1000)
                            for child in vdir.rglob('*'):
                                if not child.is_symlink():
                                    os.chown(child, 1000, 1000)
                        except OSError:
                            pass
                elif svc_name == 'ntfy':
                    vdir.chmod(0o750)
        svc = root / 'etc/systemd/system/infra-backup.service'
        tmr = root / 'etc/systemd/system/infra-backup.timer'
        if svc.is_file() and tmr.is_file():
            svc.chmod(0o644)
            tmr.chmod(0o644)
            run('systemd-analyze', 'verify', str(svc), str(tmr))
        return True
    except Exception:
        if created_root and target_infra.exists():
            shutil.rmtree(target_infra, ignore_errors=True)
        raise


def compose_command():
    probe = subprocess.run(['docker', 'compose', 'version'], capture_output=True, text=True, timeout=15)
    if probe.returncode == 0:
        return ['docker', 'compose']
    if shutil.which('docker-compose'):
        return ['docker-compose']
    raise RuntimeError('未检测到可用的 Docker Compose 命令（docker compose / docker-compose）')


def verify_infra_containers(required=INFRA_REQUIRED_CONTAINERS):
    statuses = {}
    for name in required:
        proc = subprocess.run(
            ['docker', 'inspect', '--format',
             '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}',
             name],
            capture_output=True, text=True, timeout=10,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'Infra 容器未运行或缺失: {name}')
        parts = (proc.stdout.strip() or 'unknown|none').split('|', 1)
        c_state = parts[0].strip()
        c_health = parts[1].strip() if len(parts) > 1 else 'none'
        if c_state != 'running' or c_health == 'unhealthy':
            raise RuntimeError(f'Infra 容器状态异常: {name} (state={c_state}, health={c_health})')
        statuses[name] = {'state': c_state, 'health': c_health}
    return statuses


def start_infra_stack(root, *, enable_backup_timer=False, state=None):
    compose = root / 'opt/infra/docker-compose.yml'
    if not compose.is_file():
        return False
    mode_info = detect_infra_mode(compose)
    run('systemctl', 'enable', '--now', 'docker', timeout=60)
    ccmd = compose_command()
    run(*ccmd, '-f', str(compose), 'config', '-q', timeout=30)
    if isinstance(state, dict):
        state['compose_cmd'] = list(ccmd)
        state['compose_attempted'] = True
        state['mode'] = mode_info['mode']
        state['containers'] = list(mode_info['containers'])
        state['vault_https_port'] = mode_info['vault_https_port']
    run(*ccmd, '-f', str(compose), 'up', '-d', timeout=180)
    if mode_info['mode'] == 'caddy':
        for port in (18080, 18443):
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(('127.0.0.1', port), 0.5):
                        break
                except OSError:
                    time.sleep(0.5)
            else:
                raise RuntimeError(f'Infra Caddy (127.0.0.1:{port}) 启动超时')
    else:
        probe_targets = []
        for svc in mode_info.get('services') or ():
            if svc.get('ports'):
                probe_targets.append((svc['service'], svc['ports'][0], svc.get('health_path') or '/'))
        if not probe_targets:
            probe_targets.append(('vaultwarden', mode_info['vault_backend_port'], '/alive'))
        for svc_name, backend_port, hpath in probe_targets:
            deadline = time.monotonic() + 30
            last_err = ''
            while time.monotonic() < deadline:
                conn = http.client.HTTPConnection('127.0.0.1', port=backend_port, timeout=2)
                try:
                    conn.request('GET', hpath)
                    resp = conn.getresponse()
                    body = resp.read(2048)
                    if svc_name == 'ntfy' and hpath == '/v1/health':
                        if resp.status == 200 and json.loads(body.decode('utf-8')).get('healthy') is True:
                            break
                        last_err = f'http_{resp.status}'
                    elif svc_name in ('vaultwarden', 'goatcounter'):
                        if resp.status == 200:
                            break
                        last_err = f'http_{resp.status}'
                    elif 200 <= resp.status < 500:
                        break
                    else:
                        last_err = f'http_{resp.status}'
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    last_err = str(exc)
                finally:
                    conn.close()
                time.sleep(0.5)
            else:
                raise RuntimeError(f'Infra {svc_name} (127.0.0.1:{backend_port}{hpath}) 启动超时: {last_err}')
    verify_infra_containers(required=mode_info['containers'])
    timer_unit = root / 'etc/systemd/system/infra-backup.timer'
    if timer_unit.is_file():
        if enable_backup_timer:
            run('systemctl', 'enable', '--now', 'infra-backup.timer', timeout=20)
            run('systemctl', 'is-active', 'infra-backup.timer', timeout=10)
        else:
            # Keep infra-backup.timer disabled before DNS cutover to avoid standby dirty backups.
            subprocess.run(['systemctl', 'disable', '--now', 'infra-backup.timer'], capture_output=True, check=False, timeout=20)
    return True


def prepare_deferred_infra_stack(root):
    compose = root / 'opt/infra/docker-compose.yml'
    if not compose.is_file():
        return False
    run('systemctl', 'enable', '--now', 'docker', timeout=60)
    ccmd = compose_command()
    run(*ccmd, '-f', str(compose), 'config', '-q', timeout=30)
    if (root / 'etc/systemd/system/infra-backup.timer').is_file():
        subprocess.run(['systemctl', 'disable', '--now', 'infra-backup.timer'], capture_output=True, check=False, timeout=20)
    return True


def check_disaster_target(work, root):
    if (work/'disaster-architecture').read_text() != platform.machine():
        raise ValueError('灾备 Xray 二进制与目标机架构不同')


def run(*args, timeout=40):
    return subprocess.run(args, check=True, capture_output=True, timeout=timeout,
                          env=dict(os.environ, DEBIAN_FRONTEND='noninteractive'))


def is_node_only_upgrade():
    return (
        Path('/etc/vps-control/state.json').exists()
        and not Path('/opt/vps-control').exists()
        and not Path('/var/lib/vps-web/admin.json').exists()
    )


def plan_subscription_migration(saved, target, node_endpoint=None):
    target_id = target.get('id') if isinstance(target, dict) else None
    hosts_path = saved / 'var/lib/vps-web/hosts.json'
    old_local_ids = set()
    if hosts_path.exists():
        old_hosts = json.loads(hosts_path.read_text()).get('hosts', [])
        old_local_ids = {h['id'] for h in old_hosts if h.get('local')}

    if node_endpoint is None:
        state_path = saved / 'etc/vps-control/state.json'
        if state_path.exists():
            node_endpoint = json.loads(state_path.read_text()).get('endpoint')

    def map_id(hid):
        if target_id and (hid in old_local_ids or hid == target_id):
            return target_id
        return hid

    external_host_ids = set()
    sub_path = saved / 'var/lib/vps-web/subscription-host.json'
    new_sub_host = None
    if sub_path.exists():
        old_sub = json.loads(sub_path.read_text())
        mapped_default = map_id(old_sub.get('host_id'))
        if mapped_default and mapped_default != target_id:
            new_sub_host = {'host_id': mapped_default, 'endpoint': old_sub.get('endpoint')}
            external_host_ids.add(mapped_default)
    else:
        mapped_default = target_id

    routes_path = saved / 'var/lib/vps-web/subscription-routes.json'
    new_routes = {}
    collapsed_user_ids = []
    if routes_path.exists():
        saved_routes = json.loads(routes_path.read_text())
        for uid, row in saved_routes.items():
            new_host_id = map_id(row.get('host_id'))
            raw_source = row.get('source_id')
            new_source_id = map_id(raw_source) if raw_source else target_id
            if target_id and new_host_id == target_id and new_source_id == target_id and mapped_default == target_id:
                collapsed_user_ids.append(uid)
                continue
            new_endpoint = (node_endpoint or row.get('endpoint')) if new_host_id == target_id else row.get('endpoint')
            new_routes[uid] = {
                'host_id': new_host_id,
                'source_id': new_source_id,
                'endpoint': new_endpoint,
                'token_hash': row.get('token_hash'),
            }
            for hid in (new_host_id, new_source_id):
                if hid and hid != target_id:
                    external_host_ids.add(hid)

    return {
        'target_id': target_id,
        'external_host_ids': sorted(external_host_ids),
        'sub_host': new_sub_host,
        'routes': new_routes,
        'collapsed_user_ids': collapsed_user_ids,
        'has_external_routes': bool(new_routes),
        'has_external_default': bool(new_sub_host),
    }


def check_empty(allow_node_upgrade=False, check_ports=True, wait_seconds=0.0, extra_ports=()):
    if os.geteuid()!=0 or not platform.freedesktop_os_release().get('PRETTY_NAME','').startswith(('Debian GNU/Linux 12', 'Debian GNU/Linux 13')):
        raise ValueError('持久恢复目前需要空白 Debian 12 或 13、root 和 systemd')
    for name in ('/opt/vps-control', '/var/lib/vps-web/admin.json'):
        if Path(name).exists():
            raise ValueError('目标已有网站或节点，拒绝覆盖')
    if not allow_node_upgrade and Path('/etc/vps-control/state.json').exists():
        raise ValueError('目标已有网站或节点，拒绝覆盖')
    if not check_ports:
        return
    deadline = time.monotonic() + max(0.0, float(wait_seconds))
    ports_to_check = list(dict.fromkeys((80, 443, 8080, 8443, 9443, 18000, 18080, 18443, *(int(p) for p in extra_ports))))
    for port in ports_to_check:
        for family,address in ((socket.AF_INET,'0.0.0.0'),(socket.AF_INET6,'::')):
            while True:
                try:
                    sock = socket.socket(family)
                except OSError as exc:
                    if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                        break
                    raise
                with sock:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if family==socket.AF_INET6:
                        sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                    try:
                        sock.bind((address,port))
                        break
                    except OSError as exc:
                        if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                            break
                        if exc.errno == errno.EADDRINUSE and time.monotonic() < deadline:
                            time.sleep(0.25)
                            continue
                        raise ValueError(f'目标端口 {port} 已占用，拒绝覆盖现有服务') from None


def local_vault_https_ready(vault_domain, port=443):
    for attempt in range(6):
        connection = http.client.HTTPSConnection(vault_domain, timeout=5)
        connection._create_connection = lambda _address, *args: socket.create_connection(('127.0.0.1', port), *args)
        try:
            connection.request('GET', '/alive', headers={'Host': vault_domain, 'Accept': 'application/json'})
            resp = connection.getresponse()
            body = resp.read(4096)
            if resp.status == 200:
                json.loads(body.decode('utf-8'))
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        time.sleep(1)
    raise RuntimeError(f'本机可信 Vault HTTPS ({vault_domain} -> 127.0.0.1:{port}/alive) 未就绪')


def local_app_https_ready(app_domain, path='/', *, port=443, expect_healthy_json=False):
    for _ in range(6):
        connection = http.client.HTTPSConnection(app_domain, timeout=5)
        connection._create_connection = lambda _address, *args: socket.create_connection(('127.0.0.1', port), *args)
        try:
            connection.request('GET', path, headers={'Host': app_domain, 'Accept': '*/*'})
            resp = connection.getresponse()
            body = resp.read(4096)
            if expect_healthy_json:
                if resp.status == 200 and json.loads(body.decode('utf-8')).get('healthy') is True:
                    return
            elif path == '/status':
                if resp.status == 200:
                    return
            elif resp.status in (200, 302, 303):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        time.sleep(1)
    raise RuntimeError(f'本机可信应用 HTTPS ({app_domain} -> 127.0.0.1:{port}{path}) 未就绪')


def _default_app_health_spec(app_domain):
    low = str(app_domain or '').lower()
    if low.startswith('notify.') or 'ntfy' in low:
        return '/v1/health', True
    if low.startswith('stats.') or 'goatcounter' in low:
        return '/status', False
    return '/', False


def local_https_ready(vault_domain=None, vault_port=443, app_domains=None):
    for attempt in range(6):
        connection=http.client.HTTPSConnection(DOMAIN,timeout=5)
        connection._create_connection=lambda _address,*args: socket.create_connection(('127.0.0.1',443),*args)
        try:
            connection.request('GET','/')
            if connection.getresponse().status==200:
                break
        except OSError:
            pass
        finally:
            connection.close()
        time.sleep(1)
    else:
        raise RuntimeError('本机可信 HTTPS 未就绪')
    if vault_domain:
        local_vault_https_ready(vault_domain, port=vault_port)
    for app_dom in (app_domains or ()):
        hpath, expect_healthy = _default_app_health_spec(app_dom)
        local_app_https_ready(app_dom, hpath, port=443, expect_healthy_json=expect_healthy)


def parse_sysctl_conf(text):
    params = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if '=' not in line:
            continue
        key, value = line.split('=', 1)
        key = key.strip()
        value = ' '.join(value.split())
        if key:
            params[key] = value
    return params


def apply_and_verify_bbr_sysctl(conf_path):
    conf = Path(conf_path)
    if not conf.is_file():
        raise ValueError(f'缺少内核网络参数配置文件: {conf}')
    expected_params = parse_sysctl_conf(conf.read_text(encoding='utf-8'))
    if not expected_params:
        raise ValueError(f'内核网络参数配置为空: {conf}')
    conf.chmod(0o644)
    run('sysctl', '-p', str(conf))
    params = {}
    mismatches = []
    for key, expected in expected_params.items():
        actual_raw = run('sysctl', '-n', key).stdout
        actual = ' '.join(actual_raw.decode('utf-8', 'replace').split()) if isinstance(actual_raw, bytes) else ' '.join(str(actual_raw).split())
        matched = (actual == expected)
        params[key] = {'expected': expected, 'actual': actual, 'matched': matched}
        if not matched:
            mismatches.append(f'{key}: expected={expected!r}, actual={actual!r}')
    if mismatches:
        raise RuntimeError('BBR/内核网络参数回读不匹配: ' + '; '.join(mismatches))
    return {'conf': str(conf), 'applied': True, 'verified': True, 'params': params}


def readback_route_tuning():
    info = {}
    for label, cmd in (
        ('ipv4_default_route', ['ip', 'route', 'show', 'default']),
        ('ipv6_default_route', ['ip', '-6', 'route', 'show', 'default']),
        ('qdisc', ['tc', 'qdisc', 'show']),
    ):
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        info[label] = res.stdout.strip() if res.returncode == 0 else ''
    return info


def route_tuning_required(saved, root):
    inventory = saved / 'meta/vps-inventory.json'
    services = json.loads(inventory.read_text()).get('services', {}) if inventory.is_file() else {}
    if services.get('vps-route-tuning.service') != 'active':
        return False
    if not (saved / ROUTE_UNIT).is_file():
        raise ValueError('源站路由调优服务运行中，但备份缺少服务文件')
    unit = root / ROUTE_UNIT
    if unit.is_symlink() or (unit.exists() and unit.read_bytes() != (saved / ROUTE_UNIT).read_bytes()):
        raise ValueError('目标已有不同的路由调优服务，拒绝覆盖')
    return True


def restore(work, target, packages=None, *, defer_infra_start=None):
    disaster = (work/'disaster-architecture').is_file()
    defer_infra = DEFER_INFRA_START if defer_infra_start is None else bool(defer_infra_start)
    node_only_upgrade = is_node_only_upgrade()
    if disaster and node_only_upgrade:
        raise ValueError('灾备恢复必须使用空白目标，拒绝升格现有节点')
    infra_compose_src = work / 'infra' / 'opt/infra/docker-compose.yml'
    extra_infra_ports = detect_infra_mode(infra_compose_src)['ports'] if infra_compose_src.is_file() else ()
    check_empty(
        allow_node_upgrade=node_only_upgrade,
        check_ports=not (node_only_upgrade and packages is None),
        extra_ports=extra_infra_ports,
    )
    if disaster:
        check_disaster_target(work, Path('/'))
    saved=work/'snapshot'
    _sync_domains_from_snapshot(saved)
    has_infra = check_infra_target(work, Path('/'))
    infra_mode_info = detect_infra_mode(infra_compose_src) if infra_compose_src.is_file() else {}
    has_vaultwarden = bool(has_infra and infra_mode_info.get('has_vaultwarden', True))
    vault_domain = f'vault.{DOMAIN}' if has_vaultwarden else None
    inv_services = {}
    inv_path = saved / 'meta/vps-inventory.json'
    if inv_path.is_file():
        inv_services = json.loads(inv_path.read_text()).get('services') or {}
    tuning = route_tuning_required(saved, Path('/'))
    route_unit = Path('/') / ROUTE_UNIT
    install_tuning = tuning and not route_unit.exists()
    tuning_started = False
    bbr_sysctl_present = False
    bbr_sysctl_readback = None
    route_readback = None
    infra_staged = False
    infra_started = False
    infra_state = {'compose_attempted': False, 'compose_cmd': ['docker', 'compose']}
    hardening_restored = {}
    extra_app_confs = []
    if tuning and not install_tuning and packages is None:
        # Preserve an existing service's enablement and runtime state.
        run('systemctl', 'is-enabled', 'vps-route-tuning.service')
        run('systemctl', 'is-active', 'vps-route-tuning.service')
    if disaster:
        version = json.loads((saved/'etc/vps-control/state.json').read_text())['version']
        actual = run(str(work/'xray'), 'version', timeout=12).stdout.split()
        if len(actual) < 2 or actual[0] != b'Xray' or b'v' + actual[1] != version.encode():
            raise ValueError('灾备 Xray 程序版本与节点配置不一致')
    plan = plan_subscription_migration(saved, target)
    if plan['external_host_ids']:
        approved_path = work / 'cross-host-plan.json'
        if not approved_path.is_file():
            if plan['has_external_routes']:
                raise ValueError('源站存在指向其他 VPS 的个人跨机订阅分配，须先核对新站的独立远端授权；当前整站恢复拒绝静默丢弃分配')
            raise ValueError('源站默认订阅仍在外部 VPS，请先核对新站的远端授权后恢复')
        approved = json.loads(approved_path.read_text())
        if (approved.get('target_id') != target.get('id')
                or not (set(approved.get('external_host_ids', [])) >= set(plan['external_host_ids']))
                or approved.get('mode') not in ('rehearse', 'stage')):
            raise ValueError('跨机订阅恢复计划与备份路由不一致，拒绝继续')
    for name in ('cert.pem','chain.pem','fullchain.pem','privkey.pem'):
        if not (saved/('etc/letsencrypt/live/'+DOMAIN)/name).is_file():
            raise ValueError('备份缺少完整证书，先创建新版加密备份')
    backup=Path(tempfile.mkdtemp(prefix='vps-before-restore-',dir='/root'))
    paths=['/etc/nginx','/etc/letsencrypt','/etc/systemd/system/vps-web.service',
           '/etc/systemd/system/vps-xray.service','/etc/systemd/system/nginx.service.d',
           '/etc/sudoers.d/vps-control-web','/usr/local/sbin/vps-control-helper','/usr/local/bin/xray',
           '/etc/sysctl.d/99-vps-control-bbr.conf',
           '/etc/nftables.conf','/etc/gai.conf','/etc/docker/daemon.json',
           '/etc/fail2ban/jail.local','/etc/fail2ban/jail.d/sshd.local',
           '/etc/systemd/system/infra-backup.service','/etc/systemd/system/infra-backup.timer',
           '/etc/vps-control']
    for name in paths:
        path=Path(name)
        if path.exists():
            destination=backup/name.lstrip('/')
            destination.parent.mkdir(parents=True,exist_ok=True)
            if path.is_dir(): shutil.copytree(path,destination,symlinks=True)
            else: shutil.copy2(path,destination)
    (backup/'manifest.json').write_text(json.dumps({'paths':paths,'target':target,'node_only_upgrade':node_only_upgrade}))
    print(json.dumps({'backup':str(backup)}),flush=True)
    restored_site_confs = []
    restored_stream_confs = []
    extra_app_confs = []
    try:
        if node_only_upgrade and packages is None:
            run('systemctl', 'stop', 'vps-xray')
            check_empty(allow_node_upgrade=True, check_ports=True, wait_seconds=3.0, extra_ports=extra_infra_ports)
        if packages is None:
            policy=Path('/usr/sbin/policy-rc.d')
            if policy.is_symlink(): raise ValueError('policy-rc.d 不能是符号链接')
            previous=policy.read_bytes() if policy.exists() else None
            old_mode=policy.stat().st_mode & 0o777 if policy.exists() else None
            try:
                policy.write_text('#!/bin/sh\nexit 101\n');policy.chmod(0o755)
                if has_infra and (saved / 'etc/apt/sources.list.d/docker.list').is_file() and (saved / 'etc/apt/keyrings/docker.asc').is_file():
                    for rel in ('etc/apt/keyrings/docker.asc', 'etc/apt/sources.list.d/docker.list'):
                        dst = Path('/') / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(saved / rel, dst)
                        dst.chmod(0o644)
                run('apt-get','update','-qq',timeout=180)
                dependencies = ['nginx', 'libnginx-mod-stream', 'certbot', 'sudo']
                if disaster or has_infra:
                    dependencies.append('curl')
                if has_infra:
                    dependencies.extend(['sqlite3', 'openssl'])
                    if (Path('/etc/apt/sources.list.d/docker.list')).is_file():
                        dependencies.extend(['docker-ce', 'docker-ce-cli', 'containerd.io', 'docker-compose-plugin'])
                    else:
                        has_plugin = subprocess.run(['apt-cache', 'show', 'docker-compose-plugin'], capture_output=True).returncode == 0
                        dependencies.extend(['docker.io', 'docker-compose-plugin' if has_plugin else 'docker-compose'])
                if (saved / 'etc/nftables.conf').is_file() and inv_services.get('nftables') == 'active':
                    dependencies.append('nftables')
                if ((saved / 'etc/fail2ban/jail.local').is_file() or (saved / 'etc/fail2ban/jail.d/sshd.local').is_file()) and inv_services.get('fail2ban') == 'active':
                    dependencies.append('fail2ban')
                if inv_services.get('unattended-upgrades') == 'active':
                    dependencies.append('unattended-upgrades')
                run('apt-get','install','-y','-qq',*dependencies,timeout=300)
            finally:
                if previous is None: policy.unlink(missing_ok=True)
                else: policy.write_bytes(previous);policy.chmod(old_mode)
        else:
            shutil.copytree(packages/'etc/nginx','/etc/nginx',dirs_exist_ok=True,symlinks=True)
            modules=Path('/etc/nginx/modules-enabled');modules.mkdir(exist_ok=True)
            for existing_mod in list(modules.glob('*stream*.conf')):
                existing_mod.unlink(missing_ok=True)
            (modules/'50-rehearsal-stream.conf').write_text(f"load_module {packages/'usr/lib/nginx/modules/ngx_stream_module.so'};\n")
            for name in ('body','proxy','fastcgi','uwsgi','scgi'):
                Path('/var/lib/nginx',name).mkdir(parents=True,exist_ok=True)
            Path('/var/log/nginx').mkdir(parents=True,exist_ok=True)
        for username in ('vps-web','vps-xray'):
            try: pwd.getpwnam(username)
            except KeyError: run('useradd','--system','-M','-U','--shell','/usr/sbin/nologin',username)
        shutil.copytree(work/'source','/opt/vps-control')
        # SSH configuration and management keys belong to the target; do not restore the source's.
        files=['etc/vps-control/state.json','etc/vps-control/xray.json','etc/vps-control/listener.json',
               'etc/vps-control/usage.json','var/lib/vps-web/admin.json',*OPTIONAL_WEB_DATA_FILES,
               'etc/nginx/nginx.conf',
               'etc/systemd/system/vps-web.service','etc/systemd/system/vps-xray.service',
               'etc/systemd/system/nginx.service.d/50-vps-recovery.conf',
               'usr/local/sbin/vps-control-helper','etc/sudoers.d/vps-control-web',
               BBR_SYSCTL, *HARDENING_FILES]
        bbr_sysctl_present = (saved / BBR_SYSCTL).is_file()
        if install_tuning:
            files.append(ROUTE_UNIT)
        saved_conf_d = saved / 'etc/nginx/conf.d'
        if saved_conf_d.is_dir():
            for cand_conf in sorted(saved_conf_d.glob('*.conf')):
                if not cand_conf.is_file() or cand_conf.is_symlink():
                    continue
                rel_conf = str(cand_conf.relative_to(saved))
                if cand_conf.name.startswith('apps-'):
                    files.append(rel_conf)
                    extra_app_confs.append(rel_conf)
                elif cand_conf.name not in ('vault.conf', 'vault-acme.conf'):
                    files.append(rel_conf)
                    restored_site_confs.append(rel_conf)
        saved_stream_d = saved / 'etc/nginx/streams-enabled'
        if saved_stream_d.is_dir():
            for st_conf in sorted(saved_stream_d.glob('*.conf')):
                if st_conf.is_file() and not st_conf.is_symlink():
                    rel_st = str(st_conf.relative_to(saved))
                    files.append(rel_st)
                    restored_stream_confs.append(rel_st)
        files += [str(p.relative_to(saved)) for p in (saved/'etc/letsencrypt').rglob('*') if p.is_file()]
        for name in files:
            source=saved/name
            if source.is_file():
                destination=Path('/')/name;destination.parent.mkdir(parents=True,exist_ok=True)
                if destination.is_symlink():
                    destination.unlink()
                shutil.copy2(source,destination)
        live_root = Path('/etc/letsencrypt/live')
        live_dirs = [live_root / DOMAIN]
        if live_root.is_dir():
            for cand in sorted(live_root.iterdir()):
                if cand.is_dir() and not cand.is_symlink() and cand not in live_dirs:
                    live_dirs.append(cand)
        for live in live_dirs:
            archive = Path('/etc/letsencrypt/archive') / live.name
            if not live.is_dir() or not archive.is_dir():
                if live.name == DOMAIN:
                    raise ValueError('证书归档与 live 文件不一致')
                continue
            for name in ('cert','chain','fullchain','privkey'):
                path=live/(name+'.pem')
                if not path.is_file():
                    if live.name == DOMAIN:
                        raise ValueError('证书归档与 live 文件不一致')
                    continue
                candidates = sorted(
                    archive.glob(name + '[0-9]*.pem'),
                    key=lambda p: (int(m.group(1)) if (m := re.search(r'(\d+)\.pem$', p.name)) else -1, p.name),
                )
                matches = [p for p in candidates if p.read_bytes() == path.read_bytes()]
                if not matches: raise ValueError('证书归档与 live 文件不一致')
                path.unlink();path.symlink_to(os.path.relpath(matches[-1],live))
        Path('/etc/nginx/sites-enabled/default').unlink(missing_ok=True)
        Path('/var/www/vps-acme/.well-known/acme-challenge').mkdir(parents=True,exist_ok=True)
        shutil.copy2(work/'xray','/usr/local/bin/xray');Path('/usr/local/bin/xray').chmod(0o755)
        web=Path('/var/lib/vps-web');web.mkdir(exist_ok=True)
        # Keep an independent panel inventory, using this host's own identity and SSH endpoint.
        local_record = dict(target, identity='', local=True)
        (web/'hosts.json').write_text(json.dumps({'hosts':[local_record]}))
        remap_restored_panel_prefs(saved, web, local_record.get('id'))
        (web/'subscription-routes.json').unlink(missing_ok=True)
        (web/'subscription-host.json').unlink(missing_ok=True)
        for path in web.rglob('*'):
            os.chown(path,pwd.getpwnam('vps-web').pw_uid,pwd.getpwnam('vps-web').pw_gid)
            path.chmod(0o700 if path.is_dir() else 0o600)
        os.chown(web,pwd.getpwnam('vps-web').pw_uid,pwd.getpwnam('vps-web').pw_gid);web.chmod(0o700)
        state=json.loads(Path('/etc/vps-control/state.json').read_text())
        binary=web/'bin'/state['version'];binary.mkdir(parents=True,exist_ok=True)
        (binary/'xray').unlink(missing_ok=True)
        (binary/'xray').symlink_to('/usr/local/bin/xray')
        for path in (web/'bin',binary):
            os.chown(path,pwd.getpwnam('vps-web').pw_uid,pwd.getpwnam('vps-web').pw_gid);path.chmod(0o700)
        node=Path('/etc/vps-control');node.chmod(0o755)
        (node/'state.json').chmod(0o600)
        os.chown(node/'xray.json',0,pwd.getpwnam('vps-xray').pw_gid);(node/'xray.json').chmod(0o640)
        Path('/usr/local/sbin/vps-control-helper').chmod(0o755)
        Path('/etc/sudoers.d/vps-control-web').chmod(0o440)
        run('visudo','-cf','/etc/sudoers.d/vps-control-web')
        nginx_bin = str(packages/'usr/sbin/nginx') if packages else 'nginx'
        ver_proc = subprocess.run([nginx_bin, '-v'], text=True, capture_output=True, timeout=10)
        ver_match = re.search(r'nginx/(\d+)\.(\d+)\.(\d+)', (ver_proc.stderr or ver_proc.stdout or ''))
        if ver_match and (int(ver_match.group(1)), int(ver_match.group(2)), int(ver_match.group(3))) < (1, 25, 1):
            for rel_c in (*restored_site_confs, *extra_app_confs, 'etc/nginx/conf.d/vault.conf'):
                cpath = Path('/') / rel_c
                if cpath.is_file() and not cpath.is_symlink():
                    raw_c = cpath.read_text(encoding='utf-8', errors='replace')
                    if re.search(r'^\s*http2\s+on\s*;', raw_c, re.M):
                        adapted_c = re.sub(r'^\s*http2\s+on\s*;\s*\r?\n?', '', raw_c, flags=re.M)
                        adapted_c = re.sub(r'(listen\s+127\.0\.0\.1:8443\s+ssl)\s*;', r'\1 http2;', adapted_c)
                        if adapted_c != raw_c:
                            cpath.write_text(adapted_c, encoding='utf-8')
        run(nginx_bin,'-t')
        run('runuser','-u','vps-xray','--','/usr/local/bin/xray','run','-test','-config','/etc/vps-control/xray.json')
        run('systemd-analyze','verify','/etc/systemd/system/vps-web.service','/etc/systemd/system/vps-xray.service')
        if tuning:
            run('systemd-analyze', 'verify', str(route_unit))
        if packages is not None:
            if bbr_sysctl_present and (Path('/') / BBR_SYSCTL).is_file():
                (Path('/') / BBR_SYSCTL).chmod(0o644)
            if has_infra:
                infra_staged = stage_infra_stack(work, Path('/'))
            hardening_staged = {
                'vault_conf': Path('/etc/nginx/conf.d/vault.conf').is_file(),
                'vault_acme_conf': Path('/etc/nginx/conf.d/vault-acme.conf').is_file(),
                'nftables_conf': Path('/etc/nftables.conf').is_file(),
                'gai_conf': Path('/etc/gai.conf').is_file(),
                'fail2ban_conf': Path('/etc/fail2ban/jail.local').is_file() or Path('/etc/fail2ban/jail.d/sshd.local').is_file(),
                'docker_daemon_json': Path('/etc/docker/daemon.json').is_file(),
            }
            return {'backup':str(backup),'isolated_configuration':True,'bbr_sysctl_staged':bbr_sysctl_present,'infra_staged':infra_staged,'hardening_staged':hardening_staged,'collapsed_routes':plan['collapsed_user_ids'],'external_host_ids':plan['external_host_ids']}
        if bbr_sysctl_present:
            bbr_sysctl_readback = apply_and_verify_bbr_sysctl(Path('/') / BBR_SYSCTL)
        if Path('/etc/gai.conf').is_file():
            Path('/etc/gai.conf').chmod(0o644)
            hardening_restored['gai_conf'] = True
        if has_infra:
            infra_staged = stage_infra_stack(work, Path('/'))
            if defer_infra:
                prepare_deferred_infra_stack(Path('/'))
            else:
                infra_started = start_infra_stack(Path('/'), enable_backup_timer=False, state=infra_state)
        if Path('/etc/nftables.conf').is_file() and inv_services.get('nftables') == 'active':
            Path('/etc/nftables.conf').chmod(0o644)
            run('nft', '-c', '-f', '/etc/nftables.conf', timeout=15)
            run('systemctl', 'enable', '--now', 'nftables', timeout=20)
            run('systemctl', 'is-active', 'nftables', timeout=10)
            hardening_restored['nftables'] = True
        if (Path('/etc/fail2ban/jail.local').is_file() or Path('/etc/fail2ban/jail.d/sshd.local').is_file()) and inv_services.get('fail2ban') == 'active':
            run('systemctl', 'enable', '--now', 'fail2ban', timeout=20)
            run('systemctl', 'is-active', 'fail2ban', timeout=10)
            hardening_restored['fail2ban'] = True
        if inv_services.get('unattended-upgrades') == 'active':
            run('systemctl', 'enable', '--now', 'unattended-upgrades', timeout=20)
            hardening_restored['unattended_upgrades'] = True
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now','vps-xray','vps-web','nginx')
        # Renewal remains on the source until DNS is explicitly switched.
        run('systemctl','disable','--now','certbot.timer')
        vault_https_port = int(infra_state.get('vault_https_port') or 443)
        restored_app_domains = []
        if infra_started:
            for rel_app in extra_app_confs:
                app_file = Path('/') / rel_app
                if app_file.is_file():
                    am = re.search(r'\bserver_name\s+([^;]+);', app_file.read_text(encoding='utf-8', errors='replace'))
                    if am:
                        for tok in am.group(1).split():
                            cand = tok.strip().lower().rstrip('.')
                            if '.' in cand and cand not in restored_app_domains:
                                restored_app_domains.append(cand)
                                break
        local_https_ready(
            vault_domain=vault_domain if infra_started else None,
            vault_port=vault_https_port,
            app_domains=restored_app_domains if infra_started else None,
        )
        if install_tuning:
            tuning_started = True
            run('systemctl', 'enable', '--now', 'vps-route-tuning.service')
            run('systemctl', 'is-enabled', 'vps-route-tuning.service')
            run('systemctl', 'is-active', 'vps-route-tuning.service')
        if tuning or bbr_sysctl_present:
            route_readback = readback_route_tuning()
    except Exception:
        if packages is None:
            subprocess.run(['systemctl','disable','--now','vps-web','vps-xray','nginx'],capture_output=True,check=False)
            if (infra_started or infra_state.get('compose_attempted')) and Path('/opt/infra/docker-compose.yml').is_file():
                ccmd = infra_state.get('compose_cmd') or ['docker', 'compose']
                try:
                    subprocess.run([*ccmd, '-f', '/opt/infra/docker-compose.yml', 'down', '--remove-orphans'], capture_output=True, check=False, timeout=60)
                except Exception:
                    pass
                try:
                    subprocess.run(['systemctl', 'disable', '--now', 'infra-backup.timer'], capture_output=True, check=False, timeout=20)
                except Exception:
                    pass
            if infra_staged and Path('/opt/infra').exists():
                shutil.rmtree('/opt/infra', ignore_errors=True)
            if hardening_restored.get('fail2ban'):
                subprocess.run(['systemctl', 'disable', '--now', 'fail2ban'], capture_output=True, check=False)
            if hardening_restored.get('nftables'):
                subprocess.run(['systemctl', 'disable', '--now', 'nftables'], capture_output=True, check=False)
            for rel in (*HARDENING_FILES, *extra_app_confs):
                target_file = Path('/') / rel
                saved_bak = backup / rel
                if saved_bak.is_file():
                    shutil.copy2(saved_bak, target_file)
                elif target_file.is_file():
                    target_file.unlink(missing_ok=True)
            if install_tuning and route_unit.is_file():
                subprocess.run(['systemctl', 'disable', '--now', 'vps-route-tuning.service'], capture_output=True)
                route_unit.unlink()
                subprocess.run(['systemctl', 'daemon-reload'], capture_output=True)
            bbr_target = Path('/') / BBR_SYSCTL
            if bbr_sysctl_present:
                if (backup / BBR_SYSCTL).is_file():
                    shutil.copy2(backup / BBR_SYSCTL, bbr_target)
                elif bbr_target.is_file():
                    bbr_target.unlink()
            if node_only_upgrade:
                try:
                    shutil.rmtree('/opt/vps-control',ignore_errors=True)
                    shutil.rmtree('/var/lib/vps-web',ignore_errors=True)
                    for extra in (*('/' + r for r in restored_site_confs), *('/' + r for r in restored_stream_confs), '/etc/nginx/conf.d/vps-site.conf', '/etc/nginx/streams-enabled/vps-stream.conf', '/etc/systemd/system/vps-web.service'):
                        Path(extra).unlink(missing_ok=True)
                    if not (backup / 'etc/vps-control/listener.json').exists():
                        Path('/etc/vps-control/listener.json').unlink(missing_ok=True)
                    if (backup / 'etc/vps-control').exists():
                        shutil.copytree(backup / 'etc/vps-control', '/etc/vps-control', dirs_exist_ok=True)
                    if (backup / 'etc/systemd/system/vps-xray.service').exists():
                        shutil.copy2(backup / 'etc/systemd/system/vps-xray.service', '/etc/systemd/system/vps-xray.service')
                    if (backup / 'usr/local/bin/xray').exists():
                        shutil.copy2(backup / 'usr/local/bin/xray', '/usr/local/bin/xray')
                    run('systemctl', 'daemon-reload')
                    run('systemctl', 'enable', '--now', 'vps-xray')
                except Exception:
                    pass
        if tuning_started:
            print('路由调优启动失败，请核对目标机路由与队列参数，停用服务不会还原已应用的内核设置。', file=sys.stderr)
        print(json.dumps({'failed':True,'backup':str(backup),'state':'failed_restore_requires_review'}),flush=True)
        raise
    marker={'target':target,'backup':str(backup),'state':'awaiting_verification','renewal':'enable after confirmed DNS cutover','collapsed_routes':plan['collapsed_user_ids'],'external_host_ids':plan['external_host_ids']}
    if bbr_sysctl_readback is not None:
        marker['bbr_sysctl'] = bbr_sysctl_readback
    if route_readback is not None:
        marker['network_readback'] = route_readback
    if has_infra:
        mode_final = infra_state.get('mode') or detect_infra_mode(Path('/opt/infra/docker-compose.yml')).get('mode') or 'nginx'
        marker['infra'] = {
            'present': True,
            'mode': mode_final,
            'vault_domain': vault_domain,
            'vault_https_port': int(infra_state.get('vault_https_port') or (18443 if mode_final == 'caddy' else 443)),
            'started': bool(infra_started),
            'deferred': bool(defer_infra),
            'backup_timer_enabled': False,
        }
    if infra_started:
        marker['infra_restored'] = True
    if hardening_restored:
        marker['hardening_restored'] = hardening_restored
    Path('/etc/vps-control/staged-website.json').write_text(json.dumps(marker))
    print(json.dumps(marker),flush=True)


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    defer_infra = DEFER_INFRA_START or ('--defer-infra-start' in args)
    node_only = is_node_only_upgrade()
    check_empty(allow_node_upgrade=node_only, check_ports=not node_only)
    with tempfile.TemporaryDirectory(prefix='vps-stage-',dir='/dev/shm') as directory:
        work=Path(directory)
        with tarfile.open(fileobj=sys.stdin.buffer,mode='r|*') as tf:
            tf.extractall(work,filter='data')
        restore(work,json.loads((work/'target.json').read_text()), defer_infra_start=defer_infra)


if __name__=='__main__': main()
