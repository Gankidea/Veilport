"""Verify a staged site by IP while preserving HTTPS SNI and the original credentials."""
import base64
import http.client
import ipaddress
import json
import socket
import ssl
import time
import urllib.parse


def _shadowrocket_address(host, family, node, domain):
    managed = ('node.' if family == 4 else 'v6.') + domain
    if host.lower() != managed.lower():
        return None
    try:
        address = ipaddress.ip_address(node.get(f'public_ipv{family}'))
    except ValueError:
        return None
    if (address.version == family and address.is_global and not address.is_multicast
            and (family == 4 or not (address.ipv4_mapped or address.scope_id))):
        return str(address)
    return None


def check_subscription(body, fmt, user_id, endpoint, *, node=None, domain='example.com'):
    node = node or {}
    hosts = [endpoint]
    if node.get('ipv6_endpoint'):
        hosts.append(node['ipv6_endpoint'])
    if fmt in ('mihomo', 'singbox'):
        key = 'proxies' if fmt == 'mihomo' else 'outbounds'
        profiles = json.loads(body)[key]
        if fmt == 'singbox':
            profiles = [p for p in profiles if p.get('type') not in ('direct', 'selector', 'urltest')]
        if len(profiles) != len(hosts):
            return False
        for item, host in zip(profiles, hosts):
            if item.get('type') != 'vless' or item.get('uuid') != user_id or item.get('server') != host:
                return False
            if fmt == 'mihomo':
                port, sni = item.get('port'), item.get('servername')
                reality = item.get('reality-opts', {})
                public_key, short_id = reality.get('public-key'), reality.get('short-id')
            else:
                port, sni = item.get('server_port'), item.get('tls', {}).get('server_name')
                reality = item.get('tls', {}).get('reality', {})
                public_key, short_id = reality.get('public_key'), reality.get('short_id')
            if any(k in node and node[k] != value for k, value in (
                    ('port', port), ('sni', sni), ('public_key', public_key), ('short_id', short_id))):
                return False
        return True
    if fmt == 'shadowrocket':
        body = base64.b64decode(body.strip(), validate=True)
    lines = body.decode().splitlines()
    if len(lines) != len(hosts):
        return False
    for line, host, family in zip(lines, hosts, (4, 6)):
        uri = urllib.parse.urlsplit(line)
        if uri.scheme != 'vless' or uri.path or not uri.port or uri.port != node.get('port', uri.port):
            return False
        addresses = [host]
        if fmt == 'shadowrocket':
            direct = _shadowrocket_address(host, family, node, domain)
            if direct:
                addresses.append(direct)
        authorities = [f'[{addr}]' if ':' in addr else addr for addr in addresses]
        if uri.netloc not in [f'{user_id}@{addr}:{uri.port}' for addr in authorities]:
            return False
        params = urllib.parse.parse_qs(uri.query, keep_blank_values=True)
        for key, param in (('sni', 'sni'), ('public_key', 'pbk'), ('short_id', 'sid')):
            if key in node and params.get(param) != [node[key]]:
                return False
    return True


def verify_vault_alive(address, vault_domain='vault.example.com'):
    last_error = None
    for attempt in range(3):
        connection = http.client.HTTPSConnection(vault_domain, timeout=15)
        connection._create_connection = lambda _address, *args: socket.create_connection((address, 443), *args)
        try:
            connection.request('GET', '/alive', headers={'Host': vault_domain, 'Accept': 'application/json'})
            response = connection.getresponse()
            body = response.read(4096)
            if response.status != 200:
                raise RuntimeError(f'密码库 /alive 校验失败: HTTP {response.status}')
            json.loads(body.decode('utf-8'))
            return True
        except (TimeoutError, OSError, ssl.SSLError, http.client.HTTPException, ValueError, RuntimeError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(attempt + 1)
        finally:
            connection.close()
    raise RuntimeError(f'密码库 HTTPS /alive 验收失败（{vault_domain}）: {last_error}')


def _app_health_spec(app_domain):
    low = str(app_domain or '').lower()
    if low.startswith('notify.') or 'ntfy' in low:
        return '/v1/health', True
    if low.startswith('stats.') or 'goatcounter' in low:
        return '/status', False
    return '/', False


def verify_app_alive(address, app_domain, path=None):
    default_path, expect_healthy_json = _app_health_spec(app_domain)
    req_path = path or default_path
    last_error = None
    for attempt in range(3):
        connection = http.client.HTTPSConnection(app_domain, timeout=15)
        connection._create_connection = lambda _address, *args: socket.create_connection((address, 443), *args)
        try:
            connection.request('GET', req_path, headers={'Host': app_domain, 'Accept': '*/*'})
            response = connection.getresponse()
            body = response.read(4096)
            if expect_healthy_json:
                if response.status != 200:
                    raise RuntimeError(f'应用 {app_domain}{req_path} 校验失败: HTTP {response.status}')
                data = json.loads(body.decode('utf-8'))
                if not isinstance(data, dict) or data.get('healthy') is not True:
                    raise RuntimeError(f'应用 {app_domain}{req_path} 健康检查未返回 healthy=true')
                return True
            if req_path == '/status':
                if response.status != 200:
                    raise RuntimeError(f'应用 {app_domain}{req_path} 校验失败: HTTP {response.status}')
                return True
            if response.status not in (200, 302, 303):
                raise RuntimeError(f'应用 {app_domain}{req_path} 校验失败: HTTP {response.status}')
            return True
        except (TimeoutError, OSError, ssl.SSLError, http.client.HTTPException, ValueError, RuntimeError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(attempt + 1)
        finally:
            connection.close()
    raise RuntimeError(f'应用 HTTPS 验收失败（{app_domain}{req_path}）: {last_error}')


def verify_site(address, state, password, domain='example.com', *, subscriptions=None, all_formats=False, vault_domain=None, app_domains=None):
    def request(path, method='GET', body=None, headers=None):
        last_error = None
        for attempt in range(3):
            connection = http.client.HTTPSConnection(domain, timeout=20)
            connection._create_connection = lambda _address, *args: socket.create_connection((address, 443), *args)
            try:
                connection.request(method, path, None if body is None else json.dumps(body), headers or {})
                response = connection.getresponse()
                return response.status, response.read(), dict(response.getheaders())
            except (TimeoutError, OSError, ssl.SSLError, http.client.HTTPException) as exc:
                last_error = exc
                if attempt < 2:
                    time.sleep(attempt + 1)
            finally:
                connection.close()
        raise last_error
    for path in ('/','/panel/login'):
        if request(path)[0]!=200:
            raise RuntimeError('主页或登录页 HTTPS 验证失败')
    auth={'Origin':'https://'+domain,'Content-Type':'application/json'}
    status,body,headers=request('/panel/api/login','POST',{'username':'admin','password':password},auth)
    if status!=200:
        raise RuntimeError('原管理员登录失败，请使用本机现行管理密码文件')
    auth.update({'Cookie':headers['Set-Cookie'].split(';',1)[0],
                 'X-CSRF-Token':json.loads(body)['data']['csrf']})
    try:
        code,body,_=request('/panel/',headers=auth)
        if code!=200 or b'data-enroll-step' not in body:
            raise RuntimeError('登录后未收到引导式接入主机页')
        if b'id="host-form"' in body or b'guide-start-command' not in body:
            raise RuntimeError('公网主机页未正确显示本机接入指南')
        if request('/panel/api/parse-host','POST',{'raw':''},auth)[0] != 403:
            raise RuntimeError('公网仍开放首接资料解析')
        count=0
        if subscriptions is None:
            original = dict(state, public_ipv4=None, public_ipv6=None)
            subscriptions = [(user, original) for user in state['users']]
        formats = ('vless', 'shadowrocket', 'mihomo', 'singbox') if all_formats else ('vless',)
        for user, node in subscriptions:
            if user.get('enabled') and user.get('subscription_token'):
                for fmt in formats:
                    status,body,_=request('/sub/'+user['subscription_token']+'?format='+fmt)
                    try:
                        valid = status == 200 and check_subscription(
                            body, fmt, user['id'], node['endpoint'], node=node, domain=domain)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        valid = False
                    if not valid:
                        raise RuntimeError(f'原订阅凭据或节点地址不一致（{fmt}）')
                count+=1
        if not count:
            raise RuntimeError('没有可验收的原有效订阅')
        result = {'https':True,'original_admin':True,'merged_host_page':True,'subscriptions':count}
        if vault_domain:
            verify_vault_alive(address, vault_domain)
            result['vault_alive'] = True
            result['vault_domain'] = vault_domain
        if app_domains:
            verified_apps = []
            for app_dom in app_domains:
                verify_app_alive(address, app_dom)
                verified_apps.append(app_dom)
            result['apps_verified'] = verified_apps
        return result
    finally:
        request('/panel/api/logout','POST',{},auth)
