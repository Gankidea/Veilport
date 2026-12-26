"""First website deployment to an explicitly selected node; existing websites are refused."""
import argparse
import base64
import io
import json
import secrets
import subprocess
import sys
import tarfile
from pathlib import Path

PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT/'outputs/vps-control'))
import app
import release_manifest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',required=True)
    parser.add_argument('--validate-only',action='store_true')
    parser.add_argument('--domain',default=None,help='网站主域名（例如 example.com；留空时读取 site.json / VPS_CONTROL_ORIGIN）')
    parser.add_argument('--node-domain',default=None,help='节点子域名（默认 node.<domain>）')
    args=parser.parse_args()
    import runtime_env
    domain = (args.domain or runtime_env.site_domain(data_dir=app.DATA) or '').strip().lower().rstrip('.')
    if not domain:
        raise ValueError('必须通过 --domain 指定主域名（例如 --domain example.com），或先配置 site.json')
    domain = runtime_env.normalize_site_domain(domain)
    node_domain = runtime_env.normalize_site_domain(args.node_domain) if args.node_domain else f'node.{domain}'
    host=app.host_by_id(args.target)
    if not host.get('host_key_alias'):
        raise ValueError('目标须先完成独立指纹核对')
    credentials=app.DATA/('first-website-'+host['id']+'.txt')
    if credentials.exists():
        password=json.loads(credentials.read_text())['password']
    else:
        password=secrets.token_urlsafe(24)
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w:gz') as saved:
        for name in release_manifest.panel_runtime_files(app.BASE):
            saved.add(app.BASE/name,arcname=name)
    if not args.validate_only:
        app.remote.atomic(credentials,{'username':'admin','password':password,'url':'https://'+domain+'/panel/'})
        runtime_env.save_site_config(app.DATA, domain=domain, node_domain=node_domain)
    target={k:host[k] for k in ('id','name','host','port','user')}
    script='TARGET='+repr(target)+'\nARCHIVE='+repr(base64.b64encode(out.getvalue()).decode())+'\nPASSWORD='+repr(password)+'\nVALIDATE_ONLY='+repr(args.validate_only)+'\nDOMAIN='+repr(domain)+'\nNODE_DOMAIN='+repr(node_domain)+'\n'
    script+=(PROJECT/'outputs/vps-backup/bootstrap_service.py').read_text()
    result=subprocess.run(app.ssh_command(host)+['python3 -'],input=script,text=True,capture_output=True,timeout=1000)
    if result.returncode:
        raise RuntimeError('首次建站未完成：'+result.stdout[-800:]+' '+result.stderr[-1200:])
    print(json.dumps({'target':host['id'],'validated_only':args.validate_only,'credentials':str(credentials) if not args.validate_only else None,'result':result.stdout},ensure_ascii=False))


if __name__=='__main__':main()
