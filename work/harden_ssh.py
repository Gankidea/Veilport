"""Disable SSH password login only after a second pinned-key connection succeeds."""
import json
import select
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'outputs/vps-control'))
import app

REMOTE=r'''
import json,pathlib,select,shutil,subprocess,sys,tempfile
dropin_dir=pathlib.Path('/etc/ssh/sshd_config.d')
if dropin_dir.is_dir() and not dropin_dir.is_symlink():
    p=dropin_dir/'00-vps-control.conf'
    use_dropin=True
else:
    p=pathlib.Path('/etc/ssh/sshd_config')
    use_dropin=False
if p.is_symlink():raise ValueError('配置文件不能为符号链接')
backup_dir=pathlib.Path(tempfile.mkdtemp(prefix='vps-ssh-before-',dir='/root'))
backup=backup_dir/p.name
existed=p.exists()
if existed:
    shutil.copy2(p,backup)
original=p.read_bytes() if existed else b''
committed=False
hardening=b'PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
try:
    p.write_bytes(hardening if use_dropin else hardening+original)
    p.chmod(0o644)
    subprocess.run(['sshd','-t'],check=True)
    effective=subprocess.check_output(['sshd','-T']).decode().splitlines()
    assert 'passwordauthentication no' in effective and 'kbdinteractiveauthentication no' in effective
    assert any(x in effective for x in ('permitrootlogin prohibit-password','permitrootlogin without-password'))
    subprocess.run(['systemctl','reload','ssh'],check=True)
    print('READY '+str(backup),flush=True)
    ready,_,_=select.select([sys.stdin],[],[],60)
    if ready and sys.stdin.readline().strip()=='COMMIT':
        committed=True
        print(json.dumps({'committed':True,'path':str(p),'backup':str(backup)}),flush=True)
finally:
    if not committed:
        if existed:
            shutil.copy2(backup,p)
        else:
            p.unlink(missing_ok=True)
        subprocess.run(['sshd','-t'],check=True)
        subprocess.run(['systemctl','reload','ssh'],check=True)
        print(json.dumps({'rolled_back':True,'path':str(p),'backup':str(backup)}),flush=True)
'''


def harden(host):
    initial=subprocess.run(app.ssh_command(host)+['id -u'],check=True,capture_output=True,text=True,timeout=25)
    if initial.stdout.strip()!='0':raise RuntimeError('需要 root 管理钥匙')
    # Supply code as one remote command so stdin remains available for the commit handshake.
    import shlex
    process=subprocess.Popen(app.ssh_command(host)+['python3 -u -c '+shlex.quote(REMOTE)],
                             stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        ready,_,_=select.select([process.stdout],[],[],45)
        line=process.stdout.readline().strip() if ready else ''
        if not line.startswith('READY '):
            raise RuntimeError('sshd 配置未通过，保留回退：'+line)
        check=subprocess.run(app.ssh_command(host)+['id -u; sshd -T | head -n 120'],
                             capture_output=True,text=True,timeout=25)
        if check.returncode or not check.stdout.startswith('0\n') or 'passwordauthentication no' not in check.stdout:
            raise RuntimeError('收紧后新密钥连接未通过')
        process.stdin.write('COMMIT\n');process.stdin.flush()
        stdout,stderr=process.communicate(timeout=20)
        if process.returncode:raise RuntimeError(stderr[-500:])
        print(host['id'],stdout.strip(),flush=True)
    finally:
        if process.poll() is None:
            process.stdin.close()
            process.wait(timeout=70)


if __name__=='__main__':
    for host in app.load_hosts()['hosts']:harden(host)
