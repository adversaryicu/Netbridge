#!/usr/bin/env python3
"""Install, pair, inspect or disable the local portal without changing routing."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
try:
    import pwd
except ImportError:
    pwd = None
import re
import secrets
import shutil
import subprocess
import sys
import time
import tomllib

def _default_source():
    here = Path(__file__).resolve().parent
    if (here / 'portal').is_dir():
        return here
    return here.parent


SOURCE = _default_source()
INSTALL = Path('/usr/lib/netbridge/portal')
VENV = Path('/usr/lib/netbridge/mitm-venv')
BASE = Path('/var/lib/netbridge')
PROXY_CA = Path('/etc/netbridge/proxy-ca')
MITMPROXY_VERSION = '12.3.1'


def run(*args, timeout=90, check=True):
    subprocess.run(args, check=check, timeout=timeout)


def ensure_service_account(username):
    try:
        account = pwd.getpwnam(username)
    except KeyError:
        run('useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', username)
        account = pwd.getpwnam(username)
    if account.pw_shell != '/usr/sbin/nologin':
        raise SystemExit(f'Existing {username} account is not a dedicated service account')
    return account


def ensure_mitm_venv():
    mitmdump = VENV / 'bin/mitmdump'
    if not mitmdump.exists():
        run('/usr/bin/python3', '-m', 'venv', str(VENV), timeout=180)
        run(str(VENV / 'bin/pip'), 'install', '--only-binary=:all:', f'mitmproxy=={MITMPROXY_VERSION}', timeout=600)
    for root, dirs, files in os.walk(VENV):
        os.chmod(root, 0o755)
        for name in dirs:
            os.chmod(Path(root) / name, 0o755)
        for name in files:
            target = Path(root) / name
            if not target.is_symlink():
                mode = target.stat().st_mode
                os.chmod(target, 0o755 if (mode & 0o111) else 0o644)


def module():
    sys.path.insert(0, str(INSTALL if INSTALL.exists() else SOURCE / 'portal'))
    import pki
    return pki


PAIRING_WORDS = (
    'amber', 'anchor', 'arbor', 'atlas', 'badge', 'basalt', 'beacon', 'birch',
    'bridge', 'brook', 'canyon', 'cedar', 'cipher', 'cobalt', 'comet', 'copper',
    'coral', 'crest', 'crown', 'delta', 'drift', 'ember', 'falcon', 'field',
    'flint', 'forest', 'forge', 'frost', 'gale', 'granite', 'harbor', 'haven',
    'hazel', 'horizon', 'iron', 'jasper', 'juniper', 'kestrel', 'lantern', 'larch',
    'linen', 'maple', 'meadow', 'mesa', 'moss', 'oak', 'onyx', 'orchard',
    'otter', 'peak', 'pebble', 'pine', 'quartz', 'raven', 'ridge', 'river',
    'rowan', 'signal', 'slate', 'spruce', 'stone', 'summit', 'timber', 'willow',
)


def generate_pairing_code():
    word = secrets.choice(PAIRING_WORDS)
    num = secrets.randbelow(9000) + 1000
    return f'{word}-{num}'


def normalize_pairing_code(value):
    return re.sub(r'[\s-]+', '', str(value or '').strip().lower())


def pairing():
    if (BASE / 'admin.json').exists():
        raise SystemExit('Administrator already configured. Pairing cannot replace an existing account.')
    code = generate_pairing_code()
    digest = hashlib.sha256(normalize_pairing_code(code).encode()).hexdigest()
    module().write(BASE / 'pairing.json', json.dumps({'hash': digest, 'expires': time.time() + 900}))
    print('One-time pairing code (expires in 15 minutes): ' + code)


def install(package_install=False):
    import h11
    import cryptography
    config = tomllib.loads(Path('/etc/netbridge/phase1.toml').read_text())
    gateway = str(ipaddress.ip_interface(config['lan']['cidr']).ip)
    account = ensure_service_account('netbridge-portal')
    proxy_account = ensure_service_account('netbridge-proxy')
    ensure_mitm_venv()
    if not package_install:
        INSTALL.mkdir(parents=True, exist_ok=True)
        shutil.copytree(SOURCE / 'portal', INSTALL, dirs_exist_ok=True, ignore=shutil.ignore_patterns('__pycache__'))
        for path in INSTALL.rglob('*'):
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
    pki = module()
    pki.refresh(BASE / 'ca', BASE / 'portal-public', Path('/etc/netbridge/portal-tls'), gateway, account.pw_gid,
                proxy_dir=PROXY_CA, proxy_gid=proxy_account.pw_gid)
    dhparam = subprocess.check_output([
        str(VENV / 'bin/python3'), '-c',
        'from mitmproxy.certs import DEFAULT_DHPARAM; import sys; sys.stdout.buffer.write(DEFAULT_DHPARAM)',
    ], timeout=30)
    dhparam_path = PROXY_CA / 'mitmproxy-dhparam.pem'
    pki.write(dhparam_path, dhparam, 0o640)
    os.chown(dhparam_path, 0, proxy_account.pw_gid)
    pki.write('/etc/netbridge/portal.json', json.dumps({'gateway': gateway}), 0o644)
    if not package_install:
        for filename in ('netbridge-portal.service', 'netbridge-proxy.service'):
            pki.write(Path('/usr/lib/systemd/system') / filename, (SOURCE / 'systemd' / filename).read_bytes(), 0o644)
        pki.write('/usr/lib/netbridge/netbridge-portal.py', Path(__file__).read_bytes(), 0o755)
    run('systemctl', 'daemon-reload')
    print('Portal and proxy installed without boot startup. Open NetBridge to start it. CA identity retained.')
    print('Onboarding: http://' + gateway + '/  Administration: https://' + gateway + '/admin')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['install', 'pairing-code', 'fingerprint', 'disable', 'renew'])
    parser.add_argument('--package-install', action='store_true', help='Install during .deb package configuration (skip copying packaged files)')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo')
    if args.action == 'install':
        install(package_install=args.package_install)
    elif args.action == 'pairing-code':
        pairing()
    elif args.action == 'fingerprint':
        print((BASE / 'portal-public/ca.json').read_text())
    elif args.action == 'renew':
        gateway = json.loads(Path('/etc/netbridge/portal.json').read_text())['gateway']
        account = pwd.getpwnam('netbridge-portal')
        try:
            proxy_gid = pwd.getpwnam('netbridge-proxy').pw_gid
            proxy_dir = PROXY_CA
        except KeyError:
            proxy_gid = None
            proxy_dir = None
        if module().refresh(BASE / 'ca', BASE / 'portal-public', Path('/etc/netbridge/portal-tls'), gateway,
                            account.pw_gid, proxy_dir=proxy_dir, proxy_gid=proxy_gid):
            if subprocess.run(['systemctl', 'is-active', '--quiet', 'netbridge-portal'], check=False).returncode == 0:
                run('systemctl', 'restart', 'netbridge-portal')
            print('Renewed portal leaf certificate; CA identity unchanged.')
    else:
        run('systemctl', 'disable', '--now', 'netbridge-certificate-renew.timer', check=False)
        run('systemctl', 'disable', '--now', 'netbridge-proxy', 'netbridge-portal', 'netbridge-controller', check=False)
        print('Portal, proxy and controller stopped. CA/admin data retained; Internet sharing is unchanged.')


if __name__ == '__main__':
    main()
