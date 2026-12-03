#!/usr/bin/env python3
"""Build a CardputerZero Store-compliant Debian package (.deb) for NetBridge."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

PKG_NAME = 'netbridge'
DEFAULT_VERSION = '0.1.0-2'
DEFAULT_MAINTAINER = 'AdversaryICU <adversaryicu@users.noreply.github.com>'
DEPENDS = (
    'python3, python3-h11, python3-cryptography, python3-pil, python3-venv, '
    'network-manager, nftables, dnsmasq-base | dnsmasq, iw, iproute2, sudo'
)

DANGEROUS_SCRIPT_RE = re.compile(
    r'rm[ \t]+(-[a-zA-Z]+[ \t]+)*(/([ \t]|$)|/(bin|etc|usr|var|home|boot|lib))'
    r'|(curl|wget)[^|]*\|[ \t]*(ba)?sh'
    r'|mkfs'
    r'|/etc/(passwd|shadow|sudoers)'
    r'|dd[ \t][^|]*of=/dev/'
)

CONTROL_TEMPLATE = """Package: {pkg}
Version: {version}
Section: net
Priority: optional
Architecture: arm64
Maintainer: {maintainer}
Depends: {depends}
Description: Portable Wi-Fi network tap and traffic inspector for Cardputer Zero
 On-demand Wi-Fi access point, persistent device CA onboarding, authenticated
 browser administration, and transparent traffic inspection for Cardputer Zero.
"""

POSTINST = """#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    /usr/bin/python3 /usr/lib/netbridge/netbridge-network.py install --package-install
    /usr/bin/python3 /usr/lib/netbridge/netbridge-portal.py install --package-install
    systemctl daemon-reload || true
fi
exit 0
"""

PRERM = """#!/bin/sh
set -e
case "$1" in
    remove|upgrade|deconfigure)
        systemctl stop netbridge-session.service netbridge-proxy.service netbridge-portal.service netbridge-controller.service 2>/dev/null || true
        if [ "$1" = "remove" ] && [ -x /usr/lib/netbridge/netbridge-network.py ]; then
            /usr/bin/python3 /usr/lib/netbridge/netbridge-network.py rollback 2>/dev/null || true
        fi
        ;;
esac
exit 0
"""

POSTRM = """#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
    /usr/bin/python3 - <<'PY'
import json
import pathlib
import shutil
import subprocess

state_file = pathlib.Path('/var/lib/netbridge/phase1.json')
if state_file.is_file():
    try:
        nm_uuid = json.loads(state_file.read_text()).get('uuid')
        if nm_uuid:
            subprocess.run(['nmcli', 'connection', 'delete', 'uuid', nm_uuid], check=False)
    except Exception:
        pass
subprocess.run(['nft', 'delete', 'table', 'inet', 'netbridge'], check=False)
for path in (
    '/etc/NetworkManager/system-connections/netbridge-ap.nmconnection',
    '/run/netbridge-session-state.json',
):
    pathlib.Path(path).unlink(missing_ok=True)
for directory in ('/etc/netbridge', '/var/lib/netbridge', '/run/netbridge', '/usr/lib/netbridge/mitm-venv'):
    shutil.rmtree(directory, ignore_errors=True)
for account in ('netbridge-portal', 'netbridge-proxy'):
    subprocess.run(['userdel', account], check=False)
PY
    systemctl daemon-reload 2>/dev/null || true
fi
exit 0
"""


def _write_lf(path: Path, content: str, mode: int = 0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode('utf-8'))
    path.chmod(mode)


def _copy_file(src: Path, dst: Path, mode: int = 0o644):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(mode)


def _service_runs_as_root(text: str) -> bool:
    in_service = False
    user = None
    dyn = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in '#;':
            continue
        if line.startswith('[') and line.endswith(']'):
            in_service = line.lower() == '[service]'
            continue
        if not in_service or '=' not in line:
            continue
        k, _, v = line.partition('=')
        k, v = k.strip().lower(), v.strip()
        if k == 'user':
            user = v
        elif k == 'dynamicuser':
            dyn = v.lower() in ('1', 'yes', 'true', 'on')
    if dyn:
        return False
    if not user:
        return True
    return user in ('root', '0')


def validate_staging(stage: Path, pkg: str = PKG_NAME):
    """Validate staged package tree against CardputerZero Store CI rules."""
    errors = []
    has_desktop = False
    for path in sorted(stage.rglob('*')):
        if path.is_dir():
            continue
        rel = path.relative_to(stage).as_posix()
        if rel.startswith('DEBIAN/'):
            name = rel.split('/', 1)[1]
            if name in ('preinst', 'postinst', 'prerm', 'postrm'):
                txt = path.read_text(encoding='utf-8')
                if DANGEROUS_SCRIPT_RE.search(txt):
                    errors.append(f'Maintainer script {name} matches Store dangerous-pattern regex')
            continue

        if rel.startswith('usr/local/'):
            errors.append(f'{rel}: /usr/local is forbidden by Store policy')
        elif rel.startswith(('bin/', 'sbin/', 'lib/', 'lib32/', 'lib64/', 'libx32/')):
            errors.append(f'{rel}: usr-merge alias root is forbidden')
        elif rel.startswith('usr/share/APPLaunch/'):
            if rel.startswith('usr/share/APPLaunch/applications/') and rel.endswith('.desktop'):
                has_desktop = True
        elif rel.startswith('usr/lib/systemd/system/'):
            unit = rel[len('usr/lib/systemd/system/'):]
            if '/' in unit or not unit.startswith(pkg):
                errors.append(f'{rel}: invalid systemd unit name')
            elif unit.endswith('.service') and _service_runs_as_root(path.read_text(encoding='utf-8')):
                errors.append(f'{rel}: systemd service runs as root')
        elif rel.startswith('usr/lib/'):
            rest = rel[len('usr/lib/'):]
            if '/' not in rest or not rest.split('/', 1)[0].startswith(pkg):
                errors.append(f'{rel}: must live under usr/lib/{pkg}/')
        else:
            errors.append(f'{rel}: unexpected install path')

    if not has_desktop:
        errors.append('Missing usr/share/APPLaunch/applications/*.desktop')
    if errors:
        raise RuntimeError('Store policy check failed:\n- ' + '\n- '.join(errors))


def stage_package(source: Path, stage: Path, version: str, maintainer: str,
                  lease_bin: Path | None = None, cc: str = 'cc'):
    """Stage all files for the NetBridge .deb package."""
    lib_dir = stage / 'usr/lib/netbridge'
    exec_scripts = (
        'netbridge-app.py',
        'netbridge-screen.py',
        'netbridge-session.py',
        'netbridge-network.py',
        'netbridge-portal.py',
        'netbridge-manage.py',
    )
    for name in exec_scripts:
        _copy_file(source / 'scripts' / name, lib_dir / name, 0o755)

    if lease_bin is None:
        built_lease = stage / 'netbridge-lease.tmp'
        subprocess.run(
            [cc, '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(built_lease),
             str(source / 'scripts/netbridge-lease.c')],
            check=True,
            timeout=120,
        )
        _copy_file(built_lease, lib_dir / 'netbridge-lease', 0o755)
        built_lease.unlink(missing_ok=True)
    else:
        _copy_file(lease_bin, lib_dir / 'netbridge-lease', 0o755)

    _copy_file(source / 'assets/adversaryicu-logo.png', lib_dir / 'adversaryicu-logo.png', 0o644)
    _copy_file(source / 'config/phase1.toml', lib_dir / 'config/phase1.toml', 0o644)

    portal_dst = lib_dir / 'portal'
    shutil.copytree(source / 'portal', portal_dst, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    for item in portal_dst.rglob('*'):
        item.chmod(0o755 if item.is_dir() else 0o644)

    sysd_dst = stage / 'usr/lib/systemd/system'
    for unit in ('netbridge-portal.service', 'netbridge-proxy.service'):
        _copy_file(source / 'systemd' / unit, sysd_dst / unit, 0o644)

    _copy_file(source / 'netbridge.desktop', stage / 'usr/share/APPLaunch/applications/netbridge.desktop', 0o644)
    _copy_file(source / 'assets/netbridge-icon.png', stage / 'usr/share/APPLaunch/share/images/netbridge-icon.png', 0o644)

    debian_dir = stage / 'DEBIAN'
    _write_lf(debian_dir / 'control', CONTROL_TEMPLATE.format(
        pkg=PKG_NAME,
        version=version,
        maintainer=maintainer,
        depends=DEPENDS,
    ), 0o644)
    _write_lf(debian_dir / 'postinst', POSTINST, 0o755)
    _write_lf(debian_dir / 'prerm', PRERM, 0o755)
    _write_lf(debian_dir / 'postrm', POSTRM, 0o755)

    validate_staging(stage)


def build_deb(source: Path, output: Path, version: str = DEFAULT_VERSION,
              maintainer: str = DEFAULT_MAINTAINER, lease_bin: Path | None = None, cc: str = 'cc') -> Path:
    """Build netbridge_<version>_arm64.deb in output directory (or exact .deb path)."""
    out_path = output / f'{PKG_NAME}_{version}_arm64.deb' if output.is_dir() else output
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        stage = Path(td) / 'pkg'
        stage.mkdir()
        stage_package(source, stage, version=version, maintainer=maintainer, lease_bin=lease_bin, cc=cc)
        subprocess.run(['dpkg-deb', '--build', '--root-owner-group', str(stage), str(out_path)],
                       check=True, timeout=120)
    return out_path


def main():
    source = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', default=DEFAULT_VERSION, help=f'Debian package version (default: {DEFAULT_VERSION})')
    parser.add_argument('--maintainer', default=DEFAULT_MAINTAINER, help='Debian Maintainer field')
    parser.add_argument('--output', type=Path, default=source, help='Output directory or .deb file path')
    parser.add_argument('--lease-bin', type=Path, help='Optional pre-compiled netbridge-lease binary')
    parser.add_argument('--cc', default='cc', help='C compiler for netbridge-lease (e.g. aarch64-linux-gnu-gcc)')
    args = parser.parse_args()
    deb = build_deb(source, args.output, version=args.version, maintainer=args.maintainer,
                    lease_bin=args.lease_bin, cc=args.cc)
    print(f'Built {deb}')


if __name__ == '__main__':
    main()
