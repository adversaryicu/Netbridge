"""Tests for sudo password screen, keyboard decoding, and Store .deb packaging."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def _load(name, rel_path):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load('netbridge_app', 'scripts/netbridge-app.py')
screen = _load('netbridge_screen', 'scripts/netbridge-screen.py')
build_deb = _load('netbridge_build_deb', 'scripts/build-deb.py')
portal_cli = _load('netbridge_portal_cli', 'scripts/netbridge-portal.py')


class KeyDecodeTests(unittest.TestCase):
    def test_typing_modifiers_and_controls(self):
        shift = set()
        caps = False
        typed = []
        # a, Shift+a, Shift release, 1, Shift+1 (!), CapsLock, b, Space, Backspace, Tab, Enter, Esc
        seq = [
            (30, 1),   # a
            (42, 1),   # LShift down
            (30, 1),   # A
            (42, 0),   # LShift up
            (2, 1),    # 1
            (54, 1),   # RShift down
            (2, 1),    # !
            (54, 0),   # RShift up
            (58, 1),   # CapsLock toggle on
            (48, 1),   # B
            (57, 1),   # Space
        ]
        for code, val in seq:
            out, shift, caps = app.decode_key_event(code, val, shift, caps)
            if isinstance(out, str):
                typed.append(out)
        self.assertEqual('aA1!B ', ''.join(typed))

        for code, expected in ((14, 'backspace'), (15, 'tab'), (28, 'enter'), (1, 'esc')):
            out, shift, caps = app.decode_key_event(code, 1, shift, caps)
            self.assertEqual(expected, out)


class ScreenRenderTests(unittest.TestCase):
    def test_sudo_prompt_renders_320x170_across_states(self):
        states = [
            {'prompt': 'sudo', 'user': 'digan', 'value': '', 'show_password': False},
            {'prompt': 'sudo', 'user': 'digan', 'value': 'secret!123', 'show_password': False, 'shift': True},
            {'prompt': 'sudo', 'user': 'digan', 'value': 'secret!123', 'show_password': True},
            {'prompt': 'sudo', 'user': 'digan', 'value': 'x' * 60, 'show_password': True},
            {'prompt': 'sudo', 'user': 'digan', 'value': 'secret', 'verifying': True},
            {'prompt': 'sudo', 'user': 'digan', 'value': '', 'error': 'Incorrect password. Try again.'},
        ]
        for payload in states:
            img = screen.render(payload)
            self.assertEqual((320, 170), img.size)
            self.assertEqual('RGB', img.mode)


class DebPackagingPolicyTests(unittest.TestCase):
    def test_staged_package_passes_store_policy(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fake_lease = base / 'netbridge-lease'
            fake_lease.write_bytes(b'\x7fELF')
            stage = base / 'stage'
            stage.mkdir()
            build_deb.stage_package(ROOT, stage, version='0.1.0-1',
                                    maintainer=build_deb.DEFAULT_MAINTAINER, lease_bin=fake_lease)

            self.assertTrue((stage / 'usr/lib/netbridge/netbridge-app.py').is_file())
            self.assertTrue((stage / 'usr/lib/netbridge/netbridge-lease').is_file())
            self.assertTrue((stage / 'usr/share/APPLaunch/applications/netbridge.desktop').is_file())
            self.assertTrue((stage / 'usr/lib/systemd/system/netbridge-portal.service').is_file())
            self.assertTrue((stage / 'usr/lib/systemd/system/netbridge-proxy.service').is_file())
            self.assertFalse((stage / 'usr/local').exists())
            self.assertFalse((stage / 'etc/sudoers.d').exists())

    def test_validate_staging_rejects_root_service_and_usr_local(self):
        with tempfile.TemporaryDirectory() as td:
            stage = Path(td) / 'stage'
            (stage / 'usr/share/APPLaunch/applications').mkdir(parents=True)
            (stage / 'usr/share/APPLaunch/applications/netbridge.desktop').write_text('[Desktop Entry]\n')
            (stage / 'usr/lib/systemd/system').mkdir(parents=True)
            (stage / 'usr/lib/systemd/system/netbridge-bad.service').write_text('[Service]\nExecStart=/bin/true\n')
            with self.assertRaisesRegex(RuntimeError, 'runs as root'):
                build_deb.validate_staging(stage)

    def test_session_redirects_network_start_stdout_away_from_ipc(self):
        session_src = (ROOT / 'scripts/netbridge-session.py').read_text(encoding='utf-8')
        self.assertIn('redirect_stdout(sys.stderr)', session_src)


class PairingAndPortalLayoutTests(unittest.TestCase):
    def test_pairing_code_format_and_normalization(self):
        for _ in range(10):
            code = portal_cli.generate_pairing_code()
            self.assertRegex(code, r'^[a-z]+-\d{4}$')
            word, digits = code.split('-')
            self.assertEqual(portal_cli.normalize_pairing_code(code), word + digits)
            self.assertEqual(portal_cli.normalize_pairing_code(f'  {word.upper()} {digits} '), word + digits)

    def test_trust_section_is_above_guides_in_setup_page(self):
        html = (ROOT / 'portal/static/index.html').read_text(encoding='utf-8')
        self.assertLess(html.index('id="trust-section"'), html.index('<section class="guides">'))


if __name__ == '__main__':
    unittest.main()
