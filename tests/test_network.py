"""No network mutations: validate addressing, isolation, and error recovery."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('network', ROOT / 'scripts/netbridge-network.py')
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.config = tomllib.loads((ROOT / 'config/phase1.toml').read_text())
        self.state = {'lan': 'wlan0', 'wan': 'eth0', 'uuid': 'test-uuid', 'previous_wifi': 'old-uuid'}

    def test_valid_defaults(self):
        network.validate(self.config)

    def test_country_validation_and_reg_domain(self):
        for valid in ('auto', 'US', 'GB', 'DE', 'JP'):
            self.config['ap']['country'] = valid
            network.validate(self.config)
        for bad in ('00', 'USA', 'us', ''):
            self.config['ap']['country'] = bad
            with self.assertRaises(ValueError):
                network.validate(self.config)
        self.assertEqual('DE', network.check_reg_domain('auto', 'global\ncountry DE: DFS-ETSI\n'))
        self.assertEqual('GB', network.check_reg_domain('GB', 'global\ncountry GB: DFS-ETSI\n'))
        with self.assertRaises(RuntimeError):
            network.check_reg_domain('auto', 'global\ncountry 00: DFS-UNSET\n')
        with self.assertRaises(RuntimeError):
            network.check_reg_domain('US', 'global\ncountry DE: DFS-ETSI\n')

    def test_save_country_persists_and_applies(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / 'phase1.toml'
            cfg.write_text('[ap]\ncountry = "auto"\nchannel = 6\n')
            calls = []
            with patch.object(network, 'CONFIG', cfg), \
                 patch.object(network, 'run', side_effect=lambda *a, **k: calls.append(a) or ''), \
                 patch.object(network, 'atomic_write', side_effect=lambda p, d, *a: p.write_text(d)):
                self.assertEqual('GB', network.save_country('gb'))
                self.assertIn(('iw', 'reg', 'set', 'GB'), calls)
                self.assertIn('country = "GB"', cfg.read_text())
                for bad in ('00', 'USA', '12', ''):
                    with self.assertRaises(ValueError):
                        network.save_country(bad)

    def test_generate_passphrase_format(self):
        import re
        for _ in range(10):
            pw = network.generate_passphrase()
            self.assertRegex(pw, r'^[A-Z][a-z]+-[A-Z][a-z]+-\d{4}$')
            self.assertTrue(8 <= len(pw) <= 63)

    def test_firewall_includes_inspection_redirect_and_quic_block(self):
        rules = network.firewall(self.config, self.state)
        self.assertIn('iifname "eth0" tcp dport 8080 counter drop', rules)
        self.assertIn('set inspected_v4', rules)
        self.assertIn('chain prerouting', rules)
        self.assertIn('ip saddr @inspected_v4 ip daddr != 192.168.50.1 ip daddr != @protected_v4 tcp dport != 53 counter redirect to :8080', rules)
        self.assertIn('ip saddr @inspected_v4 ct status dnat tcp dport 8080 counter accept', rules)
        self.assertIn('ip saddr @inspected_v4 udp dport 443 counter reject', rules)

    def test_reject_gateway_in_pool(self):
        self.config['lan']['dhcp_start'] = '192.168.50.1'
        with self.assertRaises(ValueError):
            network.validate(self.config)

    def test_reject_outside_pool(self):
        self.config['lan']['dhcp_end'] = '192.168.51.199'
        with self.assertRaises(ValueError):
            network.validate(self.config)

    def test_detect_wan_overlap(self):
        with self.assertRaises(ValueError):
            network.check_conflicts(self.config, [{'dev': 'eth0', 'dst': '192.168.0.0/16'}], 'wlan0')

    def test_own_route_and_default_are_not_conflicts(self):
        network.check_conflicts(self.config, [{'dev': 'wlan0', 'dst': '192.168.50.0/24'},
                                            {'dev': 'eth0', 'dst': 'default'}], 'wlan0')

    def test_reject_keyfile_injection(self):
        self.config['ap']['ssid'] = 'test\n[ipv4]'
        with self.assertRaises(ValueError):
            network.validate(self.config)

    def test_failed_activation_restores_previous_connection(self):
        calls = []
        def run(*args, **kwargs):
            calls.append(args)
            if args == ('ip', '-j', '-4', 'route'):
                return '[]'
            if args[:4] == ('nmcli', '--wait', '40', 'connection'):
                raise RuntimeError('AP activation failed')
            return ''
        with patch.object(network, 'load_config', return_value=self.config), \
             patch.object(network, 'load_state', return_value=self.state), \
             patch.object(network, 'run', side_effect=run):
            with self.assertRaisesRegex(RuntimeError, 'activation failed'):
                network.start()
        self.assertLess(calls.index(('nft', '-f', '-')), calls.index(('nmcli', '--wait', '40', 'connection', 'up', 'uuid', 'test-uuid')))
        self.assertIn(('nmcli', 'connection', 'down', 'uuid', 'test-uuid'), calls)
        self.assertIn(('nmcli', '--wait', '30', 'connection', 'up', 'uuid', 'old-uuid'), calls)

    def test_failed_stop_keeps_firewall(self):
        with patch.object(network, 'load_state', return_value=self.state), \
             patch.object(network, 'run', return_value='test-uuid') as run:
            with self.assertRaisesRegex(RuntimeError, 'retaining firewall'):
                network.stop()
            self.assertFalse(any(c.args[:2] == ('nft', 'delete') for c in run.call_args_list))

    def test_package_install_allows_disconnected_ethernet(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = Path(__file__).resolve().parents[1]
            state_path = base / 'var/phase1.json'
            cfg_path = base / 'etc/phase1.toml'
            sec_path = base / 'etc/ap-passphrase'
            prof_path = base / 'nm/netbridge-ap.nmconnection'
            unit_path = base / 'systemd/netbridge-ap.service'
            self_path = base / 'lib/netbridge-network.py'

            def fake_run(*args, **kwargs):
                if args == ('nmcli', '-t', '-f', 'DEVICE,TYPE,STATE', 'device'):
                    return 'wlan0:wifi:connected\neth0:ethernet:unavailable'
                if args[:2] == ('iw', 'reg'):
                    return 'country US: DFS-FCC'
                if args == ('ip', '-j', '-4', 'route'):
                    return '[{"dst": "default", "dev": "wlan0"}]'
                if args[:3] == ('nmcli', '-g', 'GENERAL.CON-UUID'):
                    return '--'
                return ''

            with patch.object(network, 'STATE', state_path), \
                 patch.object(network, 'CONFIG', cfg_path), \
                 patch.object(network, 'SECRET', sec_path), \
                 patch.object(network, 'PROFILE', prof_path), \
                 patch.object(network, 'UNIT', unit_path), \
                 patch.object(network, 'SELF', self_path), \
                 patch.object(network.shutil, 'which', return_value='/usr/bin/true'), \
                 patch.object(network, 'run', side_effect=fake_run):
                network.install(src, package_install=True)

            self.assertTrue(state_path.exists())
            self.assertTrue(cfg_path.exists())
            self.assertTrue(prof_path.exists())
            self.assertFalse(unit_path.exists())
            self.assertFalse(self_path.exists())


if __name__ == '__main__':
    unittest.main()
