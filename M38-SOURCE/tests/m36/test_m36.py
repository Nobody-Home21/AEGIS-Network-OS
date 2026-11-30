#!/usr/bin/env python3
"""M36 deterministic image-policy and CLI integration checks (no root privileges)."""
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BOARD = ROOT / 'appliance/buildroot/board/x86_64'
spec = importlib.util.spec_from_file_location('aegis_minimal_gate', BOARD / 'verify-minimal-image.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ImagePolicy(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.target = pathlib.Path(self.temp.name)
        (self.target / 'etc/init.d').mkdir(parents=True)
        for name in ('S40aegis', 'S41aegis-console', 'S42aegis-network-monitor', 'S43aegis-ai-operator'):
            (self.target / 'etc/init.d' / name).write_text('#!/bin/sh\n')
            (self.target / 'etc/init.d' / name).chmod(0o755)
        self.kernel = {'CONFIG_' + k: 'y' for k in module.REQUIRED_KERNEL}
        self.buildroot = {'BR2_PACKAGE_' + k: 'y' for k in module.REQUIRED_PACKAGES}

    def test_allowed_utm_image(self):
        self.assertFalse(module.verify(self.kernel, self.buildroot, self.target))

    def test_monitor_must_be_regular_and_executable(self):
        monitor = self.target/'etc/init.d/S42aegis-network-monitor'
        monitor.chmod(0o644)
        self.assertTrue(module.startup_failures(monitor.parent))
        monitor.unlink()
        self.assertTrue(module.startup_failures(monitor.parent))
        monitor.symlink_to('S40aegis')
        self.assertTrue(module.startup_failures(monitor.parent))

    def test_audio_printer_webcam_wireless_are_forbidden(self):
        for symbol in ('SOUND', 'SND', 'USB_PRINTER', 'MEDIA_SUPPORT', 'WLAN', 'PCMCIA'):
            k = self.kernel | {'CONFIG_' + symbol: 'y'}
            self.assertTrue(any(symbol in x for x in module.verify(k, self.buildroot, self.target)))
        self.kernel.pop('CONFIG_USB_STORAGE')
        self.assertTrue(any('USB_STORAGE' in x for x in module.verify(self.kernel, self.buildroot, self.target)))

    def test_transitive_packages_and_unreviewed_services_fail(self):
        b = self.buildroot | {'BR2_PACKAGE_CUPS': 'y'}
        self.assertTrue(any('CUPS' in x for x in module.verify(self.kernel, b, self.target)))
        (self.target / 'etc/init.d/S49cupsd').write_text('')
        self.assertTrue(any('S49cupsd' in x for x in module.verify(self.kernel, self.buildroot, self.target)))
        (self.target / 'usr/bin').mkdir(parents=True)
        (self.target / 'usr/bin/scanimage').write_text('')
        self.assertTrue(any('scanimage' in x for x in module.verify(self.kernel, self.buildroot, self.target)))

    def test_forbidden_modules_detected(self):
        module_path = self.target / 'lib/modules/6.12/kernel/drivers/usb/class'
        module_path.mkdir(parents=True)
        (module_path / 'usblp.ko').write_text('')
        self.assertTrue(any('usblp.ko' in x for x in module.verify(self.kernel, self.buildroot, self.target)))

    def test_config_parser(self):
        path = self.target / 'kernel.config'
        path.write_text('CONFIG_SOUND=y\n# CONFIG_BT is not set\nCONFIG_USB=y\n')
        self.assertEqual(module.config(path), {'CONFIG_SOUND': 'y', 'CONFIG_BT': 'n', 'CONFIG_USB': 'y'})

    def test_fragment_and_build_pipeline_wired(self):
        kernel = (BOARD / 'linux.fragment').read_text()
        for symbol in module.DISALLOWED_KERNEL:
            self.assertIn('# CONFIG_' + symbol + ' is not set', kernel)
        for symbol in module.REQUIRED_KERNEL:
            self.assertIn('CONFIG_' + symbol + '=y', kernel)
        postimage = (BOARD / 'post-image.sh').read_text()
        self.assertLess(postimage.index('verify-minimal-image.py'), postimage.index('build-squashfs-root.py'))
        self.assertIn('minimal-image-check.json', postimage)
        self.assertIn('BR2_PACKAGE_PYTHON3=y', (ROOT / 'appliance/buildroot/configs/aegis_x86_64_defconfig').read_text())

    def test_cli_follows_authenticated_native_control_plane(self):
        source = (ROOT / 'src/router_cli.rs').read_text()
        main = (ROOT / 'src/main.rs').read_text()
        self.assertIn('aegis::router_cli::run(state_dir, socket, execute)', main)
        self.assertIn('expected_uid: 0', source)
        self.assertIn('runtime::read_token(&state_dir)', source)
        self.assertIn('Operation::SetNetwork', source)
        self.assertIn('Operation::SetPolicy', source)
        self.assertIn('Operation::ConfirmNetwork', source)
        self.assertIn('Operation::RollbackNetwork', source)
        self.assertIn('BondConfig', source)
        self.assertNotIn('std::process::Command', source)
        self.assertNotIn('sh -c', source)
        self.assertIn('aegis-cli', (ROOT / 'appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-console-info').read_text())


if __name__ == '__main__':
    unittest.main(verbosity=2)
