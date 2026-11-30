"""Fail-closed native qualification receipt tests; never boot or modify disks."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('m23_native', ROOT/'scripts/qualify-m23-native.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)

class NativeReceiptTests(unittest.TestCase):
    def invoke(self, *args):
        with patch.object(sys, 'argv', ['qualify-m23-native.py', *map(str,args)]):
            return NATIVE.main()

    def test_missing_iso_and_tools_cannot_write_a_success_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(NATIVE.shutil, 'which', return_value=None):
                result = self.invoke('--iso',root/'missing.iso','--initramfs',root/'missing.cpio',
                                     '--rootfs',root/'missing.squashfs','--tool-root',root,
                                     '--output',root/'receipts')
            self.assertEqual(result,2)
            receipt=json.loads((root/'receipts/M23-NATIVE-RESULTS.json').read_text())
            self.assertFalse(receipt['qualified'])
            self.assertEqual(receipt['status'],'NOT_RUN')
            self.assertTrue(any('missing native tool' in error for error in receipt['errors']))

    def test_synthetic_early_vm_exit_is_a_failure_not_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            args=[]
            for name in ['a.iso','initramfs.cpio.gz','rootfs.squashfs']:
                path=root/name
                path.write_bytes(name.encode())
                args.append(path)
            class Exit:
                returncode=0
            with patch.object(NATIVE.shutil,'which',return_value='/usr/bin/tool'), \
                 patch.object(NATIVE.subprocess,'run',return_value=Exit()):
                code=self.invoke('--iso',args[0],'--initramfs',args[1],
                     '--rootfs',args[2],'--tool-root',root,'--output',root/'out')
            self.assertEqual(code,1)
            receipt=json.loads((root/'out/M23-NATIVE-RESULTS.json').read_text())
            self.assertEqual(receipt['status'],'FAILED')
            self.assertFalse(receipt['qualified'])
            self.assertEqual(receipt['results'][0]['firmware'],'bios')
            self.assertFalse(receipt['results'][0]['passed'])

    def test_time_budget_is_rejected_before_vm_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            code=self.invoke('--iso',root/'a','--initramfs',root/'b',
                '--rootfs',root/'c','--tool-root',root,'--timeout-seconds','3',
                '--output',root/'out')
            self.assertEqual(code,2)
            receipt=json.loads((root/'out/M23-NATIVE-RESULTS.json').read_text())
            self.assertIn('invalid native test timeout',receipt['errors'])

if __name__=='__main__': unittest.main()
