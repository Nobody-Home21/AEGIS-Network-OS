#!/usr/bin/env python3
"""Host checks for bounded diagnostic framing and credential-safe saved output."""
import base64
import importlib.util
from pathlib import Path
import unittest

SPEC=importlib.util.spec_from_file_location('boot_check',Path(__file__).with_name('boot-check.py'))
BOOT=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOOT)


def screen(payload,frame='1234abcd'):
    encoded=base64.b64encode(payload).decode()
    lines=['AEGIS_DIAG_BEGIN_'+frame]
    lines += [encoded[i:i+64] for i in range(0,len(encoded),64)]
    lines += ['AEGIS_DIAG_END_'+frame]
    return ''.join(line.ljust(80) for line in lines).ljust(16384)


class DiagnosticConsoleTests(unittest.TestCase):
    def test_exact_page_roundtrip_and_vga_aperture_wrap(self):
        payload=bytes(range(256))*3
        data=screen(payload)
        self.assertEqual(BOOT.diagnostic_frame(data,'1234abcd'),payload)
        wrapped=data[800:]+data[:800]
        self.assertEqual(BOOT.diagnostic_frame(wrapped,'1234abcd'),payload)

    def test_missing_wrong_corrupt_or_oversized_frames_do_not_pass(self):
        self.assertIsNone(BOOT.diagnostic_frame(screen(b'hello'),'8765dcba'))
        self.assertIsNone(BOOT.diagnostic_frame('AEGIS_DIAG_BEGIN_1234abcd','1234abcd'))
        with self.assertRaises(ValueError):
            BOOT.diagnostic_frame('AEGIS_DIAG_BEGIN_1234abcd?AEGIS_DIAG_END_1234abcd','1234abcd')
        with self.assertRaises(ValueError):
            BOOT.diagnostic_frame(screen(b'x'*769),'1234abcd')

    def test_private_values_json_credentials_and_bearers_are_redacted(self):
        private='random-password-with-symbols!'
        original=private+'\n{"api_key":"not-hex-api-key","token":"nonhex-token"}\nAuthorization: Bearer another-nonhex-token\n'+('a'*64)
        result=BOOT.sanitized(original,[private])
        for secret in (private,'not-hex-api-key','nonhex-token','another-nonhex-token','a'*64):
            self.assertNotIn(secret,result)
        self.assertIn('REDACTED CONSOLE CREDENTIAL',result)


if __name__=='__main__':
    unittest.main()
