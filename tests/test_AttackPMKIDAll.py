#!/usr/bin/env python
# -*- coding: utf-8 -*-

import sys
sys.path.insert(0, '..')

import unittest

from wifite.attack.pmkid import AttackPMKIDAll


class TestParseHashLines(unittest.TestCase):
    ''' Test suite for parsing hcxpcaptool output '''

    def test_parses_single_hash(self):
        output = 'hashA*AA:BB:CC:DD:EE:FF*station*essid1\n'
        hashes = AttackPMKIDAll.parse_hash_lines(output)
        self.assertEqual(hashes, {'aabbccddeeff': 'hashA*AA:BB:CC:DD:EE:FF*station*essid1'})

    def test_parses_multiple_hashes(self):
        output = (
            'hashA*AA:BB:CC:DD:EE:FF*station*essid1\n'
            'hashB*11:22:33:44:55:66*station*essid2\n'
        )
        hashes = AttackPMKIDAll.parse_hash_lines(output)
        self.assertEqual(len(hashes), 2)
        self.assertIn('aabbccddeeff', hashes)
        self.assertIn('112233445566', hashes)

    def test_normalizes_bssid_to_lowercase_no_colons(self):
        output = 'hashA*AA:BB:CC:DD:EE:FF*station*essid1\n'
        hashes = AttackPMKIDAll.parse_hash_lines(output)
        self.assertIn('aabbccddeeff', hashes)

    def test_duplicate_bssid_keeps_first(self):
        output = (
            'hashA*AA:BB:CC:DD:EE:FF*station*essid1\n'
            'hashB*AA:BB:CC:DD:EE:FF*station*essid1\n'
        )
        hashes = AttackPMKIDAll.parse_hash_lines(output)
        self.assertEqual(len(hashes), 1)
        self.assertEqual(hashes['aabbccddeeff'], 'hashA*AA:BB:CC:DD:EE:FF*station*essid1')

    def test_ignores_short_lines(self):
        output = (
            'shortline\n'
            'hashA*AA:BB:CC:DD:EE:FF*station*essid1\n'
            '\n'
            '   \n'
        )
        hashes = AttackPMKIDAll.parse_hash_lines(output)
        self.assertEqual(len(hashes), 1)
        self.assertIn('aabbccddeeff', hashes)

    def test_empty_output(self):
        self.assertEqual(AttackPMKIDAll.parse_hash_lines(''), {})


if __name__ == '__main__':
    unittest.main()
