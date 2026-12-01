#!/usr/bin/env python
# -*- coding: utf-8 -*-

import sys
sys.path.insert(0, '..')

import os
import tempfile
import unittest

from wifite.config import Configuration
from wifite.model.result import CrackResult
from wifite.model.wpa_result import CrackResultWPA
from wifite.model.pmkid_result import CrackResultPMKID
from wifite.model.wps_result import CrackResultWPS
from wifite.model.wep_result import CrackResultWEP


class TestCrackResult(unittest.TestCase):
    ''' Test suite for CrackResult save/load/dedup/atomicity '''

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix='wifite-test-')
        self.cracked_file = os.path.join(self.tmpdir, 'cracked.txt')
        # Redirect crack result persistence to our temp file
        self._old_cracked_file = getattr(Configuration, 'cracked_file', None)
        Configuration.cracked_file = self.cracked_file

    def tearDown(self):
        if self._old_cracked_file is not None:
            Configuration.cracked_file = self._old_cracked_file
        else:
            if hasattr(Configuration, 'cracked_file'):
                del Configuration.cracked_file
        for f in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, f))
        os.rmdir(self.tmpdir)

    def test_lazy_cracked_file_does_not_crash_on_import(self):
        ''' Importing CrackResult must not crash before Configuration.initialize() '''
        # The class attribute used to read Configuration.cracked_file at
        # class-definition time, which crashed before Configuration.initialize().
        # We now read Configuration.cracked_file lazily at call time.
        from wifite.model.result import CrackResult
        self.assertIsNotNone(CrackResult)
        # _cracked_file_path reads Configuration.cracked_file lazily
        path = CrackResult._cracked_file_path()
        self.assertIsInstance(path, str)

    def test_save_and_load_roundtrip_wpa(self):
        result = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                                'hs/capfile.cap', 'abcd1234')
        result.save()
        self.assertTrue(os.path.exists(self.cracked_file))

        import json
        with open(self.cracked_file, 'r') as f:
            saved = json.load(f)
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]['type'], 'WPA')
        self.assertEqual(saved[0]['bssid'], 'AA:BB:CC:DD:EE:FF')
        self.assertEqual(saved[0]['key'], 'abcd1234')

        loaded = CrackResult.load(saved[0])
        self.assertIsInstance(loaded, CrackResultWPA)
        self.assertEqual(loaded.essid, 'Test Router')
        self.assertEqual(loaded.key, 'abcd1234')
        self.assertEqual(loaded.date, saved[0]['date'])

    def test_save_and_load_roundtrip_pmkid(self):
        result = CrackResultPMKID('11:22:33:44:55:66', 'PMKID AP',
                                  'hs/pmkid_test.16800', 'key123')
        result.save()

        import json
        with open(self.cracked_file, 'r') as f:
            saved = json.load(f)
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]['type'], 'PMKID')

        loaded = CrackResult.load(saved[0])
        self.assertIsInstance(loaded, CrackResultPMKID)
        self.assertEqual(loaded.pmkid_file, 'hs/pmkid_test.16800')

    def test_save_dedups_ignoring_date(self):
        ''' Saving the same BSSID+ESSID+TYPE+KEY twice must not duplicate '''
        r1 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                            'hs/capfile.cap', 'abcd1234')
        r1.save()
        r2 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                            'hs/capfile.cap', 'abcd1234')
        r2.date = r1.date + 999  # Different date, same identity
        r2.save()

        import json
        with open(self.cracked_file, 'r') as f:
            saved = json.load(f)
        self.assertEqual(len(saved), 1)

    def test_save_allows_distinct_results(self):
        r1 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Router One',
                            'hs/capfile.cap', 'key1')
        r1.save()
        r2 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Router Two',
                            'hs/other.cap', 'key2')
        r2.save()

        import json
        with open(self.cracked_file, 'r') as f:
            saved = json.load(f)
        self.assertEqual(len(saved), 2)

    def test_save_is_atomic_and_leaves_no_temp_files(self):
        ''' No .tmp.* file may remain after save '''
        result = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                                'hs/capfile.cap', 'abcd1234')
        result.save()
        leftover = [f for f in os.listdir(self.tmpdir)
                    if '.tmp.' in f]
        self.assertEqual(leftover, [])

    def test_load_unknown_type_returns_ignored(self):
        ''' load() must return CrackResultIgnored for unknown types (kimocoder behavior) '''
        from wifite.model.ignored_result import CrackResultIgnored
        result = CrackResult.load({'type': 'SOMETHING_ELSE', 'date': 1, 'bssid': 'AA:BB:CC:DD:EE:FF', 'essid': 'Test'})
        self.assertIsInstance(result, CrackResultIgnored)

    def test_load_all_missing_file_returns_empty(self):
        self.assertEqual(CrackResult.load_all(), [])

    def test_load_all_corrupt_file_returns_empty(self):
        with open(self.cracked_file, 'w') as f:
            f.write('{ not valid json !!!')
        self.assertEqual(CrackResult.load_all(), [])

    def test_load_all_roundtrip(self):
        result = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                                'hs/capfile.cap', 'abcd1234')
        result.save()
        all_results = CrackResult.load_all()
        self.assertEqual(len(all_results), 1)
        self.assertEqual(all_results[0]['key'], 'abcd1234')

    def test_identity_key_ignores_date(self):
        r1 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                            'hs/capfile.cap', 'abcd1234')
        r2 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                            'hs/capfile.cap', 'abcd1234')
        r2.date = r1.date + 100
        self.assertEqual(r1.identity_key(), r2.identity_key())

    def test_identity_key_differs_on_key(self):
        r1 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                            'hs/capfile.cap', 'abcd1234')
        r2 = CrackResultWPA('AA:BB:CC:DD:EE:FF', 'Test Router',
                            'hs/capfile.cap', 'differentkey')
        self.assertNotEqual(r1.identity_key(), r2.identity_key())

    def test_all_subclasses_load(self):
        ''' Every supported result type must round-trip through load() '''
        cases = [
            ('WPA', CrackResultWPA('AA:BB:CC:DD:EE:FF', 'R', 'hs/c.cap', 'k'),
             {'handshake_file': 'hs/c.cap', 'key': 'k'}),
            ('WEP', CrackResultWEP('AA:BB:CC:DD:EE:FF', 'R', '00:01:02', 'abcde'),
             {'hex_key': '00:01:02', 'ascii_key': 'abcde'}),
            ('WPS', CrackResultWPS('AA:BB:CC:DD:EE:FF', 'R', '12345678', 'psk'),
             {'pin': '12345678', 'psk': 'psk'}),
            ('PMKID', CrackResultPMKID('AA:BB:CC:DD:EE:FF', 'R', 'hs/p.16800', 'k'),
             {'pmkid_file': 'hs/p.16800', 'key': 'k'}),
        ]
        for type_name, result, _ in cases:
            d = result.to_dict()
            self.assertEqual(d['type'], type_name)
            loaded = CrackResult.load(d)
            self.assertEqual(loaded.bssid, 'AA:BB:CC:DD:EE:FF')
            self.assertEqual(loaded.essid, 'R')


if __name__ == '__main__':
    unittest.main()
