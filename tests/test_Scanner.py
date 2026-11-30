#!/usr/bin/env python
# -*- coding: utf-8 -*-

import sys
sys.path.insert(0, '..')

import unittest

from wifite.util.scanner import Scanner


class TestScannerTerminalSize(unittest.TestCase):
    ''' Test suite for terminal-size detection with safe fallbacks '''

    def test_get_terminal_size_returns_rows_and_columns(self):
        rows, cols = Scanner.get_terminal_size()
        self.assertIsInstance(rows, int)
        self.assertIsInstance(cols, int)
        self.assertGreater(rows, 0)
        self.assertGreater(cols, 0)

    def test_get_terminal_height_and_width_delegate(self):
        rows, cols = Scanner.get_terminal_size()
        self.assertEqual(Scanner.get_terminal_height(), rows)
        self.assertEqual(Scanner.get_terminal_width(), cols)

    def test_terminal_size_is_cached(self):
        # Second call within the cache TTL must return the same object/values
        first = Scanner.get_terminal_size()
        second = Scanner.get_terminal_size()
        self.assertEqual(first, second)


if __name__ == '__main__':
    unittest.main()
