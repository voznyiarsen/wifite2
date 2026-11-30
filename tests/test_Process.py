#!/usr/bin/env python
# -*- coding: utf-8 -*-

import sys
sys.path.insert(0, '..')

import unittest

from wifite.util.process import Process


class TestProcessCall(unittest.TestCase):
    ''' Test suite for Process.call (string vs list command handling) '''

    def test_call_list_arg_executes_directly(self):
        ''' List commands must NOT go through the shell (the confirmed bug) '''
        (out, err) = Process.call(['echo', 'hello world'])
        # With shell=True the args would be ignored and the output would be
        # empty/different. With shell=False the full string is passed through.
        self.assertIn('hello world', out)

    def test_call_string_command_split_via_shlex(self):
        ''' String commands are split via shlex and run directly (no shell/pipes) '''
        (out, err) = Process.call('echo hello world')
        # Shell pipes are NOT supported (security: no shell=True)
        self.assertIn('hello world', out)

    def test_call_returns_stdout_and_stderr(self):
        (out, err) = Process.call(['echo', 'test'])
        self.assertIsInstance(out, str)
        self.assertIsInstance(err, str)


if __name__ == '__main__':
    unittest.main()
