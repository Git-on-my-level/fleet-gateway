#!/usr/bin/env python3
"""CLI validation and non-mutating refusal tests for install.sh and uninstall.sh."""
import os
from pathlib import Path
import subprocess
import unittest

REPO = Path(__file__).resolve().parents[1]
INSTALL = str(REPO / 'install.sh')
UNINSTALL = str(REPO / 'uninstall.sh')


class InstallerCliTest(unittest.TestCase):
    def run_script(self, script, *args):
        return subprocess.run(
            ['/bin/bash', script, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_install_cli_validation(self):
        for args in (
            ('--bogus',),
            ('--bind',),
            ('--bind', ''),
            ('--bind', '--preflight'),
            ('--bind', 'not-an-ip'),
            ('--bind', '100.64.0.1 extra'),
            ('--bind', '100.64.0.1\nWORKER_ROOT=/tmp/evil'),
        ):
            with self.subTest(args=args):
                res = self.run_script(INSTALL, *args)
                self.assertEqual(res.returncode, 2, (args, res.stdout, res.stderr))
                self.assertTrue(res.stderr.strip(), args)

    def test_uninstall_cli_validation(self):
        for args in (('--bogus',), ('',), ('--purge', '--extra'), ('--purge', 'extra')):
            with self.subTest(args=args):
                res = self.run_script(UNINSTALL, *args)
                self.assertEqual(res.returncode, 2, (args, res.stdout, res.stderr))
                self.assertIn('Usage: uninstall.sh [--purge]', res.stderr)

    def test_non_root_refusals(self):
        if os.geteuid() == 0:
            self.skipTest('non-root refusal checks require non-zero euid')
        inst = self.run_script(INSTALL, '--preflight')
        self.assertEqual(inst.returncode, 1, (inst.stdout, inst.stderr))
        self.assertIn('Preflight refused:', inst.stderr)
        self.assertIn('No installation files changed.', inst.stderr)
        self.assertIn('Plan:', inst.stderr)

        uninst = self.run_script(UNINSTALL)
        self.assertEqual(uninst.returncode, 1, (uninst.stdout, uninst.stderr))
        self.assertIn('Run with sudo', uninst.stderr)


if __name__ == '__main__':
    unittest.main()
