#!/usr/bin/env python3
"""CLI validation and non-mutating refusal tests for install.sh and uninstall.sh."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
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
        for args in (
            ('--bogus',),
            ('',),
            ('--purge', '--extra'),
            ('--purge', 'extra'),
        ):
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

    def _extract_py_blocks(self, script_path):
        text = Path(script_path).read_text(encoding='utf-8')
        return re.findall(r"<<'PY'\n(.*?)\nPY\b", text, flags=re.DOTALL)

    def test_install_embedded_config_and_daemon_json_validators(self):
        cfg_py, daemon_py = self._extract_py_blocks(INSTALL)
        example = (REPO / 'config.env.example').read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory(prefix='fg-inst-') as td:
            tmp = Path(td)
            cand = tmp / 'config.env'
            # CRLF input + valid --bind succeeds and normalizes line endings.
            cand.write_bytes(example.replace('\n', '\r\n').encode('utf-8'))
            res = subprocess.run([sys.executable, '-c', cfg_py, str(cand), '100.64.0.1'],
                                 capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn('\r', cand.read_text(encoding='utf-8'))
            self.assertIn('FLEET_GATEWAY_BIND_HOST=100.64.0.1\n', cand.read_text(encoding='utf-8'))

            # Newline injection via bind arg must be rejected before rewriting config.
            res_inj = subprocess.run([sys.executable, '-c', cfg_py, str(cand), '100.64.0.2\nEXTRA=1'],
                                     capture_output=True, text=True, timeout=15)
            self.assertNotEqual(res_inj.returncode, 0)

            # Unspecified 0.0.0.0 bind host, malformed lines, empty image, and root/.. paths are rejected.
            res_unspec = subprocess.run([sys.executable, '-c', cfg_py, str(cand), '0.0.0.0'],
                                        capture_output=True, text=True, timeout=15)
            self.assertNotEqual(res_unspec.returncode, 0)

            for label, mutated in (
                ('bind_0000', example.replace('FLEET_GATEWAY_BIND_HOST=', 'FLEET_GATEWAY_BIND_HOST=0.0.0.0')),
                ('malformed', example + 'BAD_LINE_WITHOUT_EQUALS\n'),
                ('empty_img', example.replace('FLEET_GATEWAY_IMAGE=fleet-gateway-worker:1', 'FLEET_GATEWAY_IMAGE=')),
                ('root_slash', example.replace('WORKER_ROOT=/var/lib/fleet-gateway', 'WORKER_ROOT=/')),
                ('root_dotdot', example.replace('WORKER_ROOT=/var/lib/fleet-gateway', 'WORKER_ROOT=/var/../tmp')),
                ('audit_slash', example.replace('/var/log/fleet-gateway/runs.jsonl', '/')),
                ('audit_trailing', example.replace('/var/log/fleet-gateway/runs.jsonl', '/var/log/fleet-gateway/')),
                ('audit_dotdot', example.replace('/var/log/fleet-gateway/runs.jsonl', '/var/log/../runs.jsonl')),
                ('audit_glob_star', example.replace('/var/log/fleet-gateway/runs.jsonl', '/var/log/a*b.jsonl')),
                ('audit_glob_qmark', example.replace('/var/log/fleet-gateway/runs.jsonl', '/var/log/a?b.jsonl')),
                ('audit_glob_bracket', example.replace('/var/log/fleet-gateway/runs.jsonl', '/var/log/a[0].jsonl')),
                ('audit_ctrl', example.replace('/var/log/fleet-gateway/runs.jsonl', '/var/log/a\x07b.jsonl')),
            ):
                with self.subTest(label=label):
                    cand.write_text(mutated, encoding='utf-8')
                    bind_arg = '' if label == 'bind_0000' else '100.64.0.1'
                    res_mut = subprocess.run([sys.executable, '-c', cfg_py, str(cand), bind_arg],
                                             capture_output=True, text=True, timeout=15)
                    self.assertNotEqual(res_mut.returncode, 0, label)

            # Unsafe logrotate characters in FLEET_GATEWAY_AUDIT are rejected.
            for bad_audit in ('/var/log/a"b.jsonl', '/var/log/a b.jsonl', '/var/log/a{b}.jsonl', '/var/log/a\\b.jsonl'):
                with self.subTest(bad_audit=bad_audit):
                    cand.write_text(example.replace('/var/log/fleet-gateway/runs.jsonl', bad_audit), encoding='utf-8')
                    res_bad = subprocess.run([sys.executable, '-c', cfg_py, str(cand), '100.64.0.1'],
                                             capture_output=True, text=True, timeout=15)
                    self.assertNotEqual(res_bad.returncode, 0, bad_audit)

            # daemon.json updater handles log-opts: null, idempotent re-runs, rejects non-object JSON and tmp symlink.
            daemon = tmp / 'daemon.json'
            patched = daemon_py.replace("'/etc/docker/daemon.json'", repr(str(daemon)))
            daemon.write_text('{"log-driver": "json-file", "log-opts": null}\n', encoding='utf-8')
            r1 = subprocess.run([sys.executable, '-c', patched], capture_output=True, text=True, timeout=15)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn('Added daemon log defaults', r1.stdout)
            parsed = json.loads(daemon.read_text(encoding='utf-8'))
            self.assertEqual(parsed['log-opts'], {'max-size': '10m', 'max-file': '3'})
            r2 = subprocess.run([sys.executable, '-c', patched], capture_output=True, text=True, timeout=15)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r2.stdout, '')

            daemon.write_text('["not-an-object"]\n', encoding='utf-8')
            r3 = subprocess.run([sys.executable, '-c', patched], capture_output=True, text=True, timeout=15)
            self.assertNotEqual(r3.returncode, 0)

            outside_daemon = tmp / 'outside_daemon.json'
            outside_daemon.write_text('keep', encoding='utf-8')
            daemon.write_text('{}\n', encoding='utf-8')
            daemon_tmp = daemon.with_suffix('.json.fleet-gateway.tmp')
            daemon_tmp.symlink_to(outside_daemon)
            r4 = subprocess.run([sys.executable, '-c', patched], capture_output=True, text=True, timeout=15)
            self.assertNotEqual(r4.returncode, 0)
            self.assertEqual(outside_daemon.read_text(encoding='utf-8'), 'keep')
            self.assertTrue(daemon_tmp.is_symlink())

    def test_uninstall_purge_skips_symlinks_and_directories(self):
        (purge_py,) = self._extract_py_blocks(UNINSTALL)
        with tempfile.TemporaryDirectory(prefix='fg-uninst-') as td:
            tmp = Path(td)
            root = tmp / 'root'
            outside = tmp / 'outside'
            outside.mkdir()
            secret = outside / 'keep.txt'
            secret.write_text('keep', encoding='utf-8')

            jobs = root / 'jobs'
            valid_jid = 'a' * 32
            (jobs / valid_jid / 'scratch' / 'locked').mkdir(parents=True)
            (jobs / valid_jid / 'scratch' / 'locked' / 'f.txt').write_text('x', encoding='utf-8')
            (jobs / valid_jid / 'scratch' / 'locked').chmod(0o000)
            (jobs / valid_jid / 'job.json').write_text(
                json.dumps({'job_id': valid_jid, 'job_type': 'shell'}), encoding='utf-8'
            )
            non_hex = jobs / 'not-a-32-hex-job-id'
            non_hex.mkdir()
            (non_hex / 'job.json').write_text(
                json.dumps({'job_id': 'not-a-32-hex-job-id', 'job_type': 'shell'}), encoding='utf-8'
            )
            fifo_job = jobs / ('c' * 32)
            fifo_job.mkdir()
            os.mkfifo(fifo_job / 'job.json')
            (jobs / ('b' * 32)).symlink_to(outside)
            (root / 'idempotency.json').write_text('{}', encoding='utf-8')
            (root / 'idempotency.tmp').write_text('{}', encoding='utf-8')
            (root / 'gateway.lock').symlink_to(secret)
            audit_dir = tmp / 'audit-dir'
            audit_dir.mkdir()

            res = subprocess.run([sys.executable, '-c', purge_py, str(root), str(audit_dir)],
                                 capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((jobs / valid_jid).exists())
            self.assertTrue(non_hex.exists())
            self.assertTrue(fifo_job.exists())
            self.assertTrue(outside.exists() and secret.exists())
            self.assertFalse((root / 'idempotency.json').exists())
            self.assertFalse((root / 'idempotency.tmp').exists())
            self.assertTrue((root / 'gateway.lock').is_symlink())
            self.assertTrue(audit_dir.is_dir())

            # Unsafe root paths (/ or ..) are refused.
            for bad_root in ('/', str(tmp / 'a' / '..' / 'root')):
                res_bad_root = subprocess.run([sys.executable, '-c', purge_py, bad_root, str(audit_dir)],
                                              capture_output=True, text=True, timeout=15)
                self.assertNotEqual(res_bad_root.returncode, 0, bad_root)

            # Regular audit file is removed; symlinked or .. audit is preserved.
            audit_file = tmp / 'runs.jsonl'
            audit_file.write_text('{}\n', encoding='utf-8')
            res2 = subprocess.run([sys.executable, '-c', purge_py, str(root), str(audit_file)],
                                  capture_output=True, text=True, timeout=15)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertFalse(audit_file.exists())

            audit_dotdot = tmp / 'keep_dotdot.jsonl'
            audit_dotdot.write_text('{}\n', encoding='utf-8')
            res_dd = subprocess.run([sys.executable, '-c', purge_py, str(root), str(tmp / 'sub' / '..' / 'keep_dotdot.jsonl')],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(res_dd.returncode, 0, res_dd.stderr)
            self.assertTrue(audit_dotdot.exists())

            audit_link = tmp / 'runs-link.jsonl'
            audit_link.symlink_to(secret)
            res3 = subprocess.run([sys.executable, '-c', purge_py, str(root), str(audit_link)],
                                  capture_output=True, text=True, timeout=15)
            self.assertEqual(res3.returncode, 0, res3.stderr)
            self.assertTrue(audit_link.is_symlink() and secret.exists())


if __name__ == '__main__':
    unittest.main()
