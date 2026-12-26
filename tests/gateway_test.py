#!/usr/bin/env python3
"""Unit tests for gateway/fleet_gateway.py (no Docker required)."""
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'gateway'))
import fleet_gateway as fg  # noqa: E402


class SilentHandler(fg.Handler):
    def log_message(self, *_args):
        pass


class GatewayTestBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='fg-unit-')
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self._saved = {
            'RAW_ROOT': fg.RAW_ROOT,
            'ROOT': fg.ROOT,
            'AUDIT': fg.AUDIT,
            'PORT': fg.PORT,
            'CAPACITY': fg.CAPACITY,
            'RESERVE': fg.RESERVE,
            'RETENTION': fg.RETENTION,
            'LOG_CAP': fg.LOG_CAP,
            'TAR_CAP': fg.TAR_CAP,
            'ACTIVE': fg.ACTIVE,
        }
        self.addCleanup(self._restore_globals)
        fg.ROOT = self.tmp / 'data'
        fg.AUDIT = self.tmp / 'audit.jsonl'
        (fg.ROOT / 'jobs').mkdir(parents=True)
        fg.CAPACITY = 2
        fg.RESERVE = 0
        fg.RETENTION = 3600
        fg.ACTIVE = None
        fg.JOBS.clear()
        fg.QUEUE.clear()
        fg.KEYS.clear()
        fg.STOP.clear()

    def _restore_globals(self):
        for key, value in self._saved.items():
            setattr(fg, key, value)
        fg.JOBS.clear()
        fg.QUEUE.clear()
        fg.KEYS.clear()
        fg.STOP.clear()

    def make_job(self, jid='a' * 32, state='running', timeout=30, key=None):
        job = dict(
            job_id=jid, job_type='shell', state=state, created_at=time.time(),
            started_at=None, finished_at=None, exit_code=None, log_size=0,
            log_truncated=False, artifacts=[], manifest={}, execution_ok=False,
            published_ok=False, expires_at=None, artifacts_truncated=False,
            timeout_seconds=timeout, idempotency_key=key,
            caller={'ip': '127.0.0.1', 'whois_status': 'unavailable', 'tailscale': {'status': 'unavailable'}},
        )
        base = fg.folder(job)
        (base / 'scratch' / 'work').mkdir(parents=True, exist_ok=True)
        (base / 'task.sh').write_text('echo ok\n', encoding='utf-8')
        (base / 'log').touch()
        fg.save(job)
        fg.JOBS[jid] = job
        return job


class GatewayCoreTest(GatewayTestBase):
    def test_whois_handles_valid_null_and_malformed_json(self):
        valid = json.dumps({
            'Node': {'Name': 'box.ts.net.', 'ID': 42},
            'UserProfile': {'LoginName': 'alice@example.com'},
        }).encode()
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, valid, b'')):
            self.assertEqual(
                fg.whois('100.64.0.1'),
                {'status': 'ok', 'node_name': 'box.ts.net.', 'node_id': 42, 'user': 'alice@example.com'},
            )
        null_profile = json.dumps({'Node': {'Name': 'tagged.ts.net.', 'ID': 7}, 'UserProfile': None}).encode()
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, null_profile, b'')):
            self.assertEqual(
                fg.whois('100.64.0.2'),
                {'status': 'ok', 'node_name': 'tagged.ts.net.', 'node_id': 7, 'user': None},
            )
        for rc, out in (
            (0, b'{"Node": null}'),
            (0, b'{"Node": "not-a-dict"}'),
            (0, b'[1, 2, 3]'),
            (0, b'{bad json'),
            (1, valid),
        ):
            with self.subTest(rc=rc, out=out):
                with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], rc, out, b'')):
                    self.assertEqual(fg.whois('100.64.0.3'), {'status': 'unavailable'})

        # Direct whois() also short-circuits during shutdown without spawning tailscale.
        fg.STOP.set()
        with mock.patch.object(fg, 'command') as cmd:
            self.assertEqual(fg.whois('100.64.0.4'), {'status': 'unavailable'})
        cmd.assert_not_called()
        fg.STOP.clear()

    def test_health_handles_disk_usage_error(self):
        ok_proc = subprocess.CompletedProcess([], 0, b'29.0\n', b'')
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.shutil, 'disk_usage', side_effect=OSError('stale mount')):
            status = fg.health()
        self.assertFalse(status['ok'])
        self.assertTrue(status['docker_ok'])
        self.assertTrue(status['image_ok'])
        self.assertEqual(status['disk_free_bytes'], 0)

    def test_command_handles_timeout_and_missing_binary(self):
        with mock.patch.object(fg.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['docker'], 5)):
            res = fg.command(['docker'], timeout=5)
        self.assertEqual(res.returncode, 127)
        self.assertIn(b'timed out', res.stderr)
        res = fg.command(['/nonexistent-fleet-gateway-binary'])
        self.assertEqual(res.returncode, 127)
        self.assertTrue(res.stderr)

    def test_atomic_cleans_up_tmp_on_failure(self):
        target = self.tmp / 'state.json'
        with self.assertRaises(TypeError):
            fg.atomic(target, {'bad': object()})
        self.assertFalse(target.exists())
        self.assertFalse(target.with_suffix('.tmp').exists())

        with mock.patch.object(fg.os, 'replace', side_effect=OSError('ENOSPC')):
            with self.assertRaises(OSError):
                fg.atomic(target, {'ok': True})
        self.assertFalse(target.with_suffix('.tmp').exists())

    def test_remove_container_fast_path_and_failure_semantics(self):
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, b'', b'')) as mocked:
            self.assertTrue(fg.remove_container('job1'))
            self.assertEqual(mocked.call_count, 1)
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 1, b'', b'err')):
            self.assertFalse(fg.remove_container('job1'))
        seq = [
            subprocess.CompletedProcess([], 0, b'cid1\n', b''),
            subprocess.CompletedProcess([], 0, b'', b''),
            subprocess.CompletedProcess([], 0, b'', b''),
            subprocess.CompletedProcess([], 0, b'', b''),
        ]
        with mock.patch.object(fg, 'command', side_effect=seq) as mocked:
            self.assertTrue(fg.remove_container('job1'))
            self.assertEqual([c.args[0][:2] for c in mocked.call_args_list],
                             [['docker', 'ps'], ['docker', 'kill'], ['docker', 'rm'], ['docker', 'ps']])
        seq_leftover = [
            subprocess.CompletedProcess([], 0, b'cid1\n', b''),
            subprocess.CompletedProcess([], 0, b'', b''),
            subprocess.CompletedProcess([], 0, b'', b''),
            subprocess.CompletedProcess([], 0, b'cid1\n', b''),
        ]
        with mock.patch.object(fg, 'command', side_effect=seq_leftover):
            self.assertFalse(fg.remove_container('job1'))

    def test_sweep_orphans_single_ps_and_fail_closed(self):
        fg.ACTIVE = 'active1'
        out = b'orphan1\nactive1\norphan1\n\norphan2\n'
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, out, b'')) as cmd, \
                mock.patch.object(fg, 'remove_container', return_value=True) as rm:
            self.assertTrue(fg.sweep_orphans())
        self.assertEqual(cmd.call_count, 1)
        self.assertIn('--format', cmd.call_args.args[0])
        self.assertEqual([c.args[0] for c in rm.call_args_list], ['orphan1', 'orphan2'])

        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 1, b'', b'down')):
            self.assertFalse(fg.sweep_orphans())

        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, b'orphan1\n', b'')), \
                mock.patch.object(fg, 'remove_container', return_value=False):
            self.assertFalse(fg.sweep_orphans())

        # STOP short-circuits sweep_orphans() both before docker ps and before remove_container().
        fg.STOP.set()
        with mock.patch.object(fg, 'command') as cmd:
            self.assertFalse(fg.sweep_orphans())
        cmd.assert_not_called()
        fg.STOP.clear()

        def stop_during_ps(args, timeout=15):
            fg.STOP.set()
            return subprocess.CompletedProcess(args, 0, b'orphan1\n', b'')

        with mock.patch.object(fg, 'command', side_effect=stop_during_ps), \
                mock.patch.object(fg, 'remove_container') as rm:
            self.assertFalse(fg.sweep_orphans())
        rm.assert_not_called()
        fg.STOP.clear()

    def test_publish_filters_entries_and_fails_closed_on_unreadable_dir(self):
        job = self.make_job('1' * 32)
        work = fg.folder(job) / 'scratch' / 'work'
        (work / 'ok.txt').write_text('hello\n', encoding='utf-8')
        (work / '.hidden').write_text('secret', encoding='utf-8')
        (work / '.hiddendir').mkdir()
        (work / '.hiddendir' / 'a.txt').write_text('no', encoding='utf-8')
        (work / 'work.tar.gz').write_text('reserved', encoding='utf-8')
        (work / 'link').symlink_to('/etc/passwd')
        os.mkfifo(work / 'fifo')
        (work / 'sub').mkdir()
        (work / 'sub' / 'nested.txt').write_text('nested', encoding='utf-8')
        fg.publish(job)
        self.assertTrue(job['published_ok'], job)
        self.assertEqual(job['artifacts'], ['ok.txt', 'sub/nested.txt', 'work.tar.gz'])
        self.assertEqual(job['artifacts_skipped'], 5)
        with tarfile.open(fg.folder(job) / 'work.tar.gz', 'r:gz') as tar:
            self.assertEqual(sorted(tar.getnames()), ['ok.txt', 'sub/nested.txt'])

        # Unreadable subdirectory must fail closed instead of silently omitting files.
        job2 = self.make_job('2' * 32)
        work2 = fg.folder(job2) / 'scratch' / 'work'
        locked = work2 / 'locked'
        locked.mkdir()
        (locked / 'inside.txt').write_text('nope', encoding='utf-8')
        locked.chmod(0o000)
        self.addCleanup(lambda: locked.exists() and locked.chmod(0o700))
        if os.geteuid() == 0:
            real_walk = os.walk
            def fake_walk(top, followlinks=False, onerror=None):
                if onerror:
                    onerror(PermissionError(13, 'Permission denied', str(locked)))
                return real_walk(top, followlinks=followlinks, onerror=onerror)
            with mock.patch.object(fg.os, 'walk', side_effect=fake_walk):
                fg.publish(job2)
        else:
            fg.publish(job2)
        self.assertFalse(job2['published_ok'])
        self.assertEqual(job2['publication_error']['code'], 'storage_error')
        self.assertFalse((fg.folder(job2) / 'published').exists())

        # Non-UTF-8 surrogate-escaped filenames (possible on Linux) fail publication cleanly without crashing worker.
        job3 = self.make_job('a' * 32)
        work3 = fg.folder(job3) / 'scratch' / 'work'
        fake_walk_entries = [(str(work3), [], ['bad\udcffname.txt'])]
        fake_st = os.stat_result((0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(fg.os, 'walk', return_value=fake_walk_entries), \
                mock.patch.object(Path, 'lstat', return_value=fake_st):
            fg.publish(job3)
        self.assertFalse(job3['published_ok'])
        self.assertEqual(job3['publication_error']['code'], 'storage_error')
        self.assertFalse((fg.folder(job3) / 'published').exists())
        self.assertFalse((fg.folder(job3) / 'work.tar.gz.tmp').exists())

    def test_publish_fstat_skip_leaves_no_orphan_file(self):
        job = self.make_job('3' * 32)
        work = fg.folder(job) / 'scratch' / 'work'
        (work / 'swap.txt').write_text('data', encoding='utf-8')
        fake_st = os.stat_result((0o010644, 0, 0, 1, 0, 0, 0, 0, 0, 0))  # S_IFIFO
        with mock.patch.object(fg.os, 'fstat', return_value=fake_st):
            fg.publish(job)
        self.assertTrue(job['published_ok'])
        self.assertEqual(job['artifacts'], ['work.tar.gz'])
        self.assertEqual(job['artifacts_skipped'], 1)
        self.assertFalse((fg.folder(job) / 'published' / 'swap.txt').exists())

    def test_publish_enforces_raw_and_tar_cap_and_cleans_up(self):
        fg.TAR_CAP = 1024
        job = self.make_job('4' * 32)
        (fg.folder(job) / 'scratch' / 'work' / 'big.bin').write_bytes(b'x' * 2048)
        fg.publish(job)
        self.assertFalse(job['published_ok'])
        self.assertTrue(job['artifacts_truncated'])
        self.assertEqual(job['publication_error']['code'], 'artifact_limit')
        self.assertFalse((fg.folder(job) / 'published').exists())
        self.assertFalse((fg.folder(job) / 'work.tar.gz.tmp').exists())

        # File smaller than TAR_CAP, but PAX tar headers + padding exceed TAR_CAP via LimitedWriter.
        job2 = self.make_job('5' * 32)
        (fg.folder(job2) / 'scratch' / 'work' / 'small.bin').write_bytes(b'y' * 100)
        fg.publish(job2)
        self.assertFalse(job2['published_ok'])
        self.assertTrue(job2['artifacts_truncated'])
        self.assertEqual(job2['publication_error']['code'], 'artifact_limit')
        self.assertFalse((fg.folder(job2) / 'published').exists())
        self.assertFalse((fg.folder(job2) / 'work.tar.gz.tmp').exists())

    def test_finish_clears_stale_cleanup_pending_reason(self):
        job = self.make_job('6' * 32)
        job['reason'] = {'code': 'cleanup_pending'}
        with fg.CV:
            fg.finish(job, 'succeeded', None)
        self.assertNotIn('reason', job)
        saved = json.loads((fg.folder(job) / 'job.json').read_text(encoding='utf-8'))
        self.assertNotIn('reason', saved)
        audit_line = json.loads(fg.AUDIT.read_text(encoding='utf-8').splitlines()[-1])
        self.assertIsNone(audit_line['reason'])

    def test_execute_skips_start_when_stopped_and_clears_cleanup_pending(self):
        ok_proc = subprocess.CompletedProcess([], 0, b'', b'')
        job = self.make_job('7' * 32)
        fg.STOP.set()
        with mock.patch.object(fg, 'command', return_value=ok_proc) as cmd, \
                mock.patch.object(fg, 'remove_container', return_value=True) as rm, \
                mock.patch.object(fg.subprocess, 'Popen') as popen:
            fg.execute(job)
        cmd.assert_not_called()
        rm.assert_not_called()
        popen.assert_not_called()
        self.assertEqual(job['state'], 'cancelled')
        self.assertEqual(job['reason'], {'code': 'cancelled'})
        fg.STOP.clear()

        # STOP during docker create skips docker cp and docker start, but still removes the created container.
        job_mid = self.make_job('a' * 32)
        cmds = []

        def stop_on_create(args, timeout=15):
            cmds.append(args[:2])
            fg.STOP.set()
            return ok_proc

        with mock.patch.object(fg, 'command', side_effect=stop_on_create), \
                mock.patch.object(fg, 'remove_container', return_value=True) as rm_mid, \
                mock.patch.object(fg.subprocess, 'Popen') as popen_mid:
            fg.execute(job_mid)
        self.assertEqual(cmds, [['docker', 'create']])
        rm_mid.assert_called_once_with(job_mid['job_id'])
        popen_mid.assert_not_called()
        self.assertEqual(job_mid['state'], 'cancelled')
        fg.STOP.clear()

        # Transient remove_container failure sets cleanup_pending, then clears on success.
        job2 = self.make_job('8' * 32)
        pipe = io.BufferedReader(io.BytesIO(b'hello\n'))
        fake_proc = mock.Mock()
        fake_proc.stdout = pipe
        fake_proc.poll.return_value = 0
        fake_proc.returncode = 0
        fake_proc.wait.return_value = 0
        rm_results = iter([False, True])
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=fake_proc), \
                mock.patch.object(fg, 'remove_container', side_effect=lambda _jid: next(rm_results)), \
                mock.patch.object(fg.time, 'sleep'):
            fg.execute(job2)
        self.assertEqual(job2['state'], 'succeeded')
        self.assertTrue(job2['execution_ok'])
        self.assertNotIn('reason', job2)
        self.assertTrue(pipe.closed)

    def test_execute_timeout_cancel_during_publish_and_log_error(self):
        ok_proc = subprocess.CompletedProcess([], 0, b'', b'')
        # 1. Timeout path kills hung proc and closes stdout.
        job = self.make_job('9' * 32, timeout=1)
        pipe = io.BufferedReader(io.BytesIO(b''))
        fake_proc = mock.Mock()
        fake_proc.stdout = pipe
        fake_proc.poll.return_value = None
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(['docker'], 10), 0]
        ticks = iter([0.0, 2.0])
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=fake_proc), \
                mock.patch.object(fg, 'remove_container', return_value=True), \
                mock.patch.object(fg.time, 'monotonic', side_effect=lambda: next(ticks)):
            fg.execute(job)
        self.assertEqual(job['state'], 'timed_out')
        self.assertEqual(job['reason'], {'code': 'timed_out'})
        fake_proc.kill.assert_called_once()
        self.assertTrue(pipe.closed)

        # 2. Cancel arriving during publish clears execution_ok and marks cancelled.
        job2 = self.make_job('b' * 32)
        pipe2 = io.BufferedReader(io.BytesIO(b'ok\n'))
        fake_proc2 = mock.Mock()
        fake_proc2.stdout = pipe2
        fake_proc2.poll.return_value = 0
        fake_proc2.returncode = 0
        fake_proc2.wait.return_value = 0
        def cancel_during_publish(j):
            j['published_ok'] = True
            with fg.CV:
                j['cancel_requested'] = True
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=fake_proc2), \
                mock.patch.object(fg, 'remove_container', return_value=True), \
                mock.patch.object(fg, 'publish', side_effect=cancel_during_publish):
            fg.execute(job2)
        self.assertEqual(job2['state'], 'cancelled')
        self.assertFalse(job2['execution_ok'])

        # 3. Log write OSError drains pipe, closes stdout, and fails a zero-exit job with storage_error.
        job3 = self.make_job('c' * 32)
        pipe3 = io.BufferedReader(io.BytesIO(b'line1\nline2\n'))
        fake_proc3 = mock.Mock()
        fake_proc3.stdout = pipe3
        fake_proc3.poll.return_value = 0
        fake_proc3.returncode = 0
        fake_proc3.wait.return_value = 0
        # Make log path a directory so opening it for writing raises IsADirectoryError (OSError).
        (fg.folder(job3) / 'log').unlink()
        (fg.folder(job3) / 'log').mkdir()
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=fake_proc3), \
                mock.patch.object(fg, 'remove_container', return_value=True):
            fg.execute(job3)
        self.assertEqual(job3['state'], 'failed')
        self.assertEqual(job3['reason'], {'code': 'storage_error'})
        self.assertTrue(pipe3.closed)

    def test_janitor_expires_jobs_and_survives_io_error(self):
        expired = self.make_job('d' * 32, state='succeeded')
        expired['expires_at'] = time.time() - 10
        active = self.make_job('e' * 32, state='running')
        active['expires_at'] = time.time() - 10
        fg.ACTIVE = active['job_id']
        fg.KEYS['old-key'] = {'job_id': expired['job_id'], 'expires_at': time.time() - 10}
        fg.KEYS['live-key'] = {'job_id': active['job_id'], 'expires_at': time.time() + 1000}

        waits = iter([False, False, True])
        atomic_calls = []
        real_atomic = fg.atomic
        def flaky_atomic(path, val):
            atomic_calls.append(dict(val))
            if len(atomic_calls) == 1:
                raise OSError('disk full')
            return real_atomic(path, val)

        err_buf = io.StringIO()
        with mock.patch.object(fg.STOP, 'wait', side_effect=lambda _t: next(waits)), \
                mock.patch.object(fg, 'atomic', side_effect=flaky_atomic), \
                mock.patch.object(fg, 'sweep_orphans', return_value=True) as sweep, \
                contextlib.redirect_stderr(err_buf):
            fg.janitor()
        self.assertIn('janitor error: disk full', err_buf.getvalue())
        self.assertNotIn(expired['job_id'], fg.JOBS)
        self.assertFalse(fg.folder(expired).exists())
        self.assertIn(active['job_id'], fg.JOBS)
        self.assertNotIn('old-key', fg.KEYS)
        self.assertIn('live-key', fg.KEYS)
        # First cycle failed atomic() on expired key; second cycle had no more key changes and survived.
        self.assertEqual(len(atomic_calls), 1)
        self.assertGreaterEqual(sweep.call_count, 1)

    def test_load_state_reconciles_interrupted_jobs_and_preserves_newer_keys(self):
        now = time.time()
        older = self.make_job('1' * 32, state='running', key='shared-key')
        older['created_at'] = now - 90000
        fg.save(older)
        queued = self.make_job('2' * 32, state='queued', key='only-in-job')
        queued['created_at'] = now - 100
        fg.save(queued)
        fg.atomic(fg.ROOT / 'idempotency.json', {
            'shared-key': {'job_id': 'f' * 32, 'expires_at': now + 80000},
        })
        fg.JOBS.clear()
        fg.KEYS.clear()
        fg.load_state()
        self.assertEqual(fg.JOBS[older['job_id']]['state'], 'failed')
        self.assertEqual(fg.JOBS[older['job_id']]['reason'], {'code': 'gateway_restart'})
        self.assertEqual(fg.JOBS[queued['job_id']]['state'], 'failed')
        self.assertEqual(fg.JOBS[queued['job_id']]['reason'], {'code': 'gateway_restart'})
        self.assertEqual(fg.KEYS['shared-key']['job_id'], 'f' * 32)
        self.assertEqual(fg.KEYS['only-in-job']['job_id'], queued['job_id'])
        persisted_keys = json.loads((fg.ROOT / 'idempotency.json').read_text(encoding='utf-8'))
        self.assertEqual(persisted_keys['only-in-job']['job_id'], queued['job_id'])
        self.assertEqual(persisted_keys['shared-key']['job_id'], 'f' * 32)

    def test_load_state_cleans_crash_remnants_and_skips_expired_job_keys(self):
        now = time.time()
        expired_job = self.make_job('3' * 32, state='succeeded', key='ancient-key')
        expired_job['created_at'] = now - 90000
        fg.save(expired_job)
        (fg.folder(expired_job) / 'job.tmp').write_text('partial', encoding='utf-8')
        (fg.folder(expired_job) / 'work.tar.gz.tmp').write_bytes(b'partial')
        (fg.ROOT / 'idempotency.tmp').write_text('partial', encoding='utf-8')
        orphan_dir = fg.ROOT / 'jobs' / ('4' * 32)
        (orphan_dir / 'scratch' / 'work').mkdir(parents=True)
        broken_link_dir = fg.ROOT / 'jobs' / ('5' * 32)
        broken_link_dir.mkdir()
        (broken_link_dir / 'job.json').symlink_to(self.tmp / 'missing-job.json')
        keep_dir = fg.ROOT / 'jobs' / 'not-a-job-id'
        keep_dir.mkdir()

        fg.JOBS.clear()
        fg.KEYS.clear()
        fg.load_state()
        self.assertIn(expired_job['job_id'], fg.JOBS)
        self.assertNotIn('ancient-key', fg.KEYS)
        self.assertFalse((fg.ROOT / 'idempotency.json').exists())
        self.assertFalse((fg.ROOT / 'idempotency.tmp').exists())
        self.assertFalse((fg.folder(expired_job) / 'job.tmp').exists())
        self.assertFalse((fg.folder(expired_job) / 'work.tar.gz.tmp').exists())
        self.assertFalse(orphan_dir.exists())
        self.assertTrue(broken_link_dir.exists())
        self.assertTrue(keep_dir.exists())

    def test_atomic_preserves_original_error_when_unlink_fails(self):
        target = self.tmp / 'state.json'
        with mock.patch.object(fg.os, 'replace', side_effect=OSError('replace failed')), \
                mock.patch.object(Path, 'unlink', side_effect=PermissionError('rofs')):
            with self.assertRaisesRegex(OSError, 'replace failed'):
                fg.atomic(target, {'ok': True})

    def test_sweep_orphans_releases_cv_and_protects_newly_active_job(self):
        entered = threading.Event()
        release = threading.Event()

        def slow_ps(args, timeout=15):
            entered.set()
            release.wait(timeout=5)
            return subprocess.CompletedProcess(args, 0, b'newly-active\norphan1\n', b'')

        result_holder = []
        with mock.patch.object(fg, 'command', side_effect=slow_ps), \
                mock.patch.object(fg, 'remove_container', return_value=True) as rm:
            t = threading.Thread(target=lambda: result_holder.append(fg.sweep_orphans()))
            t.start()
            self.assertTrue(entered.wait(timeout=5))
            # CV must not be held while docker ps is running; worker can claim newly-active.
            acquired = fg.CV.acquire(timeout=1)
            self.assertTrue(acquired)
            try:
                fg.ACTIVE = 'newly-active'
            finally:
                fg.CV.release()
            release.set()
            t.join(timeout=5)
        self.assertEqual(result_holder, [True])
        self.assertEqual([c.args[0] for c in rm.call_args_list], ['orphan1'])

    def test_publish_mkdir_error_fdopen_leak_guard_and_unlink_failure(self):
        # dest.mkdir() OSError is handled inside publish() without raising.
        job = self.make_job('1' * 32)
        (fg.folder(job) / 'published').write_text('not-a-dir', encoding='utf-8')
        fg.publish(job)
        self.assertFalse(job['published_ok'])
        self.assertEqual(job['publication_error']['code'], 'storage_error')

        # If os.fdopen fails, the raw descriptor opened by os.open must still be closed.
        job2 = self.make_job('2' * 32)
        (fg.folder(job2) / 'scratch' / 'work' / 'a.txt').write_text('hello', encoding='utf-8')
        opened = []
        closed = []
        real_open = os.open
        real_close = os.close

        def track_open(p, flags, *args, **kwargs):
            fd = real_open(p, flags, *args, **kwargs)
            if str(p).endswith('a.txt'):
                opened.append(fd)
            return fd

        def track_close(fd):
            closed.append(fd)
            return real_close(fd)

        with mock.patch.object(fg.os, 'open', side_effect=track_open), \
                mock.patch.object(fg.os, 'close', side_effect=track_close), \
                mock.patch.object(fg.os, 'fdopen', side_effect=OSError('fdopen boom')):
            fg.publish(job2)
        self.assertEqual(len(opened), 1)
        self.assertIn(opened[0], closed)
        self.assertFalse(job2['published_ok'])
        self.assertEqual(job2['publication_error']['code'], 'storage_error')

    def test_execute_unstarted_reader_closes_stdout_and_cleanup_pending_saves_once(self):
        ok_proc = subprocess.CompletedProcess([], 0, b'', b'')
        # 1. Thread.start failure must close proc.stdout and finish cleanly without join() error.
        job = self.make_job('3' * 32)
        pipe = io.BufferedReader(io.BytesIO(b'hi\n'))
        fake_proc = mock.Mock()
        fake_proc.stdout = pipe
        fake_proc.poll.return_value = 0
        fake_proc.returncode = 0
        fake_proc.wait.return_value = 0
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=fake_proc), \
                mock.patch.object(fg, 'remove_container', return_value=True), \
                mock.patch.object(fg.threading.Thread, 'start', side_effect=RuntimeError('no threads')):
            fg.execute(job)
        self.assertTrue(pipe.closed)
        self.assertEqual(job['state'], 'failed')
        self.assertEqual(job['reason'], {'code': 'docker_error'})

        # 2. Repeated remove_container failure only saves cleanup_pending once, and tolerates transient save OSError.
        job2 = self.make_job('4' * 32)
        fg.LOG_CAP = 5
        pipe2 = io.BufferedReader(io.BytesIO(b'1234567890abcdef'))
        fake_proc2 = mock.Mock()
        fake_proc2.stdout = pipe2
        fake_proc2.poll.return_value = 0
        fake_proc2.returncode = 0
        fake_proc2.wait.return_value = 0
        rm_seq = iter([False, False, False, True])
        save_reasons = []
        real_save = fg.save

        def flaky_save(j):
            save_reasons.append(j.get('reason'))
            if len(save_reasons) == 1:
                raise OSError('transient disk hiccup')
            return real_save(j)

        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=fake_proc2), \
                mock.patch.object(fg, 'remove_container', side_effect=lambda _jid: next(rm_seq)), \
                mock.patch.object(fg, 'save', side_effect=flaky_save), \
                mock.patch.object(fg.time, 'sleep'):
            fg.execute(job2)
        self.assertEqual(job2['state'], 'succeeded')
        self.assertEqual(job2['log_size'], 5)
        self.assertTrue(job2['log_truncated'])
        self.assertEqual((fg.folder(job2) / 'log').read_bytes(), b'12345')
        # First failed save retried once on second False, skipped on third False, then final finish save cleared reason.
        self.assertEqual(save_reasons, [{'code': 'cleanup_pending'}, {'code': 'cleanup_pending'}, None])

    def test_worker_fails_closed_on_start_save_error(self):
        job = self.make_job('5' * 32, state='queued')
        fg.QUEUE.append(job['job_id'])
        err_buf = io.StringIO()
        with mock.patch.object(fg, 'save', side_effect=OSError('disk full')), \
                contextlib.redirect_stderr(err_buf):
            fg.worker()
        self.assertIn('worker stopped: disk full', err_buf.getvalue())
        self.assertEqual(fg.ACTIVE, job['job_id'])
        self.assertEqual(job['state'], 'queued')

    def test_janitor_cleans_nested_readonly_dirs_and_retries_failed_sweep(self):
        expired = self.make_job('6' * 32, state='succeeded')
        expired['expires_at'] = time.time() - 10
        locked = fg.folder(expired) / 'scratch' / 'work' / 'locked'
        sub = locked / 'sub'
        sub.mkdir(parents=True)
        (sub / 'f.txt').write_text('secret', encoding='utf-8')
        sub.chmod(0o000)
        locked.chmod(0o000)
        self.addCleanup(lambda: (locked.exists() and locked.chmod(0o700), sub.exists() and sub.chmod(0o700)))

        waits = iter([False, False, False, True])
        sweeps = iter([False, True])
        sweep_calls = 0

        def flaky_sweep():
            nonlocal sweep_calls
            sweep_calls += 1
            return next(sweeps)

        with mock.patch.object(fg.STOP, 'wait', side_effect=lambda _t: next(waits)), \
                mock.patch.object(fg, 'sweep_orphans', side_effect=flaky_sweep), \
                mock.patch.object(fg.time, 'monotonic', side_effect=[100.0, 110.0, 120.0]):
            fg.janitor()
        self.assertFalse(fg.folder(expired).exists())
        self.assertNotIn(expired['job_id'], fg.JOBS)
        # First sweep failed (retried on cycle 2 and succeeded); cycle 3 skipped because <3600s elapsed.
        self.assertEqual(sweep_calls, 2)

    def test_rmtree_unlocks_readonly_root_and_preserves_symlink_target(self):
        outside = self.tmp / 'outside.txt'
        outside.write_text('keep', encoding='utf-8')
        outside.chmod(0o644)
        victim = self.tmp / 'victim'
        sub = victim / 'sub'
        sub.mkdir(parents=True)
        (sub / 'f.txt').write_text('x', encoding='utf-8')
        (victim / 'escape').symlink_to(outside)
        sub.chmod(0o000)
        victim.chmod(0o000)
        self.addCleanup(lambda: (victim.exists() and victim.chmod(0o700), sub.exists() and sub.chmod(0o700)))

        if os.geteuid() == 0:
            real_rmtree = fg.shutil.rmtree
            first = {'n': 0}

            def fail_once(p, *args, **kwargs):
                first['n'] += 1
                if first['n'] == 1:
                    raise PermissionError(13, 'Permission denied', str(p))
                return real_rmtree(p, *args, **kwargs)

            with mock.patch.object(fg.shutil, 'rmtree', side_effect=fail_once):
                fg._rmtree(victim)
        else:
            fg._rmtree(victim)

        self.assertFalse(victim.exists())
        self.assertEqual(outside.read_text(encoding='utf-8'), 'keep')
        self.assertEqual(outside.stat().st_mode & 0o777, 0o644)

    def test_main_validates_port_and_handles_lock_contention(self):
        import fcntl
        fg.PORT = 0
        with mock.patch.dict(os.environ, {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}):
            with self.assertRaisesRegex(SystemExit, 'Invalid port'):
                fg.main()
        fg.PORT = 65536
        with mock.patch.dict(os.environ, {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}):
            with self.assertRaisesRegex(SystemExit, 'Invalid port'):
                fg.main()

        fg.PORT = 9494
        lock_file = (fg.ROOT / 'gateway.lock').open('a', encoding='utf-8')
        self.addCleanup(lock_file.close)
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.dict(os.environ, {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}):
            with self.assertRaisesRegex(SystemExit, 'Another fleet-gateway instance'):
                fg.main()

    def test_main_sets_stop_on_serve_forever_exception(self):
        fg.PORT = 9494
        fake_server = mock.Mock()
        fake_server.serve_forever.side_effect = RuntimeError('serve failed')
        with mock.patch.dict(os.environ, {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}), \
                mock.patch.object(fg, 'ThreadingHTTPServer', return_value=fake_server), \
                mock.patch.object(fg, 'sweep_orphans', return_value=True), \
                mock.patch.object(fg.signal, 'signal'), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, 'serve failed'):
                fg.main()
        self.assertTrue(fg.STOP.is_set())
        fake_server.server_close.assert_called_once()

    def test_audit_symlink_fifo_mode_and_rotation_safety(self):
        job = self.make_job('1' * 32, state='succeeded')
        # 1. Normal audit creates file with restricted 0600 permissions and survives copytruncate rotation.
        fg.audit('accepted', job)
        self.assertEqual(fg.AUDIT.stat().st_mode & 0o077, 0)
        with fg.AUDIT.open('r+b') as fh:
            fh.truncate(0)
        fg.audit('finished', job)
        raw_after = fg.AUDIT.read_bytes()
        self.assertFalse(raw_after.startswith(b'\x00'))
        self.assertEqual(json.loads(raw_after.decode('utf-8'))['event'], 'finished')

        # 2. Existing symlink, dangling symlink, FIFO, and directory at AUDIT are all refused safely.
        target = self.tmp / 'audit_target.txt'
        target.write_text('untouched', encoding='utf-8')
        dangling_target = self.tmp / 'audit_dangling_target.txt'
        audit_dir = self.tmp / 'audit_dir'
        audit_dir.mkdir()
        audit_fifo = self.tmp / 'audit_fifo'
        os.mkfifo(audit_fifo)

        for label, path in (
            ('symlink', self.tmp / 'audit_link'),
            ('dangling', self.tmp / 'audit_dangling'),
            ('fifo', audit_fifo),
            ('dir', audit_dir),
        ):
            if label == 'symlink':
                path.symlink_to(target)
            elif label == 'dangling':
                path.symlink_to(dangling_target)
            with self.subTest(label=label):
                fg.AUDIT = path
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    fg.audit('finished', job)
                self.assertIn('audit error:', err_buf.getvalue())
        self.assertEqual(target.read_text(encoding='utf-8'), 'untouched')
        self.assertFalse(dangling_target.exists())

    def test_atomic_refuses_symlink_and_fifo_tmp_and_sets_0600(self):
        target = self.tmp / 'state.json'
        fg.atomic(target, {'ok': True})
        self.assertEqual(target.stat().st_mode & 0o077, 0)

        outside = self.tmp / 'outside.txt'
        outside.write_text('keep', encoding='utf-8')
        tmp_path = target.with_suffix('.tmp')
        tmp_path.symlink_to(outside)
        with self.assertRaises(OSError):
            fg.atomic(target, {'overwrite': True})
        self.assertEqual(outside.read_text(encoding='utf-8'), 'keep')
        self.assertTrue(tmp_path.is_symlink())
        tmp_path.unlink()

        os.mkfifo(tmp_path)
        with self.assertRaises(OSError):
            fg.atomic(target, {'fifo': True})
        self.assertTrue(tmp_path.exists())

    def test_load_state_hardening_symlinks_fifo_and_job_id_mismatch(self):
        # 1. Symlinked WORKER_ROOT returns early before touching idempotency.tmp or idempotency.json.
        outside = self.tmp / 'sym_root_real'
        outside.mkdir()
        (outside / 'idempotency.tmp').write_text('keep-tmp', encoding='utf-8')
        (outside / 'idempotency.json').write_text('{"k": {"job_id": "x", "expires_at": 9999999999}}', encoding='utf-8')
        sym_root = self.tmp / 'sym_root_link'
        sym_root.symlink_to(outside)
        fg.RAW_ROOT = sym_root
        fg.ROOT = sym_root.resolve()
        fg.load_state()
        self.assertTrue((outside / 'idempotency.tmp').exists())
        self.assertEqual(fg.KEYS, {})

        # Reset to normal root.
        fg.RAW_ROOT = self.tmp / 'data2'
        fg.ROOT = fg.RAW_ROOT
        (fg.ROOT / 'jobs').mkdir(parents=True)

        # 2. Symlinked idempotency.json fails closed; symlinked idempotency.tmp is preserved.
        outside_file = self.tmp / 'outside_keys.json'
        outside_file.write_text('{}', encoding='utf-8')
        (fg.ROOT / 'idempotency.tmp').symlink_to(outside_file)
        (fg.ROOT / 'idempotency.json').symlink_to(outside_file)
        with self.assertRaises(OSError):
            fg.load_state()
        self.assertTrue((fg.ROOT / 'idempotency.tmp').is_symlink())
        (fg.ROOT / 'idempotency.json').unlink()

        # Non-dict idempotency.json raises ValueError.
        (fg.ROOT / 'idempotency.json').write_text('["not-dict"]', encoding='utf-8')
        with self.assertRaises(ValueError):
            fg.load_state()
        (fg.ROOT / 'idempotency.json').unlink()

        # 3. FIFO at job.json does not hang or delete job dir; mismatched job_id is ignored.
        fifo_dir = fg.ROOT / 'jobs' / ('1' * 32)
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / 'job.json')

        bad_id_dir = fg.ROOT / 'jobs' / ('2' * 32)
        bad_id_dir.mkdir()
        (bad_id_dir / 'job.json').write_text(
            json.dumps({'job_id': '../../escape', 'state': 'succeeded', 'created_at': time.time()}),
            encoding='utf-8',
        )

        fg.load_state()
        self.assertTrue(fifo_dir.exists())
        self.assertEqual(fg.JOBS, {})

    def test_main_refuses_symlink_and_fifo_gateway_lock_and_audit(self):
        fg.PORT = 9494
        env = {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}

        # 1. Dangling symlink and FIFO at gateway.lock are refused without creating symlink target.
        dangling_target = self.tmp / 'lock_dangling_target'
        lock_path = fg.ROOT / 'gateway.lock'
        lock_path.symlink_to(dangling_target)
        with mock.patch.dict(os.environ, env):
            with self.assertRaisesRegex(SystemExit, 'Cannot open'):
                fg.main()
        self.assertFalse(dangling_target.exists())
        lock_path.unlink()

        os.mkfifo(lock_path)
        with mock.patch.dict(os.environ, env):
            with self.assertRaisesRegex(SystemExit, 'regular file'):
                fg.main()
        lock_path.unlink()

        # 2. Symlink, FIFO, and directory at AUDIT are refused at startup.
        audit_dir = self.tmp / 'startup_audit_dir'
        audit_dir.mkdir()
        audit_fifo = self.tmp / 'startup_audit_fifo'
        os.mkfifo(audit_fifo)
        audit_link = self.tmp / 'startup_audit_link'
        audit_link.symlink_to(self.tmp / 'missing_audit')
        for bad_audit in (audit_link, audit_fifo, audit_dir):
            with self.subTest(bad_audit=bad_audit.name):
                fg.AUDIT = bad_audit
                with mock.patch.dict(os.environ, env):
                    with self.assertRaisesRegex(SystemExit, 'FLEET_GATEWAY_AUDIT'):
                        fg.main()

    def test_publish_reserves_work_tar_gz_dir_normalizes_tar_and_guards_tmp_symlink(self):
        job = self.make_job('a' * 32)
        work = fg.folder(job) / 'scratch' / 'work'
        (work / 'work.tar.gz').mkdir()
        (work / 'work.tar.gz' / 'hidden_inside.txt').write_text('no', encoding='utf-8')
        (work / 'caf\u00e9.txt').write_text('bonjour\n', encoding='utf-8')
        fg.publish(job)
        self.assertTrue(job['published_ok'], job)
        self.assertEqual(job['artifacts'], ['caf\u00e9.txt', 'work.tar.gz'])
        self.assertEqual(job['artifacts_skipped'], 1)
        with tarfile.open(fg.folder(job) / 'work.tar.gz', 'r:gz', encoding='utf-8') as tar:
            members = tar.getmembers()
            self.assertEqual([m.name for m in members], ['caf\u00e9.txt'])
            self.assertEqual((members[0].uid, members[0].gid, members[0].uname, members[0].gname, members[0].mode),
                             (0, 0, '', '', 0o444))

        # Pre-existing symlink at work.tar.gz.tmp must fail publication safely without clobbering target.
        job2 = self.make_job('b' * 32)
        (fg.folder(job2) / 'scratch' / 'work' / 'ok.txt').write_text('ok', encoding='utf-8')
        outside = self.tmp / 'tar_target.bin'
        outside.write_bytes(b'preserve')
        tar_tmp = fg.folder(job2) / 'work.tar.gz.tmp'
        tar_tmp.symlink_to(outside)
        fg.publish(job2)
        self.assertFalse(job2['published_ok'])
        self.assertEqual(job2['publication_error']['code'], 'storage_error')
        self.assertEqual(outside.read_bytes(), b'preserve')
        self.assertTrue(tar_tmp.is_symlink())


class GatewayHttpTest(GatewayTestBase):
    def setUp(self):
        super().setUp()
        self.health_state = {
            'ok': True, 'workers': [{'state': 'idle', 'job_id': None}],
            'queue_length': 0, 'docker_ok': True, 'image_ok': True,
            'disk_free_bytes': 10**9, 'version': fg.VERSION,
        }
        p_health = mock.patch.object(fg, 'health', side_effect=lambda: dict(self.health_state))
        p_whois = mock.patch.object(fg, 'whois', return_value={'status': 'unavailable'})
        p_health.start()
        p_whois.start()
        self.addCleanup(p_health.stop)
        self.addCleanup(p_whois.stop)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), SilentHandler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            hdrs = dict(headers or {})
            if isinstance(body, (dict, list)):
                raw = json.dumps(body).encode()
                hdrs.setdefault('Content-Type', 'application/json')
            elif isinstance(body, bytes):
                raw = body
            else:
                raw = None
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data, dict(resp.getheaders())
        finally:
            conn.close()

    def raw_request(self, payload: bytes):
        with socket.create_connection(('127.0.0.1', self.port), timeout=10) as sock:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                chunks.append(part)
        head, _, body = b''.join(chunks).partition(b'\r\n\r\n')
        status = int(head.splitlines()[0].split()[1])
        return status, body

    def test_post_validation_and_error_responses(self):
        status, _, _ = self.req('POST', '/other', {'script': 'true'})
        self.assertEqual(status, 404)

        # Transfer-Encoding (chunked or empty), missing/duplicate/bad Content-Length, truncated body.
        for raw in (
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding:\r\nContent-Length: 2\r\n\r\n{}',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\n\r\n',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1_0\r\n\r\n0123456789',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\n\r\nhello',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\n{"script":"x"}',
        ):
            with self.subTest(raw=raw):
                code, _ = self.raw_request(raw)
                self.assertEqual(code, 400)

        code, _ = self.raw_request(
            f'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {1024**2 + 1}\r\n\r\n'.encode()
        )
        self.assertEqual(code, 413)

        for payload in (
            b'\xff\xfe',
            b'{bad',
            b'["not", "dict"]',
            {'script': '   '},
            {'script': 123},
            {'script': 'true', 'job_type': None},
            {'script': 'true', 'job_type': 'python'},
            {'script': 'true', 'timeout_seconds': 0},
            {'script': 'true', 'timeout_seconds': 3601},
            {'script': 'true', 'timeout_seconds': True},
            {'script': 'true', 'timeout_seconds': 1.5},
            {'script': 'true', 'timeout_seconds': None},
            {'script': 'true', 'idempotency_key': ''},
            {'script': 'true', 'idempotency_key': 'k' * 257},
            {'script': 'true', 'idempotency_key': 123},
        ):
            with self.subTest(payload=payload):
                status, _, _ = self.req('POST', '/jobs', payload)
                self.assertEqual(status, 400)

    def test_post_unhealthy_queue_full_and_storage_error_rollback(self):
        self.health_state['ok'] = False
        status, data, hdrs = self.req('POST', '/jobs', {'script': 'true'})
        self.assertEqual(status, 503)
        self.assertEqual(hdrs.get('Retry-After'), '5')
        self.assertEqual(json.loads(data)['error'], 'worker_unavailable')
        self.health_state['ok'] = True

        # Storage error during persistence must roll back KEYS and job folder cleanly.
        with mock.patch.object(fg, 'save', side_effect=OSError('ENOSPC')):
            status, data, _ = self.req('POST', '/jobs', {'script': 'true', 'idempotency_key': 'rollback-k'})
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(data)['error'], 'storage_error')
        self.assertNotIn('rollback-k', fg.KEYS)
        self.assertEqual(len(fg.JOBS), 0)
        self.assertEqual(len(fg.QUEUE), 0)
        self.assertEqual(list((fg.ROOT / 'jobs').iterdir()), [])

        # Fill queue to CAPACITY=2, then 3rd returns 429 while idempotent replay still returns 202.
        s1, d1, _ = self.req('POST', '/jobs', {'script': 'echo 1', 'idempotency_key': 'k1'})
        s2, _, _ = self.req('POST', '/jobs', {'script': 'echo 2'})
        self.assertEqual((s1, s2), (202, 202))
        s3, _, hdrs3 = self.req('POST', '/jobs', {'script': 'echo 3'})
        self.assertEqual(s3, 429)
        self.assertEqual(hdrs3.get('Retry-After'), '5')
        s_dup, d_dup, _ = self.req('POST', '/jobs', {'script': 'echo 1', 'idempotency_key': 'k1'})
        self.assertEqual(s_dup, 202)
        self.assertEqual(json.loads(d_dup)['job_id'], json.loads(d1)['job_id'])

    def test_auth_and_secret_boundaries(self):
        spoof = {'X-Forwarded-For': '1.2.3.4', 'Forwarded': 'for=1.2.3.4', 'X-Real-IP': '1.2.3.4'}
        status, data, _ = self.req('GET', '/whoami', headers=spoof)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)['caller_ip'], '127.0.0.1')

        status, data, _ = self.req('POST', '/jobs', {
            'script': 'echo SUPER_SECRET_SCRIPT_VALUE',
            'idempotency_key': 'SUPER_SECRET_IDEM_KEY',
        }, headers=spoof)
        self.assertEqual(status, 202)
        jid = json.loads(data)['job_id']

        status, data, _ = self.req('GET', f'/jobs/{jid}')
        self.assertEqual(status, 200)
        body = json.loads(data)
        self.assertEqual(body['caller']['ip'], '127.0.0.1')
        self.assertNotIn('manifest', body)
        self.assertNotIn('idempotency_key', body)

        audit_text = fg.AUDIT.read_text(encoding='utf-8')
        self.assertNotIn('SUPER_SECRET_SCRIPT_VALUE', audit_text)
        self.assertNotIn('SUPER_SECRET_IDEM_KEY', audit_text)

        # Manifest boundary + vanished artifact file must return 404 expired (not unhandled 500).
        job = fg.JOBS[jid]
        job['manifest'] = {'vanished.txt': 'published/vanished.txt'}
        for bad_path, expected_err in (
            (f'/jobs/{jid}/artifacts/..%2Fjob.json', 'not_in_manifest'),
            (f'/jobs/{jid}/artifacts/task.sh', 'not_in_manifest'),
            (f'/jobs/{jid}/artifacts/vanished.txt', 'expired'),
        ):
            with self.subTest(path=bad_path):
                code, raw, _ = self.req('GET', bad_path)
                self.assertEqual(code, 404)
                self.assertEqual(json.loads(raw)['error'], expected_err)

    def test_log_offsets_truncation_and_vanished_file(self):
        job = self.make_job('a' * 32, state='succeeded')
        (fg.folder(job) / 'log').write_bytes(b'0123456789')
        job['log_size'] = 10
        job['log_truncated'] = True

        status, data, hdrs = self.req('GET', f'/jobs/{job["job_id"]}/log?offset=4')
        self.assertEqual(status, 200)
        self.assertEqual(data, b'456789')
        self.assertEqual(hdrs.get('X-Log-Truncated'), 'true')

        # Huge offset must return 200 empty body without OverflowError on seek().
        status, data, hdrs = self.req('GET', f'/jobs/{job["job_id"]}/log?offset=' + '9' * 40)
        self.assertEqual(status, 200)
        self.assertEqual(data, b'')
        self.assertEqual(hdrs.get('Content-Length'), '0')

        for bad in ('offset=-1', 'offset=', 'offset=abc', 'offset=1&offset=2', 'offset=1_0', 'offset=' + '9' * 4301):
            with self.subTest(query=bad[:32]):
                status, data, _ = self.req('GET', f'/jobs/{job["job_id"]}/log?{bad}')
                self.assertEqual(status, 400)
                self.assertEqual(json.loads(data)['error'], 'invalid_offset')

        (fg.folder(job) / 'log').unlink()
        status, data, _ = self.req('GET', f'/jobs/{job["job_id"]}/log')
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(data)['error'], 'expired')

    def test_delete_queued_terminal_cancelling_and_storage_error(self):
        self.assertEqual(self.req('DELETE', '/jobs/' + '0' * 32)[0], 404)

        status, data, _ = self.req('POST', '/jobs', {'script': 'echo q'})
        self.assertEqual(status, 202)
        jid = json.loads(data)['job_id']
        status, data, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)['state'], 'cancelled')
        self.assertNotIn(jid, fg.QUEUE)

        # Idempotent DELETE on terminal job.
        status, data, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)['state'], 'cancelled')

        # Running job that does not exit within wait window returns 202 cancelling.
        running = self.make_job('b' * 32, state='running')
        with mock.patch.object(fg.CV, 'wait_for', return_value=False):
            status, data, _ = self.req('DELETE', f'/jobs/{running["job_id"]}')
        self.assertEqual(status, 202)
        self.assertEqual(json.loads(data)['state'], 'cancelling')
        self.assertTrue(running['cancel_requested'])

        # Storage failure during DELETE returns 503 storage_error instead of dropping socket.
        running2 = self.make_job('c' * 32, state='running')
        with mock.patch.object(fg, 'save', side_effect=OSError('read-only fs')):
            status, data, _ = self.req('DELETE', f'/jobs/{running2["job_id"]}')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(data)['error'], 'storage_error')

    def test_post_health_probe_does_not_hold_cv_and_dedupes_concurrent_key(self):
        existing = self.make_job('d' * 32, state='succeeded')
        entered = threading.Event()
        release = threading.Event()

        def slow_health():
            entered.set()
            release.wait(timeout=5)
            return dict(self.health_state)

        results = []
        def post_one():
            results.append(self.req('POST', '/jobs', {'script': 'echo hi', 'idempotency_key': 'race-key'}))

        with mock.patch.object(fg, 'health', side_effect=slow_health):
            t1 = threading.Thread(target=post_one)
            t2 = threading.Thread(target=post_one)
            t1.start()
            self.assertTrue(entered.wait(timeout=5))
            # While POST is blocked inside health(), GET /jobs/<id> must still acquire CV immediately.
            code, _, _ = self.req('GET', f'/jobs/{existing["job_id"]}')
            self.assertEqual(code, 200)
            t2.start()
            time.sleep(0.05)
            release.set()
            t1.join(timeout=5)
            t2.join(timeout=5)

        self.assertEqual(len(results), 2)
        self.assertEqual([r[0] for r in results], [202, 202])
        ids = {json.loads(r[1])['job_id'] for r in results}
        self.assertEqual(len(ids), 1)
        self.assertEqual(len(fg.QUEUE), 1)

    def test_post_oversized_content_length_recursion_surrogate_and_shutdown(self):
        # Oversized Content-Length (>4300 digits) must return 413 consistently on Python 3.10+ and 3.12+.
        code, body = self.raw_request(
            f'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {"9" * 4301}\r\n\r\n'.encode()
        )
        self.assertEqual(code, 413)
        self.assertEqual(json.loads(body)['error'], 'body_too_large')

        # All-zero oversized Content-Length (>4300 digits) must return 400 empty body without ValueError limit crash.
        code, body = self.raw_request(
            f'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {"0" * 4301}\r\n\r\n'.encode()
        )
        self.assertEqual(code, 400)

        # Deeply nested JSON triggers RecursionError in json.loads on Python 3.10 and 3.12; must return 400.
        nested = b'[' * 60000 + b']' * 60000
        status, _, _ = self.req('POST', '/jobs', nested)
        self.assertEqual(status, 400)

        # Lone UTF-16 surrogates in script or idempotency_key must return 400 and leave zero orphan job dirs.
        for raw_json in (b'{"script":"\\ud800"}', b'{"script":"true","idempotency_key":"\\ud800"}'):
            with self.subTest(raw_json=raw_json):
                status, _, _ = self.req('POST', '/jobs', raw_json)
                self.assertEqual(status, 400)
        self.assertEqual(list((fg.ROOT / 'jobs').iterdir()), [])

        # During shutdown (STOP set), new jobs get 503 while existing idempotency keys still replay 202.
        s_ok, d_ok, _ = self.req('POST', '/jobs', {'script': 'echo ok', 'idempotency_key': 'before-stop'})
        self.assertEqual(s_ok, 202)
        fg.STOP.set()
        s_new, d_new, hdrs_new = self.req('POST', '/jobs', {'script': 'echo new'})
        self.assertEqual(s_new, 503)
        self.assertEqual(json.loads(d_new)['error'], 'gateway_shutting_down')
        self.assertEqual(hdrs_new.get('Retry-After'), '5')
        s_replay, d_replay, _ = self.req('POST', '/jobs', {'script': 'echo ok', 'idempotency_key': 'before-stop'})
        self.assertEqual(s_replay, 202)
        self.assertEqual(json.loads(d_replay)['job_id'], json.loads(d_ok)['job_id'])

    def test_get_and_delete_malformed_url_and_non_regular_log(self):
        for raw in (
            b'GET //[bad/health HTTP/1.1\r\nHost: localhost\r\n\r\n',
            b'DELETE //[bad/jobs/1 HTTP/1.1\r\nHost: localhost\r\n\r\n',
        ):
            with self.subTest(raw=raw):
                code, body = self.raw_request(raw)
                self.assertEqual(code, 404)
                self.assertEqual(json.loads(body)['error'], 'not_found')

        # Non-regular file (FIFO or symlink) at log path must fail closed with 404 expired without blocking.
        job = self.make_job('e' * 32, state='succeeded')
        log_path = fg.folder(job) / 'log'
        log_path.unlink()
        os.mkfifo(log_path)
        status, body, _ = self.req('GET', f'/jobs/{job["job_id"]}/log')
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)['error'], 'expired')

        log_path.unlink()
        log_path.symlink_to('/etc/passwd')
        status, body, _ = self.req('GET', f'/jobs/{job["job_id"]}/log')
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)['error'], 'expired')

    def test_delete_storage_error_rolls_back_queued_and_running_state(self):
        status, data, _ = self.req('POST', '/jobs', {'script': 'echo queued'})
        self.assertEqual(status, 202)
        jid = json.loads(data)['job_id']
        with mock.patch.object(fg, 'save', side_effect=OSError('rofs')):
            status, body, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)['error'], 'storage_error')
        self.assertEqual(fg.JOBS[jid]['state'], 'queued')
        self.assertIn(jid, fg.QUEUE)
        self.assertIsNone(fg.JOBS[jid]['finished_at'])
        self.assertIsNone(fg.JOBS[jid]['expires_at'])

        running = self.make_job('f' * 32, state='running')
        with mock.patch.object(fg, 'save', side_effect=OSError('rofs')):
            status, body, _ = self.req('DELETE', f'/jobs/{running["job_id"]}')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)['error'], 'storage_error')
        self.assertFalse(running.get('cancel_requested', False))

    def test_delete_post_replace_dir_fsync_error_reconciles_state_and_queue(self):
        status, data, _ = self.req('POST', '/jobs', {'script': 'echo queued'})
        self.assertEqual(status, 202)
        jid = json.loads(data)['job_id']
        real_fsync = os.fsync
        calls = {'n': 0}

        def fail_dir_fsync(fd):
            calls['n'] += 1
            if calls['n'] == 2:
                raise OSError(5, 'dir fsync eio')
            return real_fsync(fd)

        with mock.patch.object(fg.os, 'fsync', side_effect=fail_dir_fsync):
            status, body, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)['error'], 'storage_error')
        persisted = json.loads((fg.folder(fg.JOBS[jid]) / 'job.json').read_text(encoding='utf-8'))
        self.assertEqual(persisted['state'], 'cancelled')
        self.assertEqual(fg.JOBS[jid]['state'], 'cancelled')
        self.assertNotIn(jid, fg.QUEUE)

        running = self.make_job('9' * 32, state='running')
        calls['n'] = 0
        with mock.patch.object(fg.os, 'fsync', side_effect=fail_dir_fsync):
            status, body, _ = self.req('DELETE', f'/jobs/{running["job_id"]}')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)['error'], 'storage_error')
        persisted_run = json.loads((fg.folder(running) / 'job.json').read_text(encoding='utf-8'))
        self.assertTrue(persisted_run.get('cancel_requested'))
        self.assertTrue(running.get('cancel_requested'))

    def test_post_shutdown_precedes_health_failure_while_preserving_replay(self):
        s_ok, d_ok, _ = self.req('POST', '/jobs', {'script': 'echo ok', 'idempotency_key': 'replay-before-stop'})
        self.assertEqual(s_ok, 202)
        existing_jid = json.loads(d_ok)['job_id']
        fg.KEYS['expired-before-stop'] = {'job_id': 'e' * 32, 'expires_at': time.time() - 10}

        self.health_state.update(ok=False, docker_ok=False, image_ok=False, disk_free_bytes=0)
        fg.STOP.set()
        with mock.patch.object(fg, 'health', side_effect=lambda: dict(self.health_state)) as health_spy:
            for payload in (
                {'script': 'echo no-key'},
                {'script': 'echo new-key', 'idempotency_key': 'fresh-during-stop'},
                {'script': 'echo expired-key', 'idempotency_key': 'expired-before-stop'},
            ):
                with self.subTest(payload=payload):
                    status, data, hdrs = self.req('POST', '/jobs', payload)
                    self.assertEqual(status, 503)
                    self.assertEqual(json.loads(data)['error'], 'gateway_shutting_down')
                    self.assertEqual(hdrs.get('Retry-After'), '5')
            s_rep, d_rep, _ = self.req('POST', '/jobs', {'script': 'echo ok', 'idempotency_key': 'replay-before-stop'})
            self.assertEqual(s_rep, 202)
            self.assertEqual(json.loads(d_rep)['job_id'], existing_jid)
            self.assertEqual(health_spy.call_count, 0)

        # If STOP is set while health() is running and fails, shutdown still wins over worker_unavailable.
        fg.STOP.clear()
        def stop_during_unhealthy_probe():
            fg.STOP.set()
            return dict(self.health_state)

        with mock.patch.object(fg, 'health', side_effect=stop_during_unhealthy_probe):
            status, data, hdrs = self.req('POST', '/jobs', {'script': 'echo mid-stop'})
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(data)['error'], 'gateway_shutting_down')
        self.assertEqual(hdrs.get('Retry-After'), '5')

    def test_worker_start_save_failure_and_subsequent_delete_consistency(self):
        # 1. Pre-replace save error in worker(): fail closed (ACTIVE == jid, state == queued, popped from QUEUE),
        #    and subsequent DELETE returns clean 503/200 responses without raising ValueError.
        status, data, _ = self.req('POST', '/jobs', {'script': 'echo start-fail'})
        self.assertEqual(status, 202)
        jid = json.loads(data)['job_id']
        err_buf = io.StringIO()
        with mock.patch.object(fg, 'save', side_effect=OSError('disk full')), \
                contextlib.redirect_stderr(err_buf):
            fg.worker()
        self.assertIn('worker stopped: disk full', err_buf.getvalue())
        self.assertEqual(fg.ACTIVE, jid)
        self.assertEqual(fg.JOBS[jid]['state'], 'queued')
        self.assertNotIn(jid, fg.QUEUE)

        with mock.patch.object(fg, 'save', side_effect=OSError('still full')):
            s_err, d_err, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(s_err, 503)
        self.assertEqual(json.loads(d_err)['error'], 'storage_error')
        self.assertEqual(fg.JOBS[jid]['state'], 'queued')
        self.assertEqual(fg.ACTIVE, jid)

        s_del, d_del, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(s_del, 200)
        self.assertEqual(json.loads(d_del), {'job_id': jid, 'state': 'cancelled'})
        self.assertEqual(fg.JOBS[jid]['state'], 'cancelled')
        self.assertEqual(fg.ACTIVE, jid)
        persisted = json.loads((fg.folder(fg.JOBS[jid]) / 'job.json').read_text(encoding='utf-8'))
        self.assertEqual(persisted['state'], 'cancelled')

        s_del2, d_del2, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual(s_del2, 200)
        self.assertEqual(json.loads(d_del2), {'job_id': jid, 'state': 'cancelled'})

        # 2. PostReplaceSyncError in worker(): reconciles state == running with disk and subsequent DELETE returns 202.
        fg.ACTIVE = None
        status2, data2, _ = self.req('POST', '/jobs', {'script': 'echo start-sync-fail'})
        self.assertEqual(status2, 202)
        jid2 = json.loads(data2)['job_id']
        real_fsync = os.fsync
        calls = {'n': 0}

        def fail_dir_fsync(fd):
            calls['n'] += 1
            if calls['n'] == 2:
                raise OSError(5, 'dir fsync eio')
            return real_fsync(fd)

        err_buf2 = io.StringIO()
        with mock.patch.object(fg.os, 'fsync', side_effect=fail_dir_fsync), \
                contextlib.redirect_stderr(err_buf2):
            fg.worker()
        self.assertIn('worker stopped:', err_buf2.getvalue())
        self.assertEqual(fg.ACTIVE, jid2)
        self.assertEqual(fg.JOBS[jid2]['state'], 'running')
        self.assertNotIn(jid2, fg.QUEUE)
        persisted2 = json.loads((fg.folder(fg.JOBS[jid2]) / 'job.json').read_text(encoding='utf-8'))
        self.assertEqual(persisted2['state'], 'running')

        with mock.patch.object(fg.CV, 'wait_for', return_value=False):
            s_run_del, d_run_del, _ = self.req('DELETE', f'/jobs/{jid2}')
        self.assertEqual(s_run_del, 202)
        self.assertEqual(json.loads(d_run_del), {'job_id': jid2, 'state': 'cancelling'})
        self.assertTrue(fg.JOBS[jid2].get('cancel_requested'))
        self.assertEqual(fg.ACTIVE, jid2)

        # Repeated DELETE on an already-cancelling running job skips redundant save().
        with mock.patch.object(fg, 'save', side_effect=OSError('rofs')) as save_spy, \
                mock.patch.object(fg.CV, 'wait_for', return_value=False):
            s_dup_del, d_dup_del, _ = self.req('DELETE', f'/jobs/{jid2}')
        self.assertEqual(s_dup_del, 202)
        self.assertEqual(json.loads(d_dup_del), {'job_id': jid2, 'state': 'cancelling'})
        save_spy.assert_not_called()

    def test_shutdown_skips_whois_and_health_across_post_and_get(self):
        # 1. STOP set while health() succeeds on POST /jobs skips whois() and returns 503 gateway_shutting_down.
        def stop_during_ok_health():
            fg.STOP.set()
            return dict(self.health_state)

        with mock.patch.object(fg, 'health', side_effect=stop_during_ok_health), \
                mock.patch.object(fg, 'whois') as whois_spy:
            status, data, hdrs = self.req('POST', '/jobs', {'script': 'echo late'})
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(data)['error'], 'gateway_shutting_down')
        self.assertEqual(hdrs.get('Retry-After'), '5')
        whois_spy.assert_not_called()

        # 2. Concurrent key replay created during health() replays 202 without calling whois().
        fg.STOP.clear()
        def register_key_during_health():
            with fg.CV:
                fg.KEYS['race-after-health'] = {'job_id': '1' * 32, 'expires_at': time.time() + 3600}
            return dict(self.health_state)

        with mock.patch.object(fg, 'health', side_effect=register_key_during_health), \
                mock.patch.object(fg, 'whois') as whois_spy:
            status, data, _ = self.req('POST', '/jobs', {'script': 'echo race', 'idempotency_key': 'race-after-health'})
        self.assertEqual(status, 202)
        self.assertEqual(json.loads(data)['job_id'], '1' * 32)
        whois_spy.assert_not_called()

        # 3. GET /health and GET /whoami return 503 gateway_shutting_down during STOP without blocking probes.
        fg.STOP.set()
        with mock.patch.object(fg, 'health') as health_spy, \
                mock.patch.object(fg, 'whois') as whois_spy:
            s_h, d_h, h_h = self.req('GET', '/health')
            s_w, d_w, h_w = self.req('GET', '/whoami')
        self.assertEqual(s_h, 503)
        body_h = json.loads(d_h)
        self.assertFalse(body_h['ok'])
        self.assertEqual(body_h['error'], 'gateway_shutting_down')
        self.assertEqual(h_h.get('Retry-After'), '5')
        self.assertEqual(s_w, 503)
        self.assertEqual(json.loads(d_w)['error'], 'gateway_shutting_down')
        self.assertEqual(h_w.get('Retry-After'), '5')
        health_spy.assert_not_called()
        whois_spy.assert_not_called()

    def test_post_idempotency_post_replace_sync_error_rolls_back_disk_and_memory(self):
        # Seed an existing valid key on disk first.
        s1, d1, _ = self.req('POST', '/jobs', {'script': 'echo keep', 'idempotency_key': 'keep-key'})
        self.assertEqual(s1, 202)
        keep_jid = json.loads(d1)['job_id']

        real_atomic = fg.atomic
        fail_once = {'armed': True}

        def fail_idem_dir_sync(path, value):
            real_atomic(path, value)
            if path.name == 'idempotency.json' and fail_once['armed']:
                fail_once['armed'] = False
                raise fg.PostReplaceSyncError(5, 'dir fsync eio')

        with mock.patch.object(fg, 'atomic', side_effect=fail_idem_dir_sync):
            s_err, d_err, _ = self.req('POST', '/jobs', {'script': 'echo ghost', 'idempotency_key': 'ghost-key'})
        self.assertEqual(s_err, 503)
        self.assertEqual(json.loads(d_err)['error'], 'storage_error')
        self.assertNotIn('ghost-key', fg.KEYS)
        self.assertIn('keep-key', fg.KEYS)
        disk_keys = json.loads((fg.ROOT / 'idempotency.json').read_text(encoding='utf-8'))
        self.assertEqual(set(disk_keys), {'keep-key'})
        self.assertEqual(disk_keys['keep-key']['job_id'], keep_jid)
        self.assertEqual(sorted(p.name for p in (fg.ROOT / 'jobs').iterdir()), [keep_jid])

        # Subsequent retry with the same key creates a real job instead of replaying a deleted ghost.
        s_ok, d_ok, _ = self.req('POST', '/jobs', {'script': 'echo ghost', 'idempotency_key': 'ghost-key'})
        self.assertEqual(s_ok, 202)
        retry_jid = json.loads(d_ok)['job_id']
        self.assertIn(retry_jid, fg.JOBS)
        self.assertTrue((fg.ROOT / 'jobs' / retry_jid / 'job.json').exists())

    def test_post_body_read_timeout_returns_408(self):
        real_setup = SilentHandler.setup

        def fast_timeout_setup(handler_self):
            real_setup(handler_self)
            handler_self.connection.settimeout(0.05)

        with mock.patch.object(SilentHandler, 'setup', fast_timeout_setup):
            with socket.create_connection(('127.0.0.1', self.port), timeout=5) as sock:
                sock.sendall(b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\n{"scr')
                chunks = []
                while True:
                    part = sock.recv(4096)
                    if not part:
                        break
                    chunks.append(part)
        head, _, body = b''.join(chunks).partition(b'\r\n\r\n')
        status = int(head.splitlines()[0].split()[1])
        self.assertEqual(status, 408)
        self.assertEqual(json.loads(body)['error'], 'request_timeout')

    def test_load_state_skips_symlinked_jobs_dir(self):
        outside = self.tmp / 'outside_storage'
        outside_entry = outside / ('a' * 32)
        outside_entry.mkdir(parents=True)
        marker = outside_entry / 'important.txt'
        marker.write_text('keep me', encoding='utf-8')
        jobs_dir = fg.ROOT / 'jobs'
        if jobs_dir.exists():
            jobs_dir.rmdir()
        jobs_dir.symlink_to(outside)
        fg.load_state()
        self.assertTrue(marker.exists())
        self.assertEqual(marker.read_text(encoding='utf-8'), 'keep me')

    def test_symlinked_worker_root_refuses_startup_and_skips_cleanup(self):
        outside = self.tmp / 'outside_root'
        outside_entry = outside / 'jobs' / ('b' * 32)
        outside_entry.mkdir(parents=True)
        marker = outside_entry / 'important.txt'
        marker.write_text('keep root', encoding='utf-8')
        symlink_root = self.tmp / 'worker_root_link'
        symlink_root.symlink_to(outside)

        # Direct load_state() with RAW_ROOT as symlink and ROOT as its resolved target must skip cleanup.
        old_raw, old_root = fg.RAW_ROOT, fg.ROOT
        try:
            fg.RAW_ROOT = symlink_root
            fg.ROOT = symlink_root.resolve()
            fg.load_state()
        finally:
            fg.RAW_ROOT, fg.ROOT = old_raw, old_root
        self.assertTrue(marker.exists())

        # Subprocess startup with WORKER_ROOT pointing to a symlink must fail closed without deleting data.
        env = dict(os.environ, WORKER_ROOT=str(symlink_root), FLEET_GATEWAY_BIND_HOST='127.0.0.1')
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parents[1] / 'gateway' / 'fleet_gateway.py')],
            env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('must not be symlinks', proc.stderr)
        self.assertTrue(marker.exists())
        self.assertEqual(marker.read_text(encoding='utf-8'), 'keep root')

    def test_http_content_length_ows_and_whoami_stop_race(self):
        for bad_cl in (b'Content-Length: \x0b5', b'Content-Length: \x0c5'):
            with self.subTest(bad_cl=bad_cl):
                code, _ = self.raw_request(b'POST /jobs HTTP/1.1\r\nHost: localhost\r\n' + bad_cl + b'\r\n\r\nhello')
                self.assertEqual(code, 400)

        def stop_during_whois(_ip):
            fg.STOP.set()
            return {'status': 'unavailable'}

        with mock.patch.object(fg, 'whois', side_effect=stop_during_whois):
            status, body, hdrs = self.req('GET', '/whoami')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)['error'], 'gateway_shutting_down')
        self.assertEqual(hdrs.get('Retry-After'), '5')


if __name__ == '__main__':
    unittest.main()
