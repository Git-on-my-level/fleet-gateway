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
            'ROOT': fg.ROOT,
            'AUDIT': fg.AUDIT,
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
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg, 'remove_container', return_value=True), \
                mock.patch.object(fg.subprocess, 'Popen') as popen:
            fg.execute(job)
        popen.assert_not_called()
        self.assertEqual(job['state'], 'cancelled')
        self.assertEqual(job['reason'], {'code': 'cancelled'})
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


if __name__ == '__main__':
    unittest.main()
