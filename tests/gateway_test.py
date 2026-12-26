#!/usr/bin/env python3
"""Behavioral unit tests for gateway/fleet_gateway.py (no Docker required)."""
import contextlib
import errno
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
        self._saved = {k: getattr(fg, k) for k in (
            'ROOT', 'AUDIT', 'PORT', 'CAPACITY', 'RESERVE', 'RETENTION', 'LOG_CAP', 'TAR_CAP', 'ACTIVE')}
        self.addCleanup(self._restore_globals)
        fg.ROOT = self.tmp / 'data'
        fg.AUDIT = self.tmp / 'audit.jsonl'
        (fg.ROOT / 'jobs').mkdir(parents=True)
        fg.CAPACITY, fg.RESERVE, fg.RETENTION, fg.ACTIVE = 2, 0, 3600, None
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

    def fake_proc(self, data=b'hello\n', rc=0, poll_val=0):
        pipe = io.BufferedReader(io.BytesIO(data))
        proc = mock.Mock(stdout=pipe, returncode=rc)
        proc.poll.return_value = poll_val
        proc.wait.return_value = rc
        return proc, pipe

    def fail_fsync(self, nth, code=errno.EIO):
        real_fsync, calls = os.fsync, [0]
        def _fsync(fd):
            calls[0] += 1
            if calls[0] == nth:
                raise OSError(code, os.strerror(code))
            return real_fsync(fd)
        return mock.patch.object(fg.os, 'fsync', side_effect=_fsync)


class GatewayCoreTest(GatewayTestBase):
    def test_whois_parsing(self):
        valid = json.dumps({'Node': {'Name': 'box.ts.net.', 'ID': 42},
                            'UserProfile': {'LoginName': 'alice@example.com'}}).encode()
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, valid, b'')):
            self.assertEqual(fg.whois('100.64.0.1'),
                             {'status': 'ok', 'node_name': 'box.ts.net.', 'node_id': 42, 'user': 'alice@example.com'})
        null_prof = json.dumps({'Node': {'Name': 'tagged.ts.net.', 'ID': 7}, 'UserProfile': None}).encode()
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, null_prof, b'')):
            self.assertEqual(fg.whois('100.64.0.2'),
                             {'status': 'ok', 'node_name': 'tagged.ts.net.', 'node_id': 7, 'user': None})
        for rc, out in ((0, b'{"Node": null}'), (0, b'{"Node": "bad"}'), (0, b'[1]'), (0, b'{bad'), (1, valid)):
            with self.subTest(rc=rc, out=out):
                with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], rc, out, b'')):
                    self.assertEqual(fg.whois('100.64.0.3'), {'status': 'unavailable'})

    def test_health_disk_error_and_command_failures(self):
        ok_proc = subprocess.CompletedProcess([], 0, b'29.0\n', b'')
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.shutil, 'disk_usage', side_effect=OSError('stale mount')):
            status = fg.health()
        self.assertFalse(status['ok'])
        self.assertEqual(status['disk_free_bytes'], 0)

        with mock.patch.object(fg.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['docker'], 5)):
            self.assertEqual(fg.command(['docker'], timeout=5).returncode, 127)
        self.assertEqual(fg.command(['/nonexistent-fleet-gateway-binary']).returncode, 127)

    def test_atomic_cleanup_and_dir_sync_semantics(self):
        target = self.tmp / 'state.json'
        with self.assertRaises(TypeError):
            fg.atomic(target, {'bad': object()})
        self.assertFalse(target.exists() or target.with_suffix('.tmp').exists())

        with mock.patch.object(fg.os, 'replace', side_effect=OSError('ENOSPC')):
            with self.assertRaises(OSError):
                fg.atomic(target, {'ok': True})
        self.assertFalse(target.with_suffix('.tmp').exists())

        # Directory fsync EINVAL is tolerated; EIO/ENOSPC propagates after on_replace runs.
        with self.fail_fsync(2, errno.EINVAL):
            fg.atomic(target, {'einval_ok': True})
        self.assertEqual(json.loads(target.read_text(encoding='utf-8')), {'einval_ok': True})

        applied = []
        with self.fail_fsync(2, errno.EIO):
            with self.assertRaises(OSError):
                fg.atomic(target, {'eio': True}, lambda: applied.append(True))
        self.assertEqual(applied, [True])
        self.assertEqual(json.loads(target.read_text(encoding='utf-8')), {'eio': True})

    def test_remove_container_and_sweep_orphans(self):
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, b'', b'')):
            self.assertTrue(fg.remove_container('job1'))
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 1, b'', b'err')):
            self.assertFalse(fg.remove_container('job1'))
        seq = [subprocess.CompletedProcess([], 0, b'cid1\n', b''),
               subprocess.CompletedProcess([], 0, b'', b''),
               subprocess.CompletedProcess([], 0, b'', b''),
               subprocess.CompletedProcess([], 0, b'', b'')]
        with mock.patch.object(fg, 'command', side_effect=seq):
            self.assertTrue(fg.remove_container('job1'))
        seq[-1] = subprocess.CompletedProcess([], 0, b'cid1\n', b'')
        with mock.patch.object(fg, 'command', side_effect=seq):
            self.assertFalse(fg.remove_container('job1'))

        fg.ACTIVE = 'active1'
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 0, b'o1\nactive1\no1\n\no2\n', b'')), \
                mock.patch.object(fg, 'remove_container', return_value=True) as rm:
            self.assertTrue(fg.sweep_orphans())
        self.assertEqual([c.args[0] for c in rm.call_args_list], ['o1', 'o2'])
        with mock.patch.object(fg, 'command', return_value=subprocess.CompletedProcess([], 1, b'', b'down')):
            self.assertFalse(fg.sweep_orphans())
        fg.STOP.set()
        with mock.patch.object(fg, 'command') as cmd:
            self.assertFalse(fg.sweep_orphans())
        cmd.assert_not_called()

    def test_publish_security_boundaries_and_caps(self):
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

        # Unreadable subdirectory fails closed instead of silently omitting files.
        job2 = self.make_job('2' * 32)
        locked = fg.folder(job2) / 'scratch' / 'work' / 'locked'
        locked.mkdir()
        (locked / 'inside.txt').write_text('nope', encoding='utf-8')
        locked.chmod(0o000)
        self.addCleanup(lambda: locked.exists() and locked.chmod(0o700))
        if os.geteuid() == 0:
            with mock.patch.object(fg.os, 'walk', side_effect=lambda top, **kw: kw['onerror'](PermissionError(13, 'denied'))):
                fg.publish(job2)
        else:
            fg.publish(job2)
        self.assertFalse(job2['published_ok'])
        self.assertEqual(job2['publication_error']['code'], 'storage_error')
        self.assertFalse((fg.folder(job2) / 'published').exists())

        # Raw data cap and tar archive overhead cap both fail cleanly and remove partial outputs.
        fg.TAR_CAP = 1024
        for jid, size in (('3' * 32, 2048), ('4' * 32, 100)):
            with self.subTest(size=size):
                j = self.make_job(jid)
                (fg.folder(j) / 'scratch' / 'work' / 'f.bin').write_bytes(b'x' * size)
                fg.publish(j)
                self.assertFalse(j['published_ok'])
                self.assertTrue(j['artifacts_truncated'])
                self.assertEqual(j['publication_error']['code'], 'artifact_limit')
                self.assertFalse((fg.folder(j) / 'published').exists())
                self.assertFalse((fg.folder(j) / 'work.tar.gz.tmp').exists())

    def test_execute_cancel_timeout_log_cap_and_cleanup(self):
        ok_proc = subprocess.CompletedProcess([], 0, b'', b'')
        # 1. STOP before execute skips container creation and removal.
        job = self.make_job('7' * 32)
        fg.STOP.set()
        with mock.patch.object(fg, 'command', return_value=ok_proc) as cmd, \
                mock.patch.object(fg, 'remove_container', return_value=True) as rm, \
                mock.patch.object(fg.subprocess, 'Popen') as popen:
            fg.execute(job)
        cmd.assert_not_called()
        rm.assert_not_called()
        popen.assert_not_called()
        self.assertEqual((job['state'], job['reason']), ('cancelled', {'code': 'cancelled'}))
        fg.STOP.clear()

        # 2. STOP during docker create skips cp/start, but still removes the created container.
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

        # 3. Transient remove_container failure clears cleanup_pending on recovery; log cap truncates cleanly.
        fg.LOG_CAP = 5
        job2 = self.make_job('8' * 32)
        proc2, pipe2 = self.fake_proc(b'1234567890')
        rm_results = iter([False, True])
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=proc2), \
                mock.patch.object(fg, 'remove_container', side_effect=lambda _j: next(rm_results)), \
                mock.patch.object(fg.time, 'sleep'):
            fg.execute(job2)
        self.assertEqual(job2['state'], 'succeeded')
        self.assertNotIn('reason', job2)
        self.assertEqual((job2['log_size'], job2['log_truncated']), (5, True))
        self.assertEqual((fg.folder(job2) / 'log').read_bytes(), b'12345')
        self.assertTrue(pipe2.closed)

        # 4. Timeout kills hung proc; cancel during publish forces cancelled; log write error fails job.
        job3 = self.make_job('9' * 32, timeout=1)
        proc3, pipe3 = self.fake_proc(b'', poll_val=None)
        proc3.wait.side_effect = [subprocess.TimeoutExpired(['docker'], 10), 0]
        ticks = iter([0.0, 2.0])
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=proc3), \
                mock.patch.object(fg, 'remove_container', return_value=True), \
                mock.patch.object(fg.time, 'monotonic', side_effect=lambda: next(ticks)):
            fg.execute(job3)
        self.assertEqual((job3['state'], job3['reason']), ('timed_out', {'code': 'timed_out'}))
        proc3.kill.assert_called_once()
        self.assertTrue(pipe3.closed)

        job4 = self.make_job('b' * 32)
        proc4, _ = self.fake_proc(b'ok\n')
        def cancel_on_publish(j):
            j['published_ok'] = True
            with fg.CV:
                j['cancel_requested'] = True
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=proc4), \
                mock.patch.object(fg, 'remove_container', return_value=True), \
                mock.patch.object(fg, 'publish', side_effect=cancel_on_publish):
            fg.execute(job4)
        self.assertEqual((job4['state'], job4['execution_ok']), ('cancelled', False))

        job5 = self.make_job('c' * 32)
        proc5, pipe5 = self.fake_proc(b'line1\n')
        (fg.folder(job5) / 'log').unlink()
        (fg.folder(job5) / 'log').mkdir()
        with mock.patch.object(fg, 'command', return_value=ok_proc), \
                mock.patch.object(fg.subprocess, 'Popen', return_value=proc5), \
                mock.patch.object(fg, 'remove_container', return_value=True):
            fg.execute(job5)
        self.assertEqual((job5['state'], job5['reason']), ('failed', {'code': 'storage_error'}))
        self.assertTrue(pipe5.closed)

    def test_janitor_expires_jobs_readonly_dirs_and_survives_io_error(self):
        expired = self.make_job('d' * 32, state='succeeded')
        expired['expires_at'] = time.time() - 10
        locked = fg.folder(expired) / 'scratch' / 'work' / 'locked'
        sub = locked / 'sub'
        sub.mkdir(parents=True)
        (sub / 'f.txt').write_text('secret', encoding='utf-8')
        sub.chmod(0o000)
        locked.chmod(0o000)
        self.addCleanup(lambda: (locked.exists() and locked.chmod(0o700), sub.exists() and sub.chmod(0o700)))

        active = self.make_job('e' * 32, state='running')
        active['expires_at'] = time.time() - 10
        fg.ACTIVE = active['job_id']
        fg.KEYS['old-key'] = {'job_id': expired['job_id'], 'expires_at': time.time() - 10}
        fg.KEYS['live-key'] = {'job_id': active['job_id'], 'expires_at': time.time() + 1000}

        waits = iter([False, False, True])
        err_buf = io.StringIO()
        with mock.patch.object(fg.STOP, 'wait', side_effect=lambda _t: next(waits)), \
                mock.patch.object(fg, 'atomic', side_effect=OSError('disk full')), \
                mock.patch.object(fg, 'sweep_orphans', return_value=True) as sweep, \
                contextlib.redirect_stderr(err_buf):
            fg.janitor()
        self.assertIn('janitor error: disk full', err_buf.getvalue())
        self.assertNotIn(expired['job_id'], fg.JOBS)
        self.assertFalse(fg.folder(expired).exists())
        self.assertIn(active['job_id'], fg.JOBS)
        self.assertNotIn('old-key', fg.KEYS)
        self.assertIn('live-key', fg.KEYS)
        self.assertGreaterEqual(sweep.call_count, 1)

    def test_load_state_reconciliation_and_key_recovery(self):
        now = time.time()
        older = self.make_job('1' * 32, state='running', key='shared-key')
        older['created_at'] = now - 90000
        fg.save(older)
        queued = self.make_job('2' * 32, state='queued', key='only-in-job')
        queued['created_at'] = now - 100
        fg.save(queued)
        expired_job = self.make_job('3' * 32, state='succeeded', key='ancient-key')
        expired_job['created_at'] = now - 90000
        fg.save(expired_job)
        fg.atomic(fg.ROOT / 'idempotency.json', {'shared-key': {'job_id': 'f' * 32, 'expires_at': now + 80000}})
        fg.JOBS.clear()
        fg.KEYS.clear()
        fg.load_state()
        for jid in (older['job_id'], queued['job_id']):
            self.assertEqual((fg.JOBS[jid]['state'], fg.JOBS[jid]['reason']), ('failed', {'code': 'gateway_restart'}))
        self.assertEqual(fg.KEYS['shared-key']['job_id'], 'f' * 32)
        self.assertEqual(fg.KEYS['only-in-job']['job_id'], queued['job_id'])
        self.assertNotIn('ancient-key', fg.KEYS)
        persisted = json.loads((fg.ROOT / 'idempotency.json').read_text(encoding='utf-8'))
        self.assertEqual(persisted['only-in-job']['job_id'], queued['job_id'])

    def test_main_config_validation_and_lock_contention(self):
        import fcntl
        for bad_port in (0, 65536):
            fg.PORT = bad_port
            with mock.patch.dict(os.environ, {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}):
                with self.assertRaisesRegex(SystemExit, 'Invalid port'):
                    fg.main()
        fg.PORT = 9494

        outside = self.tmp / 'outside'
        outside.mkdir()
        sym_root = self.tmp / 'sym_root'
        sym_root.symlink_to(outside)
        with mock.patch.dict(os.environ, {'WORKER_ROOT': str(sym_root), 'FLEET_GATEWAY_BIND_HOST': '127.0.0.1'}):
            with self.assertRaisesRegex(SystemExit, 'must not be symlinks'):
                fg.main()

        lock_file = (fg.ROOT / 'gateway.lock').open('a', encoding='utf-8')
        self.addCleanup(lock_file.close)
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.dict(os.environ, {'FLEET_GATEWAY_BIND_HOST': '127.0.0.1', 'WORKER_ROOT': str(fg.ROOT)}):
            with self.assertRaisesRegex(SystemExit, 'Another fleet-gateway instance'):
                fg.main()


class GatewayHttpTest(GatewayTestBase):
    def setUp(self):
        super().setUp()
        self.health_state = {
            'ok': True, 'workers': [{'state': 'idle', 'job_id': None}],
            'queue_length': 0, 'docker_ok': True, 'image_ok': True,
            'disk_free_bytes': 10**9, 'version': fg.VERSION,
        }
        for name, kwargs in (
            ('health', {'side_effect': lambda: dict(self.health_state)}),
            ('whois', {'return_value': {'status': 'unavailable'}}),
        ):
            p = mock.patch.object(fg, name, **kwargs)
            p.start()
            self.addCleanup(p.stop)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), SilentHandler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            hdrs = dict(headers or {})
            if isinstance(body, (dict, list)):
                raw = json.dumps(body).encode()
                hdrs.setdefault('Content-Type', 'application/json')
            else:
                raw = body if isinstance(body, bytes) else None
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, resp.read(), dict(resp.getheaders())
        finally:
            conn.close()

    def raw_request(self, payload: bytes):
        with socket.create_connection(('127.0.0.1', self.port), timeout=10) as sock:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while part := sock.recv(4096):
                chunks.append(part)
        head, _, body = b''.join(chunks).partition(b'\r\n\r\n')
        return int(head.splitlines()[0].split()[1]), body

    def test_post_framing_and_payload_validation(self):
        self.assertEqual(self.req('POST', '/other', {'script': 'true'})[0], 404)
        for raw in (
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding:\r\nContent-Length: 2\r\n\r\n{}',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\n\r\n',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1_0\r\n\r\n0123456789',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\n\r\nhello',
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n',
            f'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {"0" * 4301}\r\n\r\n'.encode(),
            b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\n{"script":"x"}',
        ):
            with self.subTest(raw=raw[:80]):
                self.assertEqual(self.raw_request(raw)[0], 400)

        for length_str in (str(1024**2 + 1), '9' * 4301):
            code, body = self.raw_request(f'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length_str}\r\n\r\n'.encode())
            self.assertEqual((code, json.loads(body)['error']), (413, 'body_too_large'))

        for payload in (
            b'\xff\xfe', b'{bad', b'["not-dict"]', b'[' * 60000 + b']' * 60000,
            b'{"script":"\\ud800"}', b'{"script":"true","idempotency_key":"\\ud800"}',
            {'script': '   '}, {'script': 123}, {'script': 'true', 'job_type': 'python'},
            {'script': 'true', 'timeout_seconds': 0}, {'script': 'true', 'timeout_seconds': 3601},
            {'script': 'true', 'timeout_seconds': True}, {'script': 'true', 'timeout_seconds': 1.5},
            {'script': 'true', 'idempotency_key': ''}, {'script': 'true', 'idempotency_key': 'k' * 257},
        ):
            with self.subTest(payload=repr(payload)[:40]):
                self.assertEqual(self.req('POST', '/jobs', payload)[0], 400)
        self.assertEqual(list((fg.ROOT / 'jobs').iterdir()), [])

    def test_post_body_read_timeout_returns_408(self):
        real_setup = SilentHandler.setup
        def fast_timeout(handler_self):
            real_setup(handler_self)
            handler_self.connection.settimeout(0.05)
        with mock.patch.object(SilentHandler, 'setup', fast_timeout):
            with socket.create_connection(('127.0.0.1', self.port), timeout=5) as sock:
                sock.sendall(b'POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\n{"scr')
                chunks = []
                while part := sock.recv(4096):
                    chunks.append(part)
        head, _, body = b''.join(chunks).partition(b'\r\n\r\n')
        self.assertEqual((int(head.splitlines()[0].split()[1]), json.loads(body)['error']), (408, 'request_timeout'))

    def test_post_admission_queue_full_replay_and_storage_rollback(self):
        self.health_state['ok'] = False
        status, data, hdrs = self.req('POST', '/jobs', {'script': 'true'})
        self.assertEqual((status, json.loads(data)['error'], hdrs.get('Retry-After')), (503, 'worker_unavailable', '5'))
        self.health_state['ok'] = True

        # Storage failure (including directory fsync EIO on job.json or idempotency.json) rolls back cleanly.
        for target in ('save', 'atomic'):
            with mock.patch.object(fg, target, side_effect=OSError('ENOSPC')):
                status, data, _ = self.req('POST', '/jobs', {'script': 'true', 'idempotency_key': 'rollback-' + target})
            self.assertEqual((status, json.loads(data)['error']), (503, 'storage_error'))
            self.assertNotIn('rollback-' + target, fg.KEYS)

        for fail_on_call, key_name in ((2, 'dir-eio-job'), (4, 'dir-eio-idem')):
            with self.fail_fsync(fail_on_call):
                status, data, _ = self.req('POST', '/jobs', {'script': 'true', 'idempotency_key': key_name})
            self.assertEqual((status, json.loads(data)['error']), (503, 'storage_error'))
            self.assertNotIn(key_name, fg.KEYS)
        if (fg.ROOT / 'idempotency.json').exists():
            self.assertEqual(json.loads((fg.ROOT / 'idempotency.json').read_text(encoding='utf-8')), {})
        self.assertEqual((len(fg.JOBS), len(fg.QUEUE), list((fg.ROOT / 'jobs').iterdir())), (0, 0, []))

        s1, d1, _ = self.req('POST', '/jobs', {'script': 'echo 1', 'idempotency_key': 'k1'})
        s2, _, _ = self.req('POST', '/jobs', {'script': 'echo 2'})
        self.assertEqual((s1, s2), (202, 202))
        s3, _, hdrs3 = self.req('POST', '/jobs', {'script': 'echo 3'})
        self.assertEqual((s3, hdrs3.get('Retry-After')), (429, '5'))
        s_dup, d_dup, _ = self.req('POST', '/jobs', {'script': 'echo 1', 'idempotency_key': 'k1'})
        self.assertEqual((s_dup, json.loads(d_dup)['job_id']), (202, json.loads(d1)['job_id']))

    def test_post_concurrent_idempotency_and_nonblocking_health(self):
        existing = self.make_job('d' * 32, state='succeeded')
        entered, release, results = threading.Event(), threading.Event(), []
        def slow_health():
            entered.set()
            release.wait(timeout=5)
            return dict(self.health_state)
        def post_one():
            results.append(self.req('POST', '/jobs', {'script': 'echo hi', 'idempotency_key': 'race-key'}))
        with mock.patch.object(fg, 'health', side_effect=slow_health):
            t1, t2 = threading.Thread(target=post_one), threading.Thread(target=post_one)
            t1.start()
            self.assertTrue(entered.wait(timeout=5))
            self.assertEqual(self.req('GET', f'/jobs/{existing["job_id"]}')[0], 200)
            t2.start()
            time.sleep(0.05)
            release.set()
            t1.join(timeout=5)
            t2.join(timeout=5)
        self.assertEqual([r[0] for r in results], [202, 202])
        self.assertEqual(len({json.loads(r[1])['job_id'] for r in results}), 1)
        self.assertEqual(len(fg.QUEUE), 1)

    def test_auth_secret_and_manifest_boundaries(self):
        spoof = {'X-Forwarded-For': '1.2.3.4', 'Forwarded': 'for=1.2.3.4', 'X-Real-IP': '1.2.3.4'}
        status, data, _ = self.req('GET', '/whoami', headers=spoof)
        self.assertEqual((status, json.loads(data)['caller_ip']), (200, '127.0.0.1'))

        status, data, _ = self.req('POST', '/jobs', {
            'script': 'echo SUPER_SECRET_SCRIPT', 'idempotency_key': 'SUPER_SECRET_KEY'}, headers=spoof)
        self.assertEqual(status, 202)
        jid = json.loads(data)['job_id']

        body = json.loads(self.req('GET', f'/jobs/{jid}')[1])
        self.assertEqual(body['caller']['ip'], '127.0.0.1')
        self.assertNotIn('manifest', body)
        self.assertNotIn('idempotency_key', body)
        audit_text = fg.AUDIT.read_text(encoding='utf-8')
        self.assertNotIn('SUPER_SECRET_SCRIPT', audit_text)
        self.assertNotIn('SUPER_SECRET_KEY', audit_text)

        outside = self.tmp / 'secret.txt'
        outside.write_text('top-secret', encoding='utf-8')
        base = fg.folder(fg.JOBS[jid])
        (base / 'published').mkdir()
        (base / 'published' / 'ok.txt').write_text('ok', encoding='utf-8')
        (base / 'published' / 'escape').symlink_to(outside)
        (base / 'work.tar.gz').write_bytes(b'tar')
        fg.JOBS[jid]['manifest'] = {
            'ok.txt': 'published/ok.txt', 'work.tar.gz': 'work.tar.gz', 'vanished.txt': 'published/vanished.txt',
            'abs.txt': str(outside), 'parent.txt': '../secret.txt', 'job.json': 'job.json',
            'escape': 'published/escape', 'alias': 'work.tar.gz',
        }
        self.assertEqual(self.req('GET', f'/jobs/{jid}/artifacts/ok.txt')[:2], (200, b'ok'))
        self.assertEqual(self.req('GET', f'/jobs/{jid}/artifacts/work.tar.gz')[:2], (200, b'tar'))
        for name, err in (('..%2Fjob.json', 'not_in_manifest'), ('task.sh', 'not_in_manifest'),
                          ('abs.txt', 'not_in_manifest'), ('parent.txt', 'not_in_manifest'),
                          ('job.json', 'not_in_manifest'), ('escape', 'not_in_manifest'),
                          ('alias', 'not_in_manifest'), ('vanished.txt', 'expired')):
            code, raw, _ = self.req('GET', f'/jobs/{jid}/artifacts/{name}')
            self.assertEqual((code, json.loads(raw)['error']), (404, err))
        for raw in (b'GET //[bad/health HTTP/1.1\r\nHost: localhost\r\n\r\n',
                    b'DELETE //[bad/jobs/1 HTTP/1.1\r\nHost: localhost\r\n\r\n'):
            self.assertEqual(self.raw_request(raw)[0], 404)

    def test_log_offsets_truncation_and_vanished_file(self):
        job = self.make_job('a' * 32, state='succeeded')
        (fg.folder(job) / 'log').write_bytes(b'0123456789')
        job['log_size'], job['log_truncated'] = 10, True

        status, data, hdrs = self.req('GET', f'/jobs/{job["job_id"]}/log?offset=4')
        self.assertEqual((status, data, hdrs.get('X-Log-Truncated')), (200, b'456789', 'true'))

        status, data, hdrs = self.req('GET', f'/jobs/{job["job_id"]}/log?offset=' + '9' * 40)
        self.assertEqual((status, data, hdrs.get('Content-Length')), (200, b'', '0'))

        for bad in ('offset=-1', 'offset=', 'offset=abc', 'offset=1&offset=2', 'offset=1_0', 'offset=' + '9' * 4301):
            code, raw, _ = self.req('GET', f'/jobs/{job["job_id"]}/log?{bad}')
            self.assertEqual((code, json.loads(raw)['error']), (400, 'invalid_offset'))

        (fg.folder(job) / 'log').unlink()
        code, raw, _ = self.req('GET', f'/jobs/{job["job_id"]}/log')
        self.assertEqual((code, json.loads(raw)['error']), (404, 'expired'))

    def test_delete_lifecycle_and_storage_rollback(self):
        self.assertEqual(self.req('DELETE', '/jobs/' + '0' * 32)[0], 404)

        jid = json.loads(self.req('POST', '/jobs', {'script': 'echo q'})[1])['job_id']
        with mock.patch.object(fg, 'save', side_effect=OSError('rofs')):
            code, raw, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual((code, json.loads(raw)['error']), (503, 'storage_error'))
        self.assertEqual(fg.JOBS[jid]['state'], 'queued')
        self.assertIn(jid, fg.QUEUE)

        code, raw, _ = self.req('DELETE', f'/jobs/{jid}')
        self.assertEqual((code, json.loads(raw)['state']), (200, 'cancelled'))
        self.assertNotIn(jid, fg.QUEUE)
        # Idempotent DELETE on terminal job.
        self.assertEqual(self.req('DELETE', f'/jobs/{jid}')[0], 200)

        running = self.make_job('b' * 32, state='running')
        with mock.patch.object(fg, 'save', side_effect=OSError('rofs')):
            self.assertEqual(self.req('DELETE', f'/jobs/{running["job_id"]}')[0], 503)
        self.assertFalse(running.get('cancel_requested', False))

        with mock.patch.object(fg.CV, 'wait_for', return_value=False):
            code, raw, _ = self.req('DELETE', f'/jobs/{running["job_id"]}')
        self.assertEqual((code, json.loads(raw)['state']), (202, 'cancelling'))
        self.assertTrue(running['cancel_requested'])
        # Repeated DELETE on an already-cancelling running job skips redundant save().
        with mock.patch.object(fg, 'save', side_effect=OSError('rofs')) as spy, \
                mock.patch.object(fg.CV, 'wait_for', return_value=False):
            self.assertEqual(self.req('DELETE', f'/jobs/{running["job_id"]}')[0], 202)
        spy.assert_not_called()

        # Post-replace dir fsync EIO on DELETE returns 503 while keeping disk and memory state consistent.
        jid_sync = json.loads(self.req('POST', '/jobs', {'script': 'echo sync'})[1])['job_id']
        with self.fail_fsync(2):
            self.assertEqual(self.req('DELETE', f'/jobs/{jid_sync}')[0], 503)
        self.assertEqual(fg.JOBS[jid_sync]['state'], 'cancelled')
        self.assertNotIn(jid_sync, fg.QUEUE)

        # Waiting DELETE on a running job must return 503 (not 200) if finish() fails dir fsync.
        sync_run = self.make_job('c' * 32, state='running')
        del_resp = []
        t_del = threading.Thread(target=lambda: del_resp.append(self.req('DELETE', f'/jobs/{sync_run["job_id"]}')))
        t_del.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with fg.CV:
                if sync_run.get('cancel_requested'):
                    with self.fail_fsync(2), self.assertRaises(OSError):
                        fg.finish(sync_run, 'cancelled', 'cancelled')
                    break
            time.sleep(0.01)
        t_del.join(timeout=5)
        self.assertEqual(len(del_resp), 1)
        self.assertEqual((del_resp[0][0], json.loads(del_resp[0][1])['error']), (503, 'storage_error'))
        self.assertNotIn('_sync_error', json.loads(self.req('GET', f'/jobs/{sync_run["job_id"]}')[1]))

        # Worker abort on start save error sets STOP, invokes on_abort, fails /health and POST /jobs with 503.
        jid2 = json.loads(self.req('POST', '/jobs', {'script': 'echo w'})[1])['job_id']
        aborted = []
        with mock.patch.object(fg, 'save', side_effect=OSError('disk full')), contextlib.redirect_stderr(io.StringIO()):
            fg.worker(on_abort=lambda: aborted.append(True))
        self.assertEqual((fg.ACTIVE, fg.JOBS[jid2]['state'], fg.STOP.is_set(), aborted), (jid2, 'queued', True, [True]))
        self.assertEqual((self.req('GET', '/health')[0], json.loads(self.req('GET', '/health')[1])['error']),
                         (503, 'gateway_shutting_down'))
        self.assertEqual((self.req('POST', '/jobs', {'script': 'echo x'})[0],
                          json.loads(self.req('POST', '/jobs', {'script': 'echo x'})[1])['error']),
                         (503, 'gateway_shutting_down'))
        code, raw, _ = self.req('DELETE', f'/jobs/{jid2}')
        self.assertEqual((code, json.loads(raw)['state']), (200, 'cancelled'))

    def test_shutdown_behavior(self):
        s_ok, d_ok, _ = self.req('POST', '/jobs', {'script': 'echo ok', 'idempotency_key': 'before-stop'})
        self.assertEqual(s_ok, 202)
        existing_jid = json.loads(d_ok)['job_id']
        fg.KEYS['expired-key'] = {'job_id': 'e' * 32, 'expires_at': time.time() - 10}

        self.health_state.update(ok=False, docker_ok=False)
        fg.STOP.set()
        with mock.patch.object(fg, 'health') as h_spy, mock.patch.object(fg, 'whois') as w_spy:
            for payload in ({'script': 'echo a'}, {'script': 'echo b', 'idempotency_key': 'new-k'},
                            {'script': 'echo c', 'idempotency_key': 'expired-key'}):
                code, raw, hdrs = self.req('POST', '/jobs', payload)
                self.assertEqual((code, json.loads(raw)['error'], hdrs.get('Retry-After')),
                                 (503, 'gateway_shutting_down', '5'))
            code, raw, _ = self.req('POST', '/jobs', {'script': 'echo ok', 'idempotency_key': 'before-stop'})
            self.assertEqual((code, json.loads(raw)['job_id']), (202, existing_jid))
            for path in ('/health', '/whoami'):
                code, raw, hdrs = self.req('GET', path)
                self.assertEqual((code, json.loads(raw)['error'], hdrs.get('Retry-After')),
                                 (503, 'gateway_shutting_down', '5'))
            h_spy.assert_not_called()
            w_spy.assert_not_called()

        # STOP firing mid-health() still returns gateway_shutting_down on both POST /jobs and GET /health.
        for health_ok in (True, False):
            fg.STOP.clear()
            self.health_state['ok'] = health_ok
            def stop_during_health():
                fg.STOP.set()
                return dict(self.health_state)
            with mock.patch.object(fg, 'health', side_effect=stop_during_health), \
                    mock.patch.object(fg, 'whois') as w_spy:
                code, raw, hdrs = self.req('POST', '/jobs', {'script': 'echo mid'})
            self.assertEqual((code, json.loads(raw)['error'], hdrs.get('Retry-After')),
                             (503, 'gateway_shutting_down', '5'))
            w_spy.assert_not_called()

        fg.STOP.clear()
        self.health_state['ok'] = True
        with mock.patch.object(fg, 'health', side_effect=lambda: (fg.STOP.set(), dict(self.health_state))[1]):
            code, raw, hdrs = self.req('GET', '/health')
        self.assertEqual((code, json.loads(raw)['error'], hdrs.get('Retry-After')),
                         (503, 'gateway_shutting_down', '5'))


if __name__ == '__main__':
    unittest.main()
