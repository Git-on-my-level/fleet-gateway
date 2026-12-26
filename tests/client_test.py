#!/usr/bin/env python3
"""CLI contract tests for client/fleet-run against a stub gateway (no Docker)."""
import gzip
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

CLIENT = str(Path(__file__).resolve().parents[1] / 'client/fleet-run')
JID = '0123456789abcdef' * 2
COMMANDS = ('run', 'status', 'log', 'cancel', 'health', 'whoami')


def archive(name):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as tar:
        item = tarfile.TarInfo(name)
        item.size = 2
        tar.addfile(item, io.BytesIO(b'hi'))
    return out.getvalue()


class Stub(BaseHTTPRequestHandler):
    def reply(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.seen.append((self.command, self.path, body))
        code, data, headers = self.server.routes.get((self.command, self.path), (404, {'error': 'not_found'}, {}))
        data = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        for key, value in {'Content-Length': str(len(data)), **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = reply

    def log_message(self, *_args):
        pass


class ClientTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.server = HTTPServer(('127.0.0.1', 0), Stub)
        self.server.routes, self.server.seen = {}, []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.env = {k: v for k, v in os.environ.items() if k.lower() not in ('http_proxy', 'all_proxy')}
        self.env['FLEET_GATEWAY_HOST'] = f'http://127.0.0.1:{self.server.server_port}'

    def route(self, method, path, data, code=200, **headers):
        self.server.routes[method, path] = (code, data, {k.replace('_', '-'): v for k, v in headers.items()})

    def job(self, state='succeeded', artifacts=()):
        self.route('POST', '/jobs', {'job_id': JID}, 202)
        self.route('GET', f'/jobs/{JID}', {'job_id': JID, 'state': state, 'exit_code': 0,
                                           'artifacts': list(artifacts)})
        self.route('GET', f'/jobs/{JID}/log', b'log "line"\n')

    def fake_curl(self, script):
        (self.tmp / 'bin').mkdir(exist_ok=True)
        curl = self.tmp / 'bin/curl'
        curl.write_text('#!/bin/sh\n' + script, encoding='utf-8')
        curl.chmod(0o755)
        self.env['PATH'] = f"{self.tmp / 'bin'}:{self.env['PATH']}"

    def cli(self, *args, expected=0):
        result = subprocess.run(['/bin/bash', CLIENT, *args], env=self.env, cwd=self.tmp,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, expected, (args, result.stdout, result.stderr))
        return result

    def error(self, *args, expected, code):
        """Check the text error, then return the parsed --json error."""
        text = self.cli(*args, expected=expected)
        self.assertEqual(text.stdout, '')
        self.assertTrue(text.stderr.splitlines()[-1].startswith('fleet-run: '), text.stderr)
        result = self.cli('--json', *args, expected=expected)
        self.assertEqual(result.stdout, '')
        for line in (text.stderr.splitlines()[-1], result.stderr.splitlines()[-1]):
            self.assertLess(len(line.encode()), 300)
        value = json.loads(result.stderr.splitlines()[-1])
        self.assertEqual(set(value), {'code', 'message', 'retryable', 'write_sent', 'next'})
        self.assertEqual(value['code'], code, value)
        return value

    def test_help(self):
        # An empty PATH apart from cat proves help needs neither python3 nor curl.
        (self.tmp / 'only').mkdir()
        (self.tmp / 'only/cat').symlink_to('/bin/cat')
        self.env['PATH'] = str(self.tmp / 'only')
        del self.env['FLEET_GATEWAY_HOST']
        root = self.cli('--help').stdout
        self.assertIn('Usage: fleet-run COMMAND', root)
        self.assertLessEqual(len(root.encode()), 2048)
        for args in ((), ('-h',), ('help',), ('--json', '--help'), ('help', '--json')):
            result = self.cli(*args)
            self.assertEqual((result.stdout, result.stderr), (root, ''))
        for command in COMMANDS:
            leaf = self.cli(command, '--help')
            self.assertTrue(leaf.stdout.startswith(f'Usage: fleet-run {command}'))
            self.assertLessEqual(len(leaf.stdout.encode()), 1536)
            self.assertEqual(leaf.stderr, '')
            for args in ((command, '-h'), ('help', command), ('--help', command), (command, 'x', '--help')):
                self.assertEqual(self.cli(*args).stdout, leaf.stdout)
        self.assertEqual(self.server.seen, [])

    def test_usage(self):
        for args, token in (
                (('bogus',), 'bogus'), (('bogus', '--help'), 'bogus'), (('help', 'bogus'), 'bogus'),
                (('--bogus',), '--bogus'), (('run', 'true', '--bogus'), '--bogus'),
                (('status', JID, '--bogus'), '--bogus'), (('health', '-x'), '-x'),
                (('run',), 'script'), (('status',), 'job ID'), (('cancel',), 'job ID'),
                (('status', '../health'), '../health'), (('health', 'extra'), 'extra'),
                (('run', 'echo', 'hi'), 'hi'), (('status', JID, '--timeout', '5'), '--timeout'),
                (('run', 'true', '--timeout'), '--timeout'), (('run', 'true', '--timeout', '1x'), '--timeout'),
                (('run', 'true', '--timeout', '0'), '--timeout'), (('run', 'true', '--timeout', '3601'), '--timeout'),
                (('health', '--output', 'xml'), 'xml'), (('\\"\n\u00e9' * 200,), 'unknown command')):
            with self.subTest(args=args):
                value = self.error(*args, expected=2, code='usage')
                self.assertIn(token, value['message'])
                self.assertFalse(value['retryable'] or value['write_sent'])
                self.cli(*value['next'].split()[1:])
        self.assertEqual(self.server.seen, [])

    def test_config(self):
        self.error('health', '--host', 'http://[bad', expected=3, code='invalid_config')
        value = self.error('run', 'true', '--host', 'http://[bad', expected=3, code='invalid_config')
        self.assertFalse(value['write_sent'])
        self.assertEqual(value['next'], 'fleet-run health --host http://NODE:9494')
        del self.env['FLEET_GATEWAY_HOST']
        self.error('health', expected=3, code='missing_config')

    def test_http_errors(self):
        self.error('status', JID, expected=3, code='not_found')
        self.route('GET', '/whoami', {'error': 'denied'}, 403)
        self.error('whoami', expected=3, code='auth')
        self.route('GET', '/health', {'ok': False, 'docker_ok': False}, 503)
        value = self.error('health', expected=6, code='unavailable')
        self.assertIn('docker_ok=false', value['message'])
        self.assertTrue(value['retryable'])
        self.route('GET', '/health', b'<html>')
        self.error('health', expected=6, code='bad_response')
        self.route('POST', '/jobs', {'error': 'queue_full'}, 429, Retry_After='5')
        value = self.error('run', 'true', expected=6, code='unavailable')
        self.assertIn('retry after 5s', value['message'])
        self.assertTrue(value['retryable'] and not value['write_sent'])
        self.route('POST', '/jobs', {'error': 'gateway_shutting_down'}, 503, Retry_After='5')
        value = self.error('run', 'true', expected=6, code='unavailable')
        self.assertIn('gateway_shutting_down', value['message'])
        self.assertIn('retry after 5s', value['message'])
        self.assertTrue(value['retryable'] and not value['write_sent'])
        self.route('GET', '/health', b'<html>down</html>', 503, RETRY_AFTER='7  ')
        value = self.error('health', expected=6, code='unavailable')
        self.assertIn('retry after 7s', value['message'])
        self.route('POST', '/jobs', {'error': 'explicit script string required'}, 400)
        self.error('run', ' ', expected=2, code='rejected')

    def test_transport(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            closed = f'127.0.0.1:{sock.getsockname()[1]}'
            value = self.error('run', 'true', '--host', closed, expected=6, code='transport')
        self.assertTrue(value['retryable'] and not value['write_sent'])

    def test_connect_timeout_is_unavailable(self):
        self.fake_curl('printf "000 0"; echo "curl: (28) Connection timed out" >&2; exit 28\n')
        self.error('health', expected=6, code='transport')

    def test_response_timeout(self):
        self.fake_curl('printf "000 99"; echo "curl: (28) Operation timed out" >&2; exit 28\n')
        value = self.error('health', expected=8, code='request_timeout')
        self.assertTrue(value['retryable'] and not value['write_sent'])
        # The job may exist: only a retry with the same key is safe.
        value = self.error('run', 'true', expected=8, code='request_timeout')
        self.assertTrue(value['write_sent'] and not value['retryable'])
        self.assertRegex(value['next'], r"^fleet-run run 'SCRIPT' --key [0-9a-f-]{36}$")
        value = self.error('run', 'true', '--key', 'mine', expected=8, code='request_timeout')
        self.assertTrue(value['write_sent'] and value['retryable'])

    def test_lost_after_submit(self):
        self.route('POST', '/jobs', {'job_id': JID}, 202)
        self.route('GET', f'/jobs/{JID}', {}, 500)
        value = self.error('run', 'true', expected=6, code='unavailable')
        self.assertEqual(value['next'], 'fleet-run status ' + JID)
        self.assertTrue(value['write_sent'] and not value['retryable'])

    def test_job_exit_codes(self):
        for state, expected in (('succeeded', 0), ('failed', 1), ('cancelled', 1), ('timed_out', 8)):
            self.job(state)
            for args in (('status', JID), ('run', 'true', '--json')):
                with self.subTest(state=state, args=args):
                    self.assertEqual(json.loads(self.cli(*args, expected=expected).stdout)['state'], state)
        self.job('running')
        self.cli('status', JID)

    def test_json_any_position(self):
        self.job()
        self.route('GET', '/health', {'ok': True})
        self.route('GET', '/whoami', {'caller_ip': 'x'})
        self.route('DELETE', f'/jobs/{JID}', {'job_id': JID, 'state': 'cancelled'})
        for args in (('run', 'true'), ('run', 'true', '--no-wait'), ('status', JID), ('log', JID),
                     ('cancel', JID), ('health',), ('whoami',)):
            for flag in (('--json',), ('--output', 'json')):
                for at in range(len(args) + 1):
                    out = self.cli(*args[:at], *flag, *args[at:]).stdout
                    self.assertEqual(out, json.dumps(json.loads(out), separators=(',', ':')) + '\n')
        self.assertEqual(self.cli('log', JID).stdout, 'log "line"\n')
        self.assertEqual(json.loads(self.cli('log', JID, '--json').stdout),
                         {'job_id': JID, 'truncated': False, 'log': 'log "line"\n'})
        self.route('GET', f'/jobs/{JID}/log', b'cut\n', X_Log_Truncated='true')
        self.assertEqual(json.loads(self.cli('log', JID, '--json').stdout),
                         {'job_id': JID, 'truncated': True, 'log': 'cut\n'})
        self.route('GET', f'/jobs/{JID}/log', b'notcut\n', X_Log_Truncated='true-ish')
        self.assertEqual(json.loads(self.cli('log', JID, '--json').stdout),
                         {'job_id': JID, 'truncated': False, 'log': 'notcut\n'})
        self.assertEqual(self.cli('run', 'true', '--no-wait').stdout, JID + '\n')

    def test_request_body(self):
        self.job()
        self.cli('--timeout', '0060', 'run', '--key', 'k', '--no-wait', '--', '--help "\u00e9"')
        self.assertEqual(json.loads(self.server.seen[-1][2]),
                         {'script': '--help "\u00e9"', 'timeout_seconds': 60, 'idempotency_key': 'k'})
        large = 'echo ' + 'a' * 2500
        self.cli('run', large, '--no-wait')
        self.assertEqual(json.loads(self.server.seen[-1][2])['script'], large)

    def test_artifacts(self):
        self.job(artifacts=['work.tar.gz'])
        path = f'/jobs/{JID}/artifacts/work.tar.gz'
        conflict = io.BytesIO()
        with tarfile.open(fileobj=conflict, mode='w:gz') as tar:
            for member in ('a', 'a/b'):
                item = tarfile.TarInfo(member)
                item.size = 2
                tar.addfile(item, io.BytesIO(b'hi'))
        nul_member = io.BytesIO()
        with tarfile.open(fileobj=nul_member, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
            item = tarfile.TarInfo('..\x00/foo')
            item.size = 2
            tar.addfile(item, io.BytesIO(b'hi'))
        slash_file = io.BytesIO()
        with tarfile.open(fileobj=slash_file, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
            item = tarfile.TarInfo('dirlike/')
            item.type = tarfile.REGTYPE
            item.size = 2
            tar.addfile(item, io.BytesIO(b'hi'))
        def special_tar(name, typ, linkname=''):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
                item = tarfile.TarInfo(name)
                item.type = typ
                item.linkname = linkname
                tar.addfile(item)
            return out.getvalue()

        for data, message in ((archive('../evil'), 'unsafe tar member'), (archive(''), 'unsafe tar member'),
                              (archive('.'), 'unsafe tar member'), (nul_member.getvalue(), 'unsafe tar member'),
                              (slash_file.getvalue(), 'unsafe tar member'),
                              (special_tar('sym', tarfile.SYMTYPE, '/etc/passwd'), 'unsafe tar member'),
                              (special_tar('hard', tarfile.LNKTYPE, '/etc/passwd'), 'unsafe tar member'),
                              (special_tar('adir', tarfile.DIRTYPE), 'unsafe tar member'),
                              (b'junk', 'invalid artifact'),
                              (conflict.getvalue(), 'artifact extraction failed')):
            self.route('GET', path, data)
            self.assertIn(message, self.error('run', 'true', expected=4, code='artifact_refused')['message'])
        self.assertEqual(list(self.tmp.iterdir()), [])
        self.route('GET', path, archive('hi.txt'))
        self.cli('run', 'true')
        self.assertEqual((self.tmp / f'fleet-run-artifacts-{JID}/hi.txt').read_text(encoding='utf-8'), 'hi')
        self.assertIn('already exists', self.error('run', 'true', expected=4, code='artifact_refused')['message'])

    def test_curl_meta_edge_cases_and_malformed_json_fields(self):
        # Single-token meta ("000") or all-zero bytes ("000 000") must not mark write_sent=True.
        for meta in ('000', '000 000'):
            with self.subTest(meta=meta):
                (self.tmp / 'bin').mkdir(exist_ok=True)
                curl = self.tmp / 'bin/curl'
                curl.write_text(f'#!/bin/sh\nprintf "{meta}"; echo "curl: (7) failed" >&2; exit 7\n', encoding='utf-8')
                curl.chmod(0o755)
                saved_path = self.env['PATH']
                self.env['PATH'] = f"{self.tmp / 'bin'}:{saved_path}"
                try:
                    value = self.error('run', 'true', expected=6, code='transport')
                    self.assertFalse(value['write_sent'])
                finally:
                    self.env['PATH'] = saved_path

        # Non-scalar JSON fields and malformed job_ids must fail closed as bad_response (exit 6).
        self.route('GET', f'/jobs/{JID}', {'job_id': JID, 'state': ['succeeded']})
        self.error('status', JID, expected=6, code='bad_response')
        for bad_jid in ('short', 'G' * 32, '../' + 'a' * 29):
            with self.subTest(bad_jid=bad_jid):
                self.route('POST', '/jobs', {'job_id': bad_jid}, 202)
                value = self.error('run', 'true', '--no-wait', expected=6, code='bad_response')
                self.assertTrue(value['write_sent'] and not value['retryable'])
                self.assertRegex(value['next'], r"^fleet-run run 'SCRIPT' --key [0-9a-f-]{36}$")

        # Non-list artifacts field must not trigger a bogus download.
        self.route('POST', '/jobs', {'job_id': JID}, 202)
        self.route('GET', f'/jobs/{JID}', {'job_id': JID, 'state': 'succeeded', 'exit_code': 0,
                                           'artifacts': 'not-a-list-work.tar.gz'})
        self.route('GET', f'/jobs/{JID}/log', b'ok\n')
        self.cli('run', 'true')
        self.assertFalse((self.tmp / f'fleet-run-artifacts-{JID}').exists())

    def test_post_500_and_zero_size_request_timeouts_and_host_locale_edge_cases(self):
        # HTTP 500 on POST /jobs must mark write_sent=True and require --key even when curl reports size_request=0.
        self.route('POST', '/jobs', {}, 500)
        value = self.error('run', 'true', expected=6, code='unavailable')
        self.assertTrue(value['write_sent'] and not value['retryable'])
        self.assertRegex(value['next'], r"^fleet-run run 'SCRIPT' --key [0-9a-f-]{36}$")
        value_keyed = self.error('run', 'true', '--key', 'mine', expected=6, code='unavailable')
        self.assertTrue(value_keyed['write_sent'] and value_keyed['retryable'])

        # Multiple trailing slashes on --host normalize cleanly; UTF-8 JSON works under LC_ALL=C / PYTHONUTF8=0.
        self.route('GET', '/health', {'ok': True})
        self.route('GET', f'/jobs/{JID}', {'job_id': JID, 'state': 'succeeded', 'exit_code': 0,
                                           'artifacts': ['caf\u00e9.txt']})
        host_slashes = self.env['FLEET_GATEWAY_HOST'] + '///'
        self.assertEqual(json.loads(self.cli('health', '--host', host_slashes).stdout), {'ok': True})
        saved_lc = self.env.get('LC_ALL')
        saved_utf8 = self.env.get('PYTHONUTF8')
        self.env['LC_ALL'] = 'C'
        self.env['PYTHONUTF8'] = '0'
        try:
            out = json.loads(self.cli('status', JID, '--json').stdout)
            self.assertEqual(out['artifacts'], ['caf\u00e9.txt'])
        finally:
            if saved_lc is None:
                self.env.pop('LC_ALL', None)
            else:
                self.env['LC_ALL'] = saved_lc
            if saved_utf8 is None:
                self.env.pop('PYTHONUTF8', None)
            else:
                self.env['PYTHONUTF8'] = saved_utf8

        # macOS curl 8.7+ reports size_request=0 with nonzero size_upload / time_pretransfer on response timeout.
        saved_path = self.env['PATH']
        (self.tmp / 'bin').mkdir(exist_ok=True)
        curl = self.tmp / 'bin/curl'
        self.env['PATH'] = f"{self.tmp / 'bin'}:{saved_path}"
        try:
            curl.write_text('#!/bin/sh\nprintf "000 0 17 0.000336"; echo "curl: (28) Operation timed out" >&2; exit 28\n', encoding='utf-8')
            curl.chmod(0o755)
            v_post = self.error('run', 'true', expected=8, code='request_timeout')
            self.assertTrue(v_post['write_sent'] and not v_post['retryable'])
            self.assertRegex(v_post['next'], r"^fleet-run run 'SCRIPT' --key [0-9a-f-]{36}$")

            curl.write_text('#!/bin/sh\nprintf "000 0 0 0,000336"; echo "curl: (28) Operation timed out" >&2; exit 28\n', encoding='utf-8')
            v_get = self.error('health', expected=8, code='request_timeout')
            self.assertTrue(v_get['retryable'] and not v_get['write_sent'])

            curl.write_text('#!/bin/sh\nprintf "000 0 0 0.000000"; echo "curl: (28) Connection timed out" >&2; exit 28\n', encoding='utf-8')
            v_conn = self.error('health', expected=6, code='transport')
            self.assertTrue(v_conn['retryable'] and not v_conn['write_sent'])

            # Non-standard curl stderr line 1 and empty stderr must never yield blank error messages.
            curl.write_text('#!/bin/sh\nprintf "000 0 0 0.000000"; echo "TLS cert rejected" >&2; exit 60\n', encoding='utf-8')
            v_tls = self.error('health', expected=6, code='transport')
            self.assertIn('TLS cert rejected', v_tls['message'])
            self.assertFalse(v_tls['retryable'])

            curl.write_text('#!/bin/sh\nprintf "000 0 0 0.000000"; exit 60\n', encoding='utf-8')
            v_empty = self.error('health', expected=6, code='transport')
            self.assertIn('curl exit 60', v_empty['message'])
        finally:
            self.env['PATH'] = saved_path

    def test_tar_hardening_paths_modes_devices_duplicates_trailing_and_size_bombs(self):
        self.job(artifacts=['work.tar.gz'])
        path = f'/jobs/{JID}/artifacts/work.tar.gz'

        def make_gz(builder):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode='w:gz', format=tarfile.PAX_FORMAT, encoding='utf-8') as tar:
                builder(tar)
            return out.getvalue()

        def special(name, typ, mode=0o644, linkname='', pax=None, payload=b''):
            def _b(tar):
                ti = tarfile.TarInfo(name)
                ti.type = typ
                ti.mode = mode
                ti.linkname = linkname
                if pax:
                    ti.pax_headers = pax
                ti.size = len(payload)
                tar.addfile(ti, io.BytesIO(payload) if payload else None)
            return make_gz(_b)

        def dup_members(tar):
            for data in (b'v1', b'v2'):
                ti = tarfile.TarInfo('dup.txt')
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))

        # Smuggled non-zero bytes after tar EOF zero blocks.
        raw_tar = io.BytesIO()
        with tarfile.open(fileobj=raw_tar, mode='w', format=tarfile.PAX_FORMAT, encoding='utf-8') as tar:
            ti = tarfile.TarInfo('ok.txt')
            ti.size = 2
            tar.addfile(ti, io.BytesIO(b'hi'))
        smuggled_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=smuggled_buf, mode='wb') as gz:
            gz.write(raw_tar.getvalue()[:2048] + b'SMUGGLED' + b'\0' * 504)

        # Declared member size > 512 MiB in a tiny PAX header (instant detection without writing 512 MiB).
        huge_hdr_raw = io.BytesIO()
        ti_huge = tarfile.TarInfo('huge.bin')
        ti_huge.size = 512 * 1024 * 1024 + 1
        huge_hdr_raw.write(ti_huge.tobuf(tarfile.PAX_FORMAT, encoding='utf-8'))
        huge_hdr_gz = io.BytesIO()
        with gzip.GzipFile(fileobj=huge_hdr_gz, mode='wb') as gz:
            gz.write(huge_hdr_raw.getvalue())

        # Trailing gzip decompression bomb (> 512 MiB decompressed zeros after empty tar).
        bomb_gz = io.BytesIO()
        with gzip.GzipFile(fileobj=bomb_gz, mode='wb', compresslevel=1) as gz:
            chunk = b'\0' * (1024 * 1024)
            for _ in range(513):
                gz.write(chunk)

        cases = [
            (archive('./dot.txt'), 'unsafe tar member'),
            (archive('a/./b.txt'), 'unsafe tar member'),
            (archive('a//b.txt'), 'unsafe tar member'),
            (special('fifo', tarfile.FIFOTYPE), 'unsafe tar member'),
            (special('chrdev', tarfile.CHRTYPE), 'unsafe tar member'),
            (special('blkdev', tarfile.BLKTYPE), 'unsafe tar member'),
            (special('suid', tarfile.REGTYPE, mode=0o4755, payload=b'x'), 'unsafe tar member'),
            (special('sgid', tarfile.REGTYPE, mode=0o2755, payload=b'x'), 'unsafe tar member'),
            (special('sticky', tarfile.REGTYPE, mode=0o1755, payload=b'x'), 'unsafe tar member'),
            (special('sneaky', tarfile.REGTYPE, linkname='/etc/passwd', payload=b'x'), 'unsafe tar member'),
            (special('paxlink', tarfile.REGTYPE, pax={'linkpath': '/etc/passwd'}, payload=b'x'), 'unsafe tar member'),
            (special('sparse', tarfile.REGTYPE, pax={'GNU.sparse.major': '1'}, payload=b'x'), 'unsafe tar member'),
            (make_gz(dup_members), 'unsafe tar member'),
            (smuggled_buf.getvalue(), 'unsafe tar member'),
            (huge_hdr_gz.getvalue(), 'exceeds 512 MiB'),
            (bomb_gz.getvalue(), 'exceeds 512 MiB'),
        ]
        for data, expected_msg in cases:
            with self.subTest(expected_msg=expected_msg, size=len(data)):
                self.route('GET', path, data)
                err = self.error('run', 'true', expected=4, code='artifact_refused')
                self.assertIn(expected_msg, err['message'])
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_http_408_invalid_state_multi_headers_globoff_and_c_locale_utf8(self):
        # 1. HTTP 408 on POST /jobs exits 8 request_timeout with retryable=True and write_sent=False.
        self.route('POST', '/jobs', {'error': 'request_timeout'}, 408)
        v408 = self.error('run', 'true', expected=8, code='request_timeout')
        self.assertTrue(v408['retryable'] and not v408['write_sent'])

        # 2. Unknown or null state values fail closed as bad_response (exit 6).
        for bad_state in (None, 'bogus_state', 123):
            with self.subTest(bad_state=bad_state):
                self.route('GET', f'/jobs/{JID}', {'job_id': JID, 'state': bad_state})
                self.error('status', JID, expected=6, code='bad_response')

        # 3. Only the final HTTP response header block is consulted (ignoring earlier 100 Continue / proxy headers).
        saved_path = self.env['PATH']
        self.fake_curl(
            'out=; hdr=\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  case "$1" in -o) out=$2; shift 2 ;; -D) hdr=$2; shift 2 ;; *) shift ;; esac\n'
            'done\n'
            'printf "HTTP/1.1 100 Continue\\r\\nX-Log-Truncated: true\\r\\n\\r\\nHTTP/1.1 200 OK\\r\\n\\r\\n" > "$hdr"\n'
            'printf "hello\\n" > "$out"\n'
            'printf "200 10 0 0.001"\n'
        )
        try:
            log_obj = json.loads(self.cli('log', JID, '--json').stdout)
            self.assertEqual(log_obj, {'job_id': JID, 'truncated': False, 'log': 'hello\n'})
        finally:
            self.env['PATH'] = saved_path

        # 4. Under LC_ALL=C PYTHONUTF8=0: UTF-8 scripts, keys, non-ASCII error bodies, and UTF-8 tar artifacts work.
        saved_lc = self.env.get('LC_ALL')
        saved_utf8 = self.env.get('PYTHONUTF8')
        self.env['LC_ALL'] = 'C'
        self.env['PYTHONUTF8'] = '0'
        try:
            self.route('POST', '/jobs', {'error': 'bad caf\u00e9 input'}, 400)
            v_err = self.error('run', 'echo caf\u00e9', '--key', 'k-\u00e9', expected=2, code='rejected')
            self.assertIn('bad caf', v_err['message'])
            sent_body = json.loads(self.server.seen[-1][2])
            self.assertEqual(sent_body['script'], 'echo caf\u00e9')
            self.assertEqual(sent_body['idempotency_key'], 'k-\u00e9')

            self.job(artifacts=['work.tar.gz'])
            self.route('GET', f'/jobs/{JID}/artifacts/work.tar.gz', archive('caf\u00e9.txt'))
            self.cli('run', 'echo caf\u00e9')
            self.assertEqual((self.tmp / f'fleet-run-artifacts-{JID}/caf\u00e9.txt').read_text(encoding='utf-8'), 'hi')
        finally:
            if saved_lc is None:
                self.env.pop('LC_ALL', None)
            else:
                self.env['LC_ALL'] = saved_lc
            if saved_utf8 is None:
                self.env.pop('PYTHONUTF8', None)
            else:
                self.env['PYTHONUTF8'] = saved_utf8

        # 5. --globoff prevents curl from expanding {a,b} into multiple HTTP requests.
        before = len(self.server.seen)
        self.error('health', '--host', self.env['FLEET_GATEWAY_HOST'] + '/{a,b}', expected=6, code='http_error')
        # Exact 2 runs in self.error (text + --json) => 2 requests total, not 4.
        self.assertEqual(len(self.server.seen) - before, 2)


if __name__ == '__main__':
    unittest.main()
