#!/usr/bin/env python3
"""Tokenless, single-worker disposable shell gateway. Python 3.10+, stdlib only."""
import collections
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

VERSION = '1.0.0'
RAW_ROOT = Path(os.environ.get('WORKER_ROOT', '/var/lib/fleet-gateway'))
ROOT = RAW_ROOT.resolve()
AUDIT = Path(os.environ.get('FLEET_GATEWAY_AUDIT', '/var/log/fleet-gateway/runs.jsonl'))
IMAGE = os.environ.get('FLEET_GATEWAY_IMAGE', 'fleet-gateway-worker:1')
PORT = int(os.environ.get('FLEET_GATEWAY_PORT', '9494'))
CAPACITY = int(os.environ.get('FLEET_GATEWAY_QUEUE_CAPACITY', '8'))
RESERVE = int(os.environ.get('FLEET_GATEWAY_DISK_RESERVE', str(2 * 1024**3)))
RETENTION = int(os.environ.get('FLEET_GATEWAY_RETENTION_SECONDS', '3600'))
LOG_CAP = 8 * 1024**2
TAR_CAP = 512 * 1024**2
LABEL = 'fleet-gateway.job'
OWNER = 'fleet-gateway.owner=' + hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:20]
CV = threading.Condition(threading.RLock())
AUDIT_LOCK = threading.Lock()
JOBS = {}
QUEUE = collections.deque()
KEYS = {}
ACTIVE = None
STOP = threading.Event()


def command(args, timeout=15):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(args, 127, b'', str(exc).encode())


class PostReplaceSyncError(OSError):
    """Raised when atomic() replaced the target file but syncing the parent directory failed."""


def atomic(path, value):
    tmp = path.with_suffix('.tmp')
    opened = False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(f'refusing non-regular temp file: {tmp}')
            out = os.fdopen(fd, 'w', encoding='utf-8')
        except BaseException:
            os.close(fd)
            raise
        opened = True
        with out:
            json.dump(value, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        if opened:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    try:
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise PostReplaceSyncError(exc.errno, exc.strerror or str(exc)) from exc


def _rmtree(path):
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        return
    except OSError:
        if os.path.islink(path):
            return
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        for parent, dirs, _files in os.walk(path, followlinks=False):
            for name in dirs:
                child = os.path.join(parent, name)
                if not os.path.islink(child):
                    try:
                        os.chmod(child, 0o700)
                    except OSError:
                        pass
        shutil.rmtree(path, ignore_errors=True)


def folder(job):
    return ROOT / 'jobs' / job['job_id']


def save(job):
    atomic(folder(job) / 'job.json', job)


def audit(event, job):
    try:
        with AUDIT_LOCK:
            AUDIT.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(AUDIT, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError('audit path must be a regular file')
                out = os.fdopen(fd, 'a', encoding='utf-8')
            except BaseException:
                os.close(fd)
                raise
            with out:
                out.write(json.dumps({'ts': time.time(), 'event': event,
                                      'job_id': job['job_id'], 'state': job['state'],
                                      'caller': job['caller'], 'reason': job.get('reason')}) + '\n')
    except OSError as exc:
        print(f'audit error: {exc}', file=sys.stderr, flush=True)


def whois(ip):
    if STOP.is_set():
        return {'status': 'unavailable'}
    result = command(['tailscale', 'whois', '--json', ip], 3)
    if result.returncode != 0:
        return {'status': 'unavailable'}
    try:
        data = json.loads(result.stdout)
        node = data['Node']
        if not isinstance(node, dict):
            raise TypeError('invalid node')
        profile = data.get('UserProfile')
        user = profile.get('LoginName') if isinstance(profile, dict) else None
        return {'status': 'ok', 'node_name': node.get('Name'),
                'node_id': node.get('ID'), 'user': user}
    except (ValueError, KeyError, TypeError):
        return {'status': 'unavailable'}


def health():
    docker_ok = command(['docker', 'info', '--format', '{{.ServerVersion}}'], 5).returncode == 0
    image_ok = docker_ok and command(['docker', 'image', 'inspect', IMAGE], 5).returncode == 0
    try:
        free = shutil.disk_usage(ROOT).free
        disk_ok = free >= RESERVE
    except OSError:
        free, disk_ok = 0, False
    with CV:
        return {'ok': docker_ok and image_ok and disk_ok,
                'workers': [{'state': 'busy' if ACTIVE else 'idle', 'job_id': ACTIVE}],
                'queue_length': len(QUEUE), 'docker_ok': docker_ok, 'image_ok': image_ok,
                'disk_free_bytes': free, 'version': VERSION}


def remove_container(job_id):
    """Absence is proven by a successful daemon listing, never a failed inspect."""
    ps = ['docker', 'ps', '-aq', '--filter', f'label={LABEL}={job_id}', '--filter', f'label={OWNER}']
    result = command(ps)
    if result.returncode or not result.stdout.strip():
        return result.returncode == 0
    for cid in result.stdout.decode(errors='replace').split():
        command(['docker', 'kill', cid])
        command(['docker', 'rm', '-f', cid])
    result = command(ps)
    return result.returncode == 0 and not result.stdout.strip()


def sweep_orphans():
    if STOP.is_set():
        return False
    # Snapshot ACTIVE before and after docker ps so cleanup never kills live work or stalls CV.
    with CV:
        active_before = ACTIVE
    result = command(['docker', 'ps', '-a', '--filter', f'label={LABEL}', '--filter', f'label={OWNER}',
                      '--format', f'{{{{.Label "{LABEL}"}}}}'])
    if result.returncode:
        return False
    for jid in dict.fromkeys(line.strip() for line in result.stdout.decode(errors='replace').splitlines()):
        if STOP.is_set():
            return False
        if not jid:
            continue
        with CV:
            is_active = jid in (active_before, ACTIVE)
        if not is_active and not remove_container(jid):
            return False
    return True


class LimitedWriter:
    def __init__(self, stream):
        self.stream, self.count = stream, 0

    def write(self, data):
        self.count += len(data)
        if self.count > TAR_CAP:
            raise OverflowError('uncompressed artifact archive exceeds 512 MiB')
        return self.stream.write(data)


def publish(job):
    base = folder(job)
    dest = base / 'published'
    manifest = {}
    skipped = 0
    total = 0
    def _raise(exc):
        raise exc

    def _normalize_tarinfo(info):
        info.uid = 0
        info.gid = 0
        info.uname = ''
        info.gname = ''
        info.mode = 0o444
        return info

    tar_tmp_opened = False
    try:
        dest.mkdir()
        work = base / 'scratch' / 'work'
        if not stat.S_ISDIR(work.lstat().st_mode):
            raise OSError('work must remain a real directory, not a symlink')
        for parent, dirs, files in os.walk(work, followlinks=False, onerror=_raise):
            kept = []
            for name in dirs:
                path = Path(parent) / name
                if name.startswith('.') or path.is_symlink() or (parent == str(work) and name == 'work.tar.gz'):
                    skipped += 1
                else:
                    kept.append(name)
            dirs[:] = kept
            for name in files:
                source = Path(parent) / name
                if name.startswith('.') or not stat.S_ISREG(source.lstat().st_mode):
                    skipped += 1
                    continue
                relative = source.relative_to(work).as_posix()
                # Archive itself has a reserved public name.
                if relative == 'work.tar.gz':
                    skipped += 1
                    continue
                relative.encode('utf-8')
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                try:
                    inp = os.fdopen(fd, 'rb')
                except BaseException:
                    os.close(fd)
                    raise
                with inp:
                    if not stat.S_ISREG(os.fstat(inp.fileno()).st_mode):
                        skipped += 1
                        continue
                    target = dest / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open('wb') as out:
                        while True:
                            chunk = inp.read(65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > TAR_CAP:
                                raise OverflowError('artifact data exceeds 512 MiB')
                            out.write(chunk)
                target.chmod(0o444)
                manifest[relative] = 'published/' + relative
        tar_tmp = base / 'work.tar.gz.tmp'
        tfd = os.open(tar_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            tar_fh = os.fdopen(tfd, 'wb')
        except BaseException:
            os.close(tfd)
            raise
        tar_tmp_opened = True
        with tar_fh:
            with gzip.GzipFile(filename='', mode='wb', fileobj=tar_fh) as gz:
                with tarfile.open(fileobj=LimitedWriter(gz), mode='w|', format=tarfile.PAX_FORMAT, encoding='utf-8') as archive:
                    for name in sorted(manifest):
                        archive.add(base / manifest[name], arcname=name, recursive=False, filter=_normalize_tarinfo)
        os.replace(tar_tmp, base / 'work.tar.gz')
        manifest['work.tar.gz'] = 'work.tar.gz'
        with CV:
            job.update(manifest=manifest, artifacts=sorted(manifest), published_ok=True)
    except (OSError, OverflowError, tarfile.TarError, UnicodeError) as exc:
        _rmtree(dest)
        if tar_tmp_opened:
            try:
                (base / 'work.tar.gz.tmp').unlink(missing_ok=True)
            except OSError:
                pass
        with CV:
            job['artifacts_truncated'] = isinstance(exc, OverflowError)
            job['publication_error'] = {'code': 'artifact_limit' if isinstance(exc, OverflowError) else 'storage_error', 'detail': str(exc)}
    with CV:
        job['artifacts_skipped'] = skipped


def finish(job, state, reason=None):
    now = time.time()
    updated = {**job, 'state': state, 'finished_at': now, 'expires_at': now + RETENTION}
    if reason:
        updated['reason'] = {'code': reason}
    else:
        updated.pop('reason', None)
    replaced = False
    try:
        save(updated)
        replaced = True
    except PostReplaceSyncError:
        replaced = True
        raise
    finally:
        if replaced:
            job.clear()
            job.update(updated)
            audit('finished', job)
            CV.notify_all()


def execute(job):
    base = folder(job)
    name = 'fleet-gateway-' + job['job_id']
    proc = None
    reader = None
    container_attempted = False
    state, reason = 'failed', 'docker_error'
    try:
        with CV:
            cancelled = job.get('cancel_requested', False) or STOP.is_set()
        if not cancelled:
            container_attempted = True
            args = ['docker', 'create', '--rm', '--name', name, '--label', f'{LABEL}={job["job_id"]}', '--label', OWNER,
                    '--memory', '2g', '--memory-swap', '2g', '--cpus', '2', '--pids-limit', '256',
                    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                    '--log-driver', 'json-file', '--log-opt', 'max-size=10m', '--log-opt', 'max-file=3',
                    '-w', '/work', '-v', f'{base / "scratch"}:/work', IMAGE, 'bash', '/task.sh']
            created = command(args, 60)
            if created.returncode:
                raise RuntimeError(created.stderr.decode(errors='replace'))
            with CV:
                cancelled = job.get('cancel_requested', False) or STOP.is_set()
        if not cancelled:
            copied = command(['docker', 'cp', str(base / 'task.sh'), name + ':/task.sh'])
            if copied.returncode:
                raise RuntimeError(copied.stderr.decode(errors='replace'))
            with CV:
                cancelled = job.get('cancel_requested', False) or STOP.is_set()
        if cancelled:
            state, reason = 'cancelled', 'cancelled'
        else:
            proc = subprocess.Popen(['docker', 'start', '-a', name], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

            def drain():
                try:
                    try:
                        written = 0
                        truncated = False
                        with (base / 'log').open('wb') as out:
                            while True:
                                data = proc.stdout.read1(65536)
                                if not data:
                                    break
                                if truncated:
                                    continue
                                remaining = LOG_CAP - written
                                part = data[:remaining]
                                if part:
                                    out.write(part)
                                    out.flush()
                                    written += len(part)
                                overflow = len(data) > remaining
                                with CV:
                                    job['log_size'] = written
                                    if overflow:
                                        job['log_truncated'] = True
                                        truncated = True
                    except OSError as exc:
                        with CV:
                            job['log_error'] = str(exc)
                        # Keep draining so a full pipe cannot block container cleanup.
                        try:
                            while proc.stdout.read(65536):
                                pass
                        except OSError:
                            pass
                finally:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

            t = threading.Thread(target=drain, daemon=True)
            t.start()
            reader = t
            deadline = time.monotonic() + job['timeout_seconds']
            while proc.poll() is None:
                with CV:
                    cancelled = job.get('cancel_requested', False) or STOP.is_set()
                if cancelled or time.monotonic() >= deadline:
                    state = 'cancelled' if cancelled else 'timed_out'
                    reason = state
                    break
                time.sleep(0.1)
            else:
                with CV:
                    job['exit_code'] = proc.returncode
                    job['execution_ok'] = proc.returncode == 0
                state = 'succeeded' if proc.returncode == 0 else 'failed'
                reason = None if proc.returncode == 0 else 'execution_error'
    except (OSError, RuntimeError) as exc:
        with CV:
            job['error_detail'] = str(exc)
    finally:
        # A dead daemon leaves this worker occupied until removal can be proven.
        while container_attempted and not remove_container(job['job_id']):
            with CV:
                if job.get('reason') != {'code': 'cleanup_pending'}:
                    updated = {**job, 'reason': {'code': 'cleanup_pending'}}
                    try:
                        save(updated)
                        job['reason'] = updated['reason']
                    except PostReplaceSyncError:
                        job['reason'] = updated['reason']
                    except OSError:
                        pass
            time.sleep(2)
        if proc:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if reader:
            reader.join(timeout=10)
        elif proc and proc.stdout:
            try:
                proc.stdout.close()
            except OSError:
                pass
        publish(job)
        with CV:
            if job.get('log_error') and state == 'succeeded':
                state, reason = 'failed', 'storage_error'
            if not job['published_ok'] and state == 'succeeded':
                state, reason = 'failed', 'publication_error'
            if job.get('cancel_requested'):
                state, reason = 'cancelled', 'cancelled'
                job['execution_ok'] = False
            finish(job, state, reason)


def worker():
    global ACTIVE
    while not STOP.is_set():
        try:
            with CV:
                CV.wait_for(lambda: QUEUE or STOP.is_set())
                if STOP.is_set():
                    return
                jid = QUEUE.popleft()
                job = JOBS.get(jid)
                if not job or job['state'] != 'queued':
                    continue
                ACTIVE = jid
                updated = {**job, 'state': 'running', 'started_at': time.time()}
                try:
                    save(updated)
                except PostReplaceSyncError:
                    job.update(updated)
                    raise
                job.update(updated)
            execute(job)
        except Exception as exc:
            # Fail closed: do not release the worker on unexpected persistence errors.
            print(f'worker stopped: {exc}', file=sys.stderr, flush=True)
            return
        with CV:
            ACTIVE = None
            CV.notify_all()


def janitor():
    last_sweep = None
    while not STOP.wait(10):
        now = time.time()
        expired_dirs = []
        try:
            with CV:
                for jid, job in list(JOBS.items()):
                    if job.get('expires_at') and job['expires_at'] <= now and jid != ACTIVE:
                        expired_dirs.append(folder(job))
                        del JOBS[jid]
                keys_changed = False
                for key, entry in list(KEYS.items()):
                    if entry['expires_at'] <= now:
                        del KEYS[key]
                        keys_changed = True
                if keys_changed:
                    atomic(ROOT / 'idempotency.json', KEYS)
        except OSError as exc:
            print(f'janitor error: {exc}', file=sys.stderr, flush=True)
        finally:
            for path in expired_dirs:
                _rmtree(path)
        mono = time.monotonic()
        if not STOP.is_set() and (last_sweep is None or mono - last_sweep >= 3600) and sweep_orphans():
            last_sweep = mono


def _replay_or_stopping(key):
    if key:
        with CV:
            entry = KEYS.get(key)
            if entry and entry['expires_at'] > time.time():
                return (202, {'job_id': entry['job_id']}, None)
            if STOP.is_set():
                return (503, {'error': 'gateway_shutting_down'}, {'Retry-After': '5'})
    elif STOP.is_set():
        return (503, {'error': 'gateway_shutting_down'}, {'Retry-After': '5'})
    return None


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def send(self, code, value, headers=None):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != '/jobs':
            return self.send(404, {'error': 'not_found'})
        try:
            if 'Transfer-Encoding' in self.headers:
                raise ValueError('Transfer-Encoding unsupported')
            lengths = self.headers.get_all('Content-Length', [])
            if len(lengths) != 1:
                raise ValueError('one Content-Length required')
            raw_len = lengths[0].strip(' \t')
            if not raw_len.isascii() or not raw_len.isdigit():
                raise ValueError('invalid Content-Length')
            trimmed = raw_len.lstrip('0') or '0'
            if len(trimmed) > 7:
                return self.send(413, {'error': 'body_too_large'})
            length = int(trimmed)
            if length > 1024**2:
                return self.send(413, {'error': 'body_too_large'})
            if length == 0:
                raise ValueError('empty body')
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError('incomplete body')
            data = json.loads(body)
            if not isinstance(data, dict) or not isinstance(data.get('script'), str) or not data['script'].strip():
                raise ValueError('explicit script string required')
            script_bytes = data['script'].encode('utf-8')
            if data.get('job_type', 'shell') != 'shell':
                raise ValueError('only shell job_type supported')
            timeout = data.get('timeout_seconds', 900)
            if type(timeout) is not int or not 1 <= timeout <= 3600:
                raise ValueError('timeout_seconds must be integer 1..3600')
            key = data.get('idempotency_key')
            if key is not None:
                if not isinstance(key, str) or not 1 <= len(key) <= 256:
                    raise ValueError('idempotency_key must be 1..256 characters')
                key.encode('utf-8')
        except TimeoutError:
            return self.send(408, {'error': 'request_timeout'})
        except (ValueError, OSError, RecursionError) as exc:
            return self.send(400, {'error': str(exc)})
        early = _replay_or_stopping(key)
        if early:
            return self.send(*early)
        status = health()
        early = _replay_or_stopping(key)
        if early:
            return self.send(*early)
        if not status['ok']:
            return self.send(503, {'error': 'worker_unavailable', **status}, {'Retry-After': '5'})
        identity = whois(self.client_address[0])
        err = None
        with CV:
            if key and key in KEYS and KEYS[key]['expires_at'] > time.time():
                jid = KEYS[key]['job_id']
            elif STOP.is_set():
                err = (503, {'error': 'gateway_shutting_down'}, {'Retry-After': '5'})
            elif len(QUEUE) >= CAPACITY:
                err = (429, {'error': 'queue_full'}, {'Retry-After': '5'})
            else:
                jid = uuid.uuid4().hex
                job = dict(job_id=jid, job_type='shell', state='queued', created_at=time.time(),
                           started_at=None, finished_at=None, exit_code=None, log_size=0,
                           log_truncated=False, artifacts=[], manifest={}, execution_ok=False,
                           published_ok=False, expires_at=None, artifacts_truncated=False,
                           timeout_seconds=timeout, idempotency_key=key,
                           caller={'ip': self.client_address[0], 'whois_status': identity['status'], 'tailscale': identity})
                keys_replaced = False
                try:
                    base = folder(job)
                    (base / 'scratch' / 'work').mkdir(parents=True)
                    (base / 'scratch').chmod(0o777)
                    (base / 'scratch' / 'work').chmod(0o777)
                    (base / 'task.sh').write_bytes(script_bytes)
                    (base / 'task.sh').chmod(0o644)
                    (base / 'log').touch()
                    save(job)
                    if key:
                        updated_keys = {**KEYS, key: {'job_id': jid, 'expires_at': job['created_at'] + 86400}}
                        try:
                            atomic(ROOT / 'idempotency.json', updated_keys)
                        except PostReplaceSyncError:
                            keys_replaced = True
                            raise
                        KEYS[key] = updated_keys[key]
                except OSError as exc:
                    if keys_replaced:
                        try:
                            atomic(ROOT / 'idempotency.json', KEYS)
                        except OSError:
                            pass
                    _rmtree(folder(job))
                    err = (503, {'error': 'storage_error', 'detail': str(exc)}, None)
                else:
                    JOBS[jid] = job
                    QUEUE.append(jid)
                    audit('accepted', job)
                    CV.notify_all()
        if err:
            return self.send(*err)
        self.send(202, {'job_id': jid})

    def do_GET(self):
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return self.send(404, {'error': 'not_found'})
        if parsed.path == '/health':
            status = None if STOP.is_set() else health()
            if STOP.is_set():
                with CV:
                    payload = {
                        'ok': False, 'error': 'gateway_shutting_down',
                        'workers': [{'state': 'busy' if ACTIVE else 'idle', 'job_id': ACTIVE}],
                        'queue_length': len(QUEUE), 'version': VERSION,
                    }
                return self.send(503, payload, {'Retry-After': '5'})
            return self.send(200 if status['ok'] else 503, status)
        if parsed.path == '/whoami':
            identity = None if STOP.is_set() else whois(self.client_address[0])
            if STOP.is_set():
                return self.send(503, {'error': 'gateway_shutting_down'}, {'Retry-After': '5'})
            return self.send(200, {'caller_ip': self.client_address[0], 'tailscale': identity})
        parts = parsed.path.split('/')
        err = snapshot = inp = None
        offset = limit = 0
        content_type = ''
        truncated = False
        with CV:
            job = JOBS.get(parts[2]) if len(parts) >= 3 and parts[1] == 'jobs' else None
            if not job:
                err = (404, {'error': 'not_found'})
            elif len(parts) == 3:
                snapshot = {k: v for k, v in job.items() if k not in ('manifest', 'idempotency_key')}
            else:
                path = None
                if len(parts) == 4 and parts[3] == 'log':
                    offsets = parse_qs(parsed.query, keep_blank_values=True).get('offset', ['0'])
                    if len(offsets) != 1 or len(offsets[0]) > 4000 or not offsets[0].isascii() or not offsets[0].isdigit():
                        err = (400, {'error': 'invalid_offset'})
                    else:
                        try:
                            offset = int(offsets[0])
                        except ValueError:
                            err = (400, {'error': 'invalid_offset'})
                        else:
                            path = folder(job) / 'log'
                            content_type = 'text/plain; charset=utf-8'
                elif len(parts) >= 5 and parts[3] == 'artifacts':
                    name = unquote('/'.join(parts[4:]))
                    entry = job['manifest'].get(name)
                    if not entry:
                        err = (404, {'error': 'not_in_manifest'})
                    else:
                        path = folder(job) / entry
                        content_type = 'application/octet-stream'
                else:
                    err = (404, {'error': 'not_found'})
                if path is not None:
                    fd = None
                    try:
                        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode):
                            raise OSError('not a regular file')
                        inp = os.fdopen(fd, 'rb')
                        fd = None
                        size = st.st_size
                    except OSError:
                        if fd is not None:
                            os.close(fd)
                        err = (404, {'error': 'expired'})
                    else:
                        limit = min(job['log_size'], size) if parts[3] == 'log' else size
                        truncated = job['log_truncated']
        if err:
            return self.send(*err)
        if snapshot is not None:
            return self.send(200, snapshot)
        with inp:
            remaining = max(0, limit - offset)
            if remaining:
                try:
                    inp.seek(offset)
                except OSError:
                    return self.send(404, {'error': 'expired'})
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(remaining))
            if parts[3] == 'log' and truncated:
                self.send_header('X-Log-Truncated', 'true')
            self.end_headers()
            while remaining:
                chunk = inp.read(min(65536, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)

    def do_DELETE(self):
        try:
            parts = urlsplit(self.path).path.split('/')
        except ValueError:
            return self.send(404, {'error': 'not_found'})
        with CV:
            job = JOBS.get(parts[2]) if len(parts) == 3 and parts[1] == 'jobs' else None
            if not job:
                resp = (404, {'error': 'not_found'})
            else:
                try:
                    if job['state'] == 'queued':
                        try:
                            finish(job, 'cancelled', 'cancelled')
                        finally:
                            if job['state'] != 'queued':
                                try:
                                    QUEUE.remove(job['job_id'])
                                except ValueError:
                                    pass
                        resp = (200, {'job_id': job['job_id'], 'state': job['state']})
                    elif job['state'] == 'running':
                        if not job.get('cancel_requested'):
                            try:
                                save({**job, 'cancel_requested': True})
                            except PostReplaceSyncError:
                                job['cancel_requested'] = True
                                raise
                            job['cancel_requested'] = True
                        # The worker owns create/start/kill sequencing; avoid a create-vs-kill race.
                        done = CV.wait_for(lambda: job['state'] != 'running', timeout=25)
                        resp = (200, {'job_id': job['job_id'], 'state': job['state']}) if done else (
                            202, {'job_id': job['job_id'], 'state': 'cancelling'})
                    else:
                        resp = (200, {'job_id': job['job_id'], 'state': job['state']})
                except OSError as exc:
                    resp = (503, {'error': 'storage_error', 'detail': str(exc)})
        self.send(*resp)


def _is_job_id(name):
    return len(name) == 32 and all(c in '0123456789abcdef' for c in name)


def _read_json_reg(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f'not a regular file: {path}')
        inp = os.fdopen(fd, 'r', encoding='utf-8')
    except BaseException:
        os.close(fd)
        raise
    with inp:
        return json.load(inp)


def _unlink_regular(path):
    try:
        if not path.is_symlink() and path.is_file():
            path.unlink(missing_ok=True)
    except OSError:
        pass


def _root_is_symlink():
    if ROOT.is_symlink():
        return True
    try:
        return RAW_ROOT.is_symlink() and RAW_ROOT.resolve() == ROOT
    except OSError:
        return RAW_ROOT.is_symlink()


def load_state():
    if _root_is_symlink():
        return
    now = time.time()
    _unlink_regular(ROOT / 'idempotency.tmp')
    try:
        loaded_keys = _read_json_reg(ROOT / 'idempotency.json')
    except FileNotFoundError:
        loaded_keys = None
    if loaded_keys is not None:
        if not isinstance(loaded_keys, dict):
            raise ValueError('idempotency.json must be a JSON object')
        KEYS.update(loaded_keys)
    keys_changed = False
    jobs_dir = ROOT / 'jobs'
    if not jobs_dir.is_symlink() and jobs_dir.is_dir():
        for entry in jobs_dir.iterdir():
            if entry.is_symlink() or not entry.is_dir() or not _is_job_id(entry.name):
                continue
            path = entry / 'job.json'
            try:
                st = path.lstat()
            except FileNotFoundError:
                _rmtree(entry)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            for tmp_name in ('job.tmp', 'work.tar.gz.tmp'):
                _unlink_regular(entry / tmp_name)
            job = _read_json_reg(path)
            if not isinstance(job, dict) or job.get('job_id') != entry.name:
                continue
            JOBS[job['job_id']] = job
            key = job.get('idempotency_key')
            if key:
                exp = job['created_at'] + 86400
                if exp > now and (key not in KEYS or exp > KEYS[key]['expires_at']):
                    KEYS[key] = {'job_id': job['job_id'], 'expires_at': exp}
                    keys_changed = True
            if job['state'] in ('queued', 'running'):
                with CV:
                    finish(job, 'failed', 'gateway_restart')
    if keys_changed:
        atomic(ROOT / 'idempotency.json', KEYS)


def main():
    bind = os.environ.get('FLEET_GATEWAY_BIND_HOST', '').strip()
    if not bind:
        result = command(['tailscale', 'ip', '-4'], 5)
        lines = result.stdout.decode(errors='replace').splitlines() if result.returncode == 0 else []
        bind = lines[0].strip() if lines else ''
    if not bind:
        sys.exit('No Tailscale IPv4; set FLEET_GATEWAY_BIND_HOST explicitly (fail closed).')
    if not 1 <= PORT <= 65535 or CAPACITY < 1 or RESERVE < 0 or RETENTION < 1:
        sys.exit('Invalid port, queue, reserve, or retention configuration')
    if _root_is_symlink() or (ROOT / 'jobs').is_symlink():
        sys.exit('WORKER_ROOT and WORKER_ROOT/jobs must not be symlinks')
    try:
        audit_st = AUDIT.lstat()
    except FileNotFoundError:
        audit_st = None
    if audit_st is not None and not stat.S_ISREG(audit_st.st_mode):
        sys.exit('FLEET_GATEWAY_AUDIT must be a regular file, not a symlink or special file')
    (ROOT / 'jobs').mkdir(parents=True, exist_ok=True)
    # Single process owns a root; prevents a second gateway reconciling live work.
    import fcntl
    lock_path = ROOT / 'gateway.lock'
    try:
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        sys.exit(f'Cannot open {lock_path}: {exc}')
    try:
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            sys.exit('gateway.lock must be a regular file')
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        sys.exit('Another fleet-gateway instance owns this WORKER_ROOT.')
    except BaseException:
        os.close(lock_fd)
        raise
    try:
        load_state()
        # Do not dispatch while an old container may still be running.
        def start_worker():
            while not sweep_orphans():
                if STOP.wait(2):
                    return
            worker()
        server = ThreadingHTTPServer((bind, PORT), Handler)
        server.daemon_threads = True
        def stop(_signum, _frame):
            if STOP.is_set():
                return
            STOP.set()
            def shutdown():
                with CV:
                    CV.notify_all()
                server.shutdown()
            threading.Thread(target=shutdown, daemon=True).start()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        thread = threading.Thread(target=start_worker, daemon=True)
        thread.start()
        threading.Thread(target=janitor, daemon=True).start()
        print(f'fleet-gateway {VERSION} listening on {bind}:{PORT}', flush=True)
        try:
            server.serve_forever()
        finally:
            STOP.set()
            with CV:
                CV.notify_all()
            server.server_close()
            thread.join(timeout=30)
    finally:
        os.close(lock_fd)


if __name__ == '__main__':
    main()
