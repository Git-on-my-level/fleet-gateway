#!/usr/bin/env bash
set -euo pipefail
purge=0
if [ "$#" -eq 1 ] && [ "$1" = --purge ]; then
    purge=1
elif [ "$#" -ne 0 ]; then
    echo 'Usage: uninstall.sh [--purge]' >&2
    exit 2
fi
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ]; then
    echo 'Run with sudo on the Linux gateway host.' >&2
    exit 1
fi
root=/var/lib/fleet-gateway
log=/var/log/fleet-gateway/runs.jsonl
if [ -f /etc/fleet-gateway/config.env ]; then
    cfg_root=$(sed -n 's/^WORKER_ROOT=//p' /etc/fleet-gateway/config.env | sed -n '1p' | tr -d '\r')
    cfg_log=$(sed -n 's/^FLEET_GATEWAY_AUDIT=//p' /etc/fleet-gateway/config.env | sed -n '1p' | tr -d '\r')
    root=${cfg_root:-$root}
    log=${cfg_log:-$log}
fi
systemctl disable --now fleet-gateway.service 2>/dev/null || true
systemctl disable --now fleet-gateway-egress.service 2>/dev/null || true
# Refuse to report clean removal if Docker cannot confirm owned resources.
ids=$(docker ps -aq --filter label=fleet-gateway.job)
for cid in $ids; do docker rm -f "$cid"; done
images=$(docker images -q --filter label=fleet-gateway.image=worker-v1 | sort -u)
for image in $images; do docker image rm "$image"; done
rm -f /etc/systemd/system/fleet-gateway.service /etc/systemd/system/fleet-gateway-egress.service /etc/logrotate.d/fleet-gateway /usr/local/bin/fleet-run
rm -f /opt/fleet-gateway/fleet_gateway.py /etc/fleet-gateway/config.env /etc/fleet-gateway/egress.nft /etc/fleet-gateway/docker-log-defaults-added
rmdir /opt/fleet-gateway /etc/fleet-gateway 2>/dev/null || true
systemctl daemon-reload
if [ "$purge" -eq 1 ]; then
    # Delete only gateway-owned records; never recursively delete a configured root.
    python3 -X utf8 - "$root" "$log" <<'PY'
import json, os, pathlib, shutil, stat, sys

def rmtree_safe(path):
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
        shutil.rmtree(path)

root = pathlib.Path(sys.argv[1])
if not root.is_absolute() or root == pathlib.Path('/') or '..' in root.parts:
    raise SystemExit('refusing unsafe WORKER_ROOT: ' + sys.argv[1])
jobs = root / 'jobs'
if not root.is_symlink() and not jobs.is_symlink() and jobs.is_dir():
    for entry in jobs.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            continue
        if len(entry.name) != 32 or not all(c in '0123456789abcdef' for c in entry.name):
            continue
        record = entry / 'job.json'
        try:
            fd = os.open(record, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                continue
            inp = os.fdopen(fd, 'r', encoding='utf-8')
        except OSError:
            os.close(fd)
            continue
        except BaseException:
            os.close(fd)
            raise
        try:
            with inp:
                job = json.load(inp)
        except (OSError, ValueError):
            continue
        if isinstance(job, dict) and job.get('job_id') == entry.name and job.get('job_type') == 'shell':
            rmtree_safe(entry)
if not root.is_symlink():
    for name in ('idempotency.json', 'idempotency.tmp', 'gateway.lock'):
        target = root / name
        if not target.is_symlink() and target.is_file():
            target.unlink(missing_ok=True)
audit = pathlib.Path(sys.argv[2])
if audit.is_absolute() and audit != pathlib.Path('/') and '..' not in audit.parts and not audit.is_symlink() and audit.is_file():
    audit.unlink(missing_ok=True)
PY
fi
echo 'Uninstalled owned gateway resources. Data retained unless --purge; shared Docker daemon settings preserved.'
