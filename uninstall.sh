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
    cfg_root=$(sed -n 's/^WORKER_ROOT=//p' /etc/fleet-gateway/config.env | sed -n '1p')
    cfg_log=$(sed -n 's/^FLEET_GATEWAY_AUDIT=//p' /etc/fleet-gateway/config.env | sed -n '1p')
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
    python3 - "$root" "$log" <<'PY'
import json, pathlib, shutil, sys
root = pathlib.Path(sys.argv[1])
if not root.is_absolute():
    raise SystemExit('refusing non-absolute WORKER_ROOT: ' + sys.argv[1])
jobs = root / 'jobs'
if not root.is_symlink() and not jobs.is_symlink() and jobs.is_dir():
    for record in jobs.glob('*/job.json'):
        if record.parent.is_symlink() or record.is_symlink():
            continue
        try:
            job = json.loads(record.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        if isinstance(job, dict) and job.get('job_id') == record.parent.name and job.get('job_type') == 'shell':
            shutil.rmtree(record.parent)
if not root.is_symlink():
    for name in ('idempotency.json', 'idempotency.tmp', 'gateway.lock'):
        target = root / name
        if not target.is_symlink() and target.is_file():
            target.unlink(missing_ok=True)
audit = pathlib.Path(sys.argv[2])
if audit.is_absolute() and not audit.is_symlink() and audit.is_file():
    audit.unlink(missing_ok=True)
PY
fi
echo 'Uninstalled owned gateway resources. Data retained unless --purge; shared Docker daemon settings preserved.'
