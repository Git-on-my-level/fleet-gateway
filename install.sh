#!/usr/bin/env bash
set -euo pipefail
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
bind=; install_docker=0; lockdown=0; preflight=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bind)
            case "${2:-}" in
                ''|-*|*[!0123456789.]*) echo 'Option --bind requires an IPv4 address' >&2; exit 2 ;;
            esac
            bind=$2; shift 2 ;;
        --install-docker) install_docker=1; shift ;;
        --egress-lockdown) lockdown=1; shift ;;
        --preflight) preflight=1; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
refuse() { echo "Preflight refused: $*. No installation files changed." >&2; echo 'Plan: use Ubuntu 24.04 with systemd, >= 2 GiB free, Docker reachable; rerun with sudo and --bind IP if Tailscale is absent.' >&2; exit 1; }
[ "$(uname -s)" = Linux ] || refuse 'Ubuntu 24.04 is required'
[ -r /etc/os-release ] || refuse 'missing /etc/os-release'
# shellcheck disable=SC1091
. /etc/os-release
if [ "${ID:-}" != ubuntu ] || [ "${VERSION_ID:-}" != 24.04 ]; then
    refuse 'Ubuntu 24.04 is required'
fi
case "$(uname -m)" in x86_64|aarch64) ;; *) refuse 'unsupported architecture' ;; esac
[ "$(id -u)" -eq 0 ] || refuse 'run with sudo'
if ! command -v systemctl >/dev/null || [ ! -d /run/systemd/system ]; then
    refuse 'systemd is required'
fi
command -v python3 >/dev/null || refuse 'python3 is required'
free=$(df -Pk /var | awk 'NR==2 {print $4}')
[ "$free" -ge 2097152 ] || refuse 'less than 2 GiB free'
command -v tailscale >/dev/null || echo 'Warning: tailscale unavailable; explicit --bind required on first install.' >&2
config=/etc/fleet-gateway/config.env
if [ ! -f "$config" ] && [ -z "$bind" ]; then bind=$({ tailscale ip -4 2>/dev/null || true; } | awk 'NR==1 {print $1}'); fi
if [ ! -f "$config" ] && [ -z "$bind" ]; then refuse 'no Tailscale IPv4 (fail closed); pass --bind'; fi
need_docker=0
if ! command -v docker >/dev/null; then
    [ "$install_docker" -eq 1 ] || refuse 'Docker missing; opt in with --install-docker'
    [ "$preflight" -eq 0 ] || refuse 'Docker would be installed with --install-docker'
    need_docker=1
else
    docker info >/dev/null 2>&1 || refuse 'Docker daemon unreachable'
fi
# Validate a complete candidate before replacing any gateway configuration.
candidate=$(mktemp)
logrotate_tmp=
trap 'rm -f "$candidate" ${logrotate_tmp:+"$logrotate_tmp"}' EXIT
if [ -f "$config" ]; then cp "$config" "$candidate"; else cp "$base/config.env.example" "$candidate"; fi
python3 -X utf8 - "$candidate" "$bind" <<'PY'
import ipaddress, pathlib, sys
p = pathlib.Path(sys.argv[1]); lines = p.read_text(encoding='utf-8').splitlines()
if sys.argv[2]:
    addr = ipaddress.IPv4Address(sys.argv[2])
    if addr.is_unspecified:
        raise SystemExit('FLEET_GATEWAY_BIND_HOST must not be 0.0.0.0')
    if any(line.startswith('FLEET_GATEWAY_BIND_HOST=') for line in lines):
        lines = ['FLEET_GATEWAY_BIND_HOST=' + sys.argv[2] if line.startswith('FLEET_GATEWAY_BIND_HOST=') else line for line in lines]
    else:
        lines.append('FLEET_GATEWAY_BIND_HOST=' + sys.argv[2])
text = '\n'.join(lines) + '\n'
values = {}
for line in lines:
    if not line.strip() or line.lstrip().startswith('#'): continue
    if '=' not in line: raise SystemExit('malformed config line: ' + line)
    key, value = line.split('=', 1)
    if key in values: raise SystemExit('duplicate config key: ' + key)
    values[key] = value
addr = ipaddress.IPv4Address(values['FLEET_GATEWAY_BIND_HOST'])
if addr.is_unspecified:
    raise SystemExit('FLEET_GATEWAY_BIND_HOST must not be 0.0.0.0')
if not values.get('FLEET_GATEWAY_IMAGE', '').strip():
    raise SystemExit('FLEET_GATEWAY_IMAGE must not be empty')
for key, low, high in [('FLEET_GATEWAY_PORT',1,65535),('FLEET_GATEWAY_QUEUE_CAPACITY',1,100000),('FLEET_GATEWAY_DISK_RESERVE',0,2**63),('FLEET_GATEWAY_RETENTION_SECONDS',1,2**31)]:
    if not low <= int(values[key]) <= high: raise SystemExit('invalid ' + key)
for key in ('WORKER_ROOT', 'FLEET_GATEWAY_AUDIT'):
    raw = values[key]
    val_path = pathlib.Path(raw)
    if not val_path.is_absolute() or val_path == pathlib.Path('/') or '..' in val_path.parts:
        raise SystemExit(key + ' must be a non-root absolute path without ..')
audit_raw = values['FLEET_GATEWAY_AUDIT']
if audit_raw.endswith('/') or any(ch in audit_raw for ch in ('"', '\\', '{', '}', '*', '?', '[', ']')) or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in audit_raw):
    raise SystemExit('FLEET_GATEWAY_AUDIT contains unsafe path or logrotate characters')
p.write_text(text, encoding='utf-8')
PY
if [ "$preflight" -eq 1 ]; then echo 'Preflight passed. Plan: build image, install gateway/unit/config/logrotate, enable service.'; exit 0; fi
if [ "$need_docker" -eq 1 ]; then
    apt-get update
    apt-get install -y docker.io
    systemctl enable --now docker
    docker info >/dev/null 2>&1 || { echo 'Installed Docker, but daemon is unreachable.' >&2; exit 1; }
fi
docker build -t fleet-gateway-worker:1 -f "$base/gateway/Dockerfile.worker" "$base/gateway"
install -d /opt/fleet-gateway /etc/fleet-gateway /var/log/fleet-gateway /var/lib/fleet-gateway
install -m 644 "$base/gateway/fleet_gateway.py" /opt/fleet-gateway/fleet_gateway.py
install -m 644 "$base/systemd/fleet-gateway.service" /etc/systemd/system/fleet-gateway.service
install -m 644 "$candidate" /etc/fleet-gateway/config.env.new
mv /etc/fleet-gateway/config.env.new "$config"
install -m 755 "$base/client/fleet-run" /usr/local/bin/fleet-run
# Preserve operator daemon settings; defaults apply to subsequently created containers.
install -d /etc/docker
python3 -X utf8 - <<'PY'
import json, os, pathlib, stat
p = pathlib.Path('/etc/docker/daemon.json')
raw = p.read_text(encoding='utf-8').strip() if p.exists() else ''
data = json.loads(raw) if raw else {}
if not isinstance(data, dict):
    raise SystemExit('/etc/docker/daemon.json must be a JSON object')
before = json.dumps(data, sort_keys=True)
if data.get('log-driver', 'json-file') == 'json-file':
    data.setdefault('log-driver', 'json-file')
    opts = data.get('log-opts')
    if opts is None:
        opts = data['log-opts'] = {}
    elif not isinstance(opts, dict):
        raise SystemExit('/etc/docker/daemon.json log-opts must be a JSON object')
    opts.setdefault('max-size', '10m')
    opts.setdefault('max-file', '3')
    if json.dumps(data, sort_keys=True) != before:
        tmp = p.with_suffix('.json.fleet-gateway.tmp')
        opened = False
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError('daemon.json temp file must be a regular file')
                out = os.fdopen(fd, 'w', encoding='utf-8')
            except BaseException:
                os.close(fd)
                raise
            opened = True
            with out:
                out.write(json.dumps(data, indent=2) + '\n')
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, p)
        except BaseException:
            if opened:
                tmp.unlink(missing_ok=True)
            raise
        print('Added daemon log defaults; effective after the next operator-scheduled Docker restart.')
PY
audit_path=$(sed -n 's/^FLEET_GATEWAY_AUDIT=//p' "$config")
logrotate_tmp=$(mktemp)
cat > "$logrotate_tmp" <<EOF
"$audit_path" {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF
install -m 644 "$logrotate_tmp" /etc/logrotate.d/fleet-gateway.new
mv /etc/logrotate.d/fleet-gateway.new /etc/logrotate.d/fleet-gateway
if [ "$lockdown" -eq 1 ]; then
    if ! command -v nft >/dev/null; then
        apt-get update
        apt-get install -y nftables
    fi
    install -m 644 "$base/systemd/fleet-gateway-egress.nft" /etc/fleet-gateway/egress.nft
    install -m 644 "$base/systemd/fleet-gateway-egress.service" /etc/systemd/system/fleet-gateway-egress.service
    systemctl daemon-reload
    systemctl enable fleet-gateway-egress.service
    systemctl restart fleet-gateway-egress.service
fi
systemctl daemon-reload
systemctl enable fleet-gateway.service
systemctl restart fleet-gateway.service
systemctl --no-pager status fleet-gateway.service
bind=$(sed -n 's/^FLEET_GATEWAY_BIND_HOST=//p' "$config")
port=$(sed -n 's/^FLEET_GATEWAY_PORT=//p' "$config")
echo "Verify: curl --max-time 15 http://$bind:$port/health"
