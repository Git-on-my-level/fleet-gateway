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
if [ ! -f "$config" ] && [ -z "$bind" ]; then bind=$(tailscale ip -4 2>/dev/null || true); fi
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
trap 'rm -f "$candidate"' EXIT
if [ -f "$config" ]; then cp "$config" "$candidate"; else cp "$base/config.env.example" "$candidate"; fi
python3 - "$candidate" "$bind" <<'PY'
import ipaddress, pathlib, sys
p = pathlib.Path(sys.argv[1]); lines = p.read_text(encoding='utf-8').splitlines()
if sys.argv[2]:
    ipaddress.IPv4Address(sys.argv[2])
    if any(line.startswith('FLEET_GATEWAY_BIND_HOST=') for line in lines):
        lines = ['FLEET_GATEWAY_BIND_HOST=' + sys.argv[2] if line.startswith('FLEET_GATEWAY_BIND_HOST=') else line for line in lines]
    else:
        lines.append('FLEET_GATEWAY_BIND_HOST=' + sys.argv[2])
text = '\n'.join(lines) + '\n'
values = {}
for line in lines:
    if not line.strip() or line.lstrip().startswith('#'): continue
    key, value = line.split('=', 1)
    if key in values: raise SystemExit('duplicate config key: ' + key)
    values[key] = value
ipaddress.IPv4Address(values['FLEET_GATEWAY_BIND_HOST'])
for key, low, high in [('FLEET_GATEWAY_PORT',1,65535),('FLEET_GATEWAY_QUEUE_CAPACITY',1,100000),('FLEET_GATEWAY_DISK_RESERVE',0,2**63),('FLEET_GATEWAY_RETENTION_SECONDS',1,2**31)]:
    if not low <= int(values[key]) <= high: raise SystemExit('invalid ' + key)
for key in ('WORKER_ROOT', 'FLEET_GATEWAY_AUDIT'):
    if not pathlib.Path(values[key]).is_absolute(): raise SystemExit(key + ' must be absolute')
if any(ch in values['FLEET_GATEWAY_AUDIT'] for ch in ('"', '\\', '{', '}', '\n', '\r')) or any(ch.isspace() for ch in values['FLEET_GATEWAY_AUDIT']):
    raise SystemExit('FLEET_GATEWAY_AUDIT must not contain quotes, backslashes, braces, or whitespace')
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
python3 - <<'PY'
import json, os, pathlib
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
        try:
            tmp.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
            os.replace(tmp, p)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        print('Added daemon log defaults; effective after the next operator-scheduled Docker restart.')
PY
audit_path=$(sed -n 's/^FLEET_GATEWAY_AUDIT=//p' "$config")
cat > /etc/logrotate.d/fleet-gateway <<EOF
"$audit_path" {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF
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
