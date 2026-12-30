#!/usr/bin/env bash
# PrivateLink universal VPS bootstrap: installs official sing-box 1.14.0 as an unprivileged
# systemd service and configures VLESS/REALITY (Vision + h2mux) inbounds.
#
# Run as root ON A FRESH LINUX VPS (Ubuntu 22.04/24.04 or Debian 12+, x86_64 or arm64):
#   bash privatelink-bootstrap.sh --preflight --server <VPS public IPv4> [options]
#   bash privatelink-bootstrap.sh --deploy    --server <VPS public IPv4> [options]
#
# Options:
#   --server <IPv4>        Required. Public IPv4 of this VPS (verified via two HTTPS probes).
#   --vision-port <port>   TCP port for VLESS Vision (default: 443; e.g. 9443 if nginx uses 443).
#   --mux-port <port>      TCP port for VLESS h2mux (default: 8443; matches client MultiplexPort).
#   --sni <domain>         TLS 1.3 + h2 REALITY handshake target (default: www.microsoft.com).
#   --memory-max <limit>   Optional systemd MemoryMax limit (e.g. 256M for small VPS).
#   --archive <path>       Optional local official sing-box-1.14.0-linux-<arch>.tar.gz.
#
# After --deploy succeeds, you can add Hysteria2 (+ UDP port hopping), TUIC, TCP BBR tuning,
# and optional dual-stack IPv6 using the companion scripts in scripts/server/:
#   bash privatelink-hy2.sh  add --server <IPv4> --port 443 --hop 20000-20999 --tag init
#   bash privatelink-tuic.sh add --server <IPv4> --port 8445 --tag init
#   bash privatelink-net.sh  apply && bash privatelink-net.sh confirm
#   bash privatelink-ipv6.sh status
#
# Safety guarantees:
#   - Never modifies SSH configuration, SSH ports, or existing web services.
#   - Refuses to overwrite an existing sing-box binary, config, service, or user account.
#   - Verifies official sing-box 1.14.0 SHA-256 checksum before installation.
#   - Stores generated client credentials only in root-only (0600) /root/privatelink-vless.json.
#   - Automatically rolls back every resource created by this run if any step fails.
set -Eeuo pipefail
export LC_ALL=C
umask 077

CORE_VERSION=1.14.0
SERVER_IP=''
VISION_PORT=443
MUX_PORT=8443
SNI='www.microsoft.com'
MEMORY_MAX=''
ARCHIVE_PATH=''
MODE=''
STAGE=''

ACCOUNT_CREATED=0
CONFIG_DIR_CREATED=0
STATE_DIR_CREATED=0
BINARY_CREATED=0
UNIT_CREATED=0
METADATA_CREATED=0
UFW_ACTIVE=0
UFW_VISION_ADDED=0
UFW_MUX_ADDED=0
UFW_COMMENT='PrivateLink VLESS'
META_PATH=/root/privatelink-vless.json

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

cleanup() {
  local result=$?
  trap - EXIT
  if (( result != 0 )); then
    if (( UNIT_CREATED )); then
      systemctl stop sing-box.service >/dev/null 2>&1 || true
      systemctl disable sing-box.service >/dev/null 2>&1 || true
      rm -f -- /etc/systemd/system/sing-box.service
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if (( METADATA_CREATED )); then rm -f -- "$META_PATH"; fi
    if (( CONFIG_DIR_CREATED )); then
      rm -f -- /etc/sing-box/config.json
      rmdir -- /etc/sing-box 2>/dev/null || true
    fi
    if (( STATE_DIR_CREATED )); then rmdir -- /var/lib/sing-box 2>/dev/null || true; fi
    if (( BINARY_CREATED )); then rm -f -- /usr/local/bin/sing-box; fi
    if (( ACCOUNT_CREATED )); then
      userdel sing-box >/dev/null 2>&1 || true
      groupdel sing-box >/dev/null 2>&1 || true
    fi
    if (( UFW_MUX_ADDED )); then
      ufw --force delete allow "$MUX_PORT/tcp" >/dev/null 2>&1 || true
    fi
    if (( UFW_VISION_ADDED )); then
      ufw --force delete allow "$VISION_PORT/tcp" >/dev/null 2>&1 || true
    fi
    say 'Deployment stopped; newly created resources were rolled back.' >&2
  fi
  if [[ -n $STAGE && $STAGE == /var/tmp/privatelink-bootstrap.* && -d $STAGE ]]; then
    rm -rf -- "$STAGE"
  fi
  exit "$result"
}
trap cleanup EXIT

usage() {
  cat >&2 <<'EOF'
Usage:
  bash privatelink-bootstrap.sh --preflight --server <public IPv4> [options]
  bash privatelink-bootstrap.sh --deploy    --server <public IPv4> [options]

Options:
  --server <IPv4>        Public IPv4 of this VPS (required)
  --vision-port <port>   TCP port for VLESS Vision (default: 443)
  --mux-port <port>      TCP port for VLESS h2mux (default: 8443)
  --sni <domain>         REALITY handshake target (default: www.microsoft.com)
  --memory-max <limit>   Optional systemd MemoryMax (e.g. 256M)
  --archive <path>       Optional local sing-box-1.14.0-linux-<arch>.tar.gz
EOF
  exit 2
}

while (( $# )); do
  case "$1" in
    --preflight|--deploy) [[ -z $MODE ]] || fail 'Choose either --preflight or --deploy.'; MODE=$1; shift ;;
    --server|--vision-port|--mux-port|--sni|--memory-max|--archive)
      (( $# >= 2 )) || fail "Missing value for $1" ;;&
    --server) SERVER_IP=$2; shift 2 ;;
    --vision-port) VISION_PORT=$2; shift 2 ;;
    --mux-port) MUX_PORT=$2; shift 2 ;;
    --sni) SNI=$2; shift 2 ;;
    --memory-max) MEMORY_MAX=$2; shift 2 ;;
    --archive) ARCHIVE_PATH=$2; shift 2 ;;
    -h|--help) usage ;;
    *) fail "Unknown option: $1" ;;
  esac
done

[[ $MODE == --preflight || $MODE == --deploy ]] || usage
[[ $(id -u) == 0 ]] || fail 'Run as root on the target VPS.'

for port_label in "vision-port:$VISION_PORT" "mux-port:$MUX_PORT"; do
  p_name=${port_label%%:*}
  p_val=${port_label#*:}
  [[ $p_val =~ ^[0-9]{1,5}$ ]] || fail "--$p_name must be an integer 1-65535."
  p_num=$((10#$p_val))
  (( p_num >= 1 && p_num <= 65535 )) || fail "--$p_name must be 1-65535."
done
VISION_PORT=$((10#$VISION_PORT))
MUX_PORT=$((10#$MUX_PORT))
(( VISION_PORT != MUX_PORT )) || fail '--vision-port and --mux-port must differ.'
[[ $SNI =~ ^[A-Za-z0-9.-]+$ && $SNI == *.* ]] || fail '--sni must be a valid DNS hostname.'
if [[ -n $MEMORY_MAX ]]; then
  [[ $MEMORY_MAX =~ ^[0-9]+[KMG]$ ]] || fail '--memory-max must look like 256M or 1G.'
fi
if [[ -n $ARCHIVE_PATH ]]; then
  [[ $ARCHIVE_PATH == /* ]] || fail '--archive requires an absolute path.'
  [[ -f $ARCHIVE_PATH && ! -L $ARCHIVE_PATH ]] || fail '--archive must be an existing regular file.'
fi

for cmd in curl openssl python3 tar sha256sum ss install systemctl \
  getent useradd userdel groupdel runuser timeout flock awk grep mktemp ps; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Missing prerequisite command: $cmd"
done

python3 - "$SERVER_IP" <<'PY_IP'
import ipaddress, sys
try:
    ip = ipaddress.IPv4Address(sys.argv[1])
    if not ip.is_global:
        raise ValueError('non-global')
except ValueError:
    raise SystemExit('ERROR: --server must be this VPS public IPv4 address.')
PY_IP

[[ -r /etc/os-release ]] || fail 'Missing /etc/os-release.'
# shellcheck disable=SC1091
source /etc/os-release
[[ -d /run/systemd/system ]] || fail 'systemd is required on this VPS.'

exec 9>/run/privatelink-bootstrap.lock
flock -n 9 || fail 'Another PrivateLink bootstrap invocation holds the lock.'

# Confirm this machine owns the target public IPv4 via two independent HTTPS checks.
for address_url in https://api.ipify.org https://checkip.amazonaws.com; do
  observed_ip=$(curl --noproxy '*' --proto '=https' --tlsv1.2 -4 -fsS \
    --connect-timeout 5 --max-time 15 "$address_url" | tr -d '[:space:]') \
    || fail "Unable to verify this VPS public IPv4 via $address_url."
  [[ $observed_ip == "$SERVER_IP" ]] || fail "Public IPv4 mismatch: observed $observed_ip, expected $SERVER_IP."
done

for port in "$VISION_PORT" "$MUX_PORT"; do
  [[ -z $(ss -ltnH "sport = :$port") ]] || fail "TCP $port is already in use; choose another port (e.g. --vision-port 9443)."
done

if systemctl cat sing-box.service >/dev/null 2>&1; then
  fail 'sing-box.service already exists; review or use privatelink-hy2.sh / privatelink-tuic.sh to append listeners.'
fi
if command -v sing-box >/dev/null 2>&1; then
  fail 'An existing sing-box binary is already in PATH; review before proceeding.'
fi
for protected_path in /usr/local/bin/sing-box /etc/sing-box /var/lib/sing-box \
  /etc/systemd/system/sing-box.service "$META_PATH"; do
  [[ ! -e $protected_path && ! -L $protected_path ]] || fail "Path already exists: $protected_path"
done
if getent passwd sing-box >/dev/null; then fail 'Account sing-box already exists.'; fi
if getent group sing-box >/dev/null; then fail 'Group sing-box already exists.'; fi

case $(uname -m) in
  x86_64)
    ARCH=amd64
    EXPECTED_SHA256=2375de6999f4f56ab46b4fc5ddf26a6aba1d3e61a0f4e7ddec2f4690457d5f63
    ;;
  aarch64|arm64)
    ARCH=arm64
    EXPECTED_SHA256=04d9b40bc98dc55b6f509ce3292145c65478f65866bea64826ebb2f382385088
    ;;
  *) fail "Unsupported architecture: $(uname -m). Only x86_64 and arm64 are supported." ;;
esac

STAGE=$(mktemp -d /var/tmp/privatelink-bootstrap.XXXXXX)
chmod 0700 "$STAGE"

# Verify REALITY handshake target supports TLS 1.3 + h2 with a trusted certificate.
if ! timeout 20 openssl s_client -connect "$SNI:443" -servername "$SNI" \
  -tls1_3 -alpn h2 -verify_return_error </dev/null >"$STAGE/handshake-check.txt" 2>&1; then
  fail "REALITY handshake target $SNI failed TLS 1.3 verification."
fi
grep -Eq 'TLSv1\.3' "$STAGE/handshake-check.txt" || fail "$SNI did not negotiate TLS 1.3."
grep -q 'ALPN protocol: h2' "$STAGE/handshake-check.txt" || fail "$SNI did not negotiate ALPN h2."
grep -q 'Verify return code: 0 (ok)' "$STAGE/handshake-check.txt" || fail "$SNI certificate is not trusted."

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  UFW_ACTIVE=1
fi

say "Preflight passed: $SERVER_IP (${PRETTY_NAME:-Linux}, $ARCH), TCP $VISION_PORT & $MUX_PORT free, REALITY SNI $SNI verified."
if (( UFW_ACTIVE )); then
  say "Firewall: UFW is active (deploy will allow TCP $VISION_PORT and $MUX_PORT without changing SSH)."
else
  say "Firewall: UFW is inactive/absent. Ensure your cloud provider security group allows TCP $VISION_PORT, TCP $MUX_PORT (and UDP 443 + 20000-20999 if adding Hysteria2)."
fi
if [[ $MODE == --preflight ]]; then exit 0; fi

ASSET="sing-box-$CORE_VERSION-linux-$ARCH"
DOWNLOAD_URL="https://github.com/SagerNet/sing-box/releases/download/v$CORE_VERSION/$ASSET.tar.gz"
if [[ -n $ARCHIVE_PATH ]]; then
  cp -- "$ARCHIVE_PATH" "$STAGE/core.tar.gz" || fail 'Unable to copy local archive.'
else
  curl --noproxy '*' --proto '=https' --proto-redir '=https' --tlsv1.2 -fSL \
    --connect-timeout 10 --max-time 180 --retry 2 --retry-delay 2 \
    "$DOWNLOAD_URL" -o "$STAGE/core.tar.gz" >/dev/null 2>&1 \
    || fail "Failed to download official sing-box $CORE_VERSION archive."
fi
printf '%s  %s\n' "$EXPECTED_SHA256" "$STAGE/core.tar.gz" | sha256sum -c - >/dev/null \
  || fail 'Official sing-box archive SHA-256 checksum mismatch.'
tar -xzf "$STAGE/core.tar.gz" -C "$STAGE"
STAGED_BINARY="$STAGE/$ASSET/sing-box"
[[ -x $STAGED_BINARY ]] || fail 'Archive did not contain expected sing-box binary.'
"$STAGED_BINARY" version >"$STAGE/version.txt"
grep -qx "sing-box version $CORE_VERSION" "$STAGE/version.txt" || fail 'Downloaded sing-box version mismatch.'

"$STAGED_BINARY" generate reality-keypair >"$STAGE/reality-keypair.txt"
"$STAGED_BINARY" generate uuid >"$STAGE/uuid.txt"
openssl rand -hex 8 >"$STAGE/short-id.txt"

python3 - "$STAGE" "$SERVER_IP" "$SNI" "$CORE_VERSION" "$VISION_PORT" "$MUX_PORT" <<'PY_GEN'
import copy, json, pathlib, re, sys, urllib.parse, uuid
stage = pathlib.Path(sys.argv[1])
target, sni, version = sys.argv[2], sys.argv[3], sys.argv[4]
vision_port, mux_port = int(sys.argv[5]), int(sys.argv[6])

keys = {}
for line in (stage / 'reality-keypair.txt').read_text(encoding='utf-8').splitlines():
    name, sep, value = line.partition(':')
    if sep:
        keys[name.strip().lower()] = value.strip()
private_key, public_key = keys.get('privatekey', ''), keys.get('publickey', '')
assert re.fullmatch(r'[A-Za-z0-9_-]{43}', private_key), 'Invalid REALITY private key'
assert re.fullmatch(r'[A-Za-z0-9_-]{43}', public_key), 'Invalid REALITY public key'
user_uuid = str(uuid.UUID((stage / 'uuid.txt').read_text(encoding='utf-8').strip()))
short_id = (stage / 'short-id.txt').read_text(encoding='utf-8').strip()
assert re.fullmatch(r'[0-9a-f]{16}', short_id), 'Invalid short ID'

tls = {
    'enabled': True,
    'server_name': sni,
    'reality': {
        'enabled': True,
        'handshake': {'server': sni, 'server_port': 443},
        'private_key': private_key,
        'short_id': [short_id],
    },
}
common = {
    'type': 'vless',
    'listen': '0.0.0.0',
    'tcp_keep_alive': '15s',
    'tcp_keep_alive_interval': '5s',
    'tls': tls,
}
vision = copy.deepcopy(common)
vision.update(
    tag='vless-vision',
    listen_port=vision_port,
    users=[{'name': 'privatelink', 'uuid': user_uuid, 'flow': 'xtls-rprx-vision'}],
)
mux = copy.deepcopy(common)
mux.update(
    tag='vless-mux',
    listen_port=mux_port,
    users=[{'name': 'privatelink', 'uuid': user_uuid}],
    multiplex={'enabled': True, 'padding': True},
)
config = {
    'log': {'level': 'warn', 'timestamp': True},
    'dns': {'servers': [{'type': 'local', 'tag': 'system-dns'}], 'final': 'system-dns'},
    'inbounds': [vision, mux],
    'outbounds': [{'type': 'direct', 'tag': 'direct'}],
    'route': {'final': 'direct', 'default_domain_resolver': {'server': 'system-dns', 'strategy': 'ipv4_only'}},
}
vision_uri = (
    f"vless://{user_uuid}@{target}:{vision_port}"
    f"?encryption=none&flow=xtls-rprx-vision&security=reality"
    f"&sni={urllib.parse.quote(sni)}&pbk={urllib.parse.quote(public_key)}&sid={short_id}&type=tcp#privatelink-vless-vision"
)
mux_uri = (
    f"vless://{user_uuid}@{target}:{mux_port}"
    f"?encryption=none&multiplex=smux&security=reality"
    f"&sni={urllib.parse.quote(sni)}&pbk={urllib.parse.quote(public_key)}&sid={short_id}&type=tcp#privatelink-vless-mux"
)
metadata = {
    'protocol': 'vless',
    'server': target,
    'vision_port': vision_port,
    'multiplex_port': mux_port,
    'uuid': user_uuid,
    'server_name': sni,
    'public_key': public_key,
    'short_id': short_id,
    'core_version': version,
    'multiplex_protocol': 'h2mux',
    'multiplex_padding': True,
    'vision_share_link': vision_uri,
    'mux_share_link': mux_uri,
}
for fname, payload in (('config.json', config), ('metadata.json', metadata)):
    out = stage / fname
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    out.chmod(0o600)
PY_GEN

"$STAGED_BINARY" check -c "$STAGE/config.json" >"$STAGE/config-check.txt" 2>&1 \
  || fail 'sing-box rejected generated configuration.'

{
  cat <<'UNIT_HEAD'
[Unit]
Description=PrivateLink sing-box proxy service
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=sing-box
Group=sing-box
WorkingDirectory=/var/lib/sing-box
ExecStartPre=/usr/local/bin/sing-box check -c /etc/sing-box/config.json
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
UNIT_HEAD
  if [[ -n $MEMORY_MAX ]]; then
    printf 'MemoryMax=%s\n' "$MEMORY_MAX"
  fi
  cat <<'UNIT_TAIL'
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths=/var/lib/sing-box

[Install]
WantedBy=multi-user.target
UNIT_TAIL
} >"$STAGE/sing-box.service"

useradd --system --user-group --no-create-home --home-dir /var/lib/sing-box \
  --shell /usr/sbin/nologin sing-box
ACCOUNT_CREATED=1
install -d -m 0750 -o root -g sing-box /etc/sing-box
CONFIG_DIR_CREATED=1
install -d -m 0750 -o sing-box -g sing-box /var/lib/sing-box
STATE_DIR_CREATED=1
install -m 0640 -o root -g sing-box "$STAGE/config.json" /etc/sing-box/config.json
install -m 0755 -o root -g root "$STAGED_BINARY" /usr/local/bin/sing-box
BINARY_CREATED=1

runuser -u sing-box -- /usr/local/bin/sing-box check -c /etc/sing-box/config.json \
  >"$STAGE/non-root-check.txt" 2>&1 \
  || fail 'Unprivileged sing-box user failed configuration check.'

install -m 0644 -o root -g root "$STAGE/sing-box.service" /etc/systemd/system/sing-box.service
UNIT_CREATED=1

if (( UFW_ACTIVE )); then
  for port in "$VISION_PORT" "$MUX_PORT"; do
    if ! ufw status | grep -Eq "^${port}/tcp[[:space:]]"; then
      ufw allow "$port/tcp" comment "$UFW_COMMENT" >/dev/null || fail "Failed to allow TCP $port in UFW."
      if (( port == VISION_PORT )); then UFW_VISION_ADDED=1; else UFW_MUX_ADDED=1; fi
    fi
  done
fi

systemctl daemon-reload
systemctl enable sing-box.service >/dev/null 2>&1
systemctl start sing-box.service

for _ in $(seq 1 15); do
  if systemctl is-active --quiet sing-box.service \
    && [[ -n $(ss -ltnH "sport = :$VISION_PORT") && -n $(ss -ltnH "sport = :$MUX_PORT") ]]; then
    break
  fi
  sleep 1
done

systemctl is-active --quiet sing-box.service || fail 'sing-box.service failed to stay active.'
for port in "$VISION_PORT" "$MUX_PORT"; do
  [[ -n $(ss -ltnH "sport = :$port") ]] || fail "TCP $port is not listening."
done
service_pid=$(systemctl show -p MainPID --value sing-box.service)
[[ $(ps -o user= -p "$service_pid" | tr -d '[:space:]') == sing-box ]] \
  || fail 'sing-box is not running as the dedicated unprivileged account.'

install -m 0600 -o root -g root "$STAGE/metadata.json" "$META_PATH"
METADATA_CREATED=1

say "Installed official sing-box $CORE_VERSION as non-root user sing-box."
say "Listening: TCP $VISION_PORT (VLESS Vision) and TCP $MUX_PORT (VLESS h2mux)."
say "Client metadata (root only, 0600): $META_PATH"
say "Recommended next step: run privatelink-hy2.sh add --server $SERVER_IP --port 443 --hop 20000-20999 --tag init"
