#!/usr/bin/env bash
# Add a direct TUIC listener to the existing PrivateLink sing-box service. No relay is used.
# Run ON THE VPS as root; this script does not log in to, or change, another machine.
#
#   bash privatelink-tuic.sh status
#   bash privatelink-tuic.sh add --server <this VPS public IPv4> [--port 8445] [--tag NAME]
#   bash privatelink-tuic.sh remove --tag NAME
#
# add preserves the other inbounds and creates:
#   /etc/sing-box/config.json.before-privatelink-tuic-<tag>  previous config (0600)
#   /etc/sing-box/privatelink-tuic-<tag>/{cert,key}.pem     certificate and private key
#   /root/privatelink-tuic-<tag>.json                     credentials and share link (0600)
# It opens only the new UDP port when ufw is active. It does not alter HY2 hop rules,
# system routes, kernel parameters, or the sing-box service unit. Both add and remove
# restart the existing service briefly; a failed restart restores the pre-operation
# configuration and checks its original listeners before reporting failure.
#
# The client MUST import the certificate public-key pin. Certificate verification and
# TUIC authentication stay enabled. Both peers use BBR; 0-RTT is explicitly disabled.
# The share link is this application's TUIC format; the same metadata also contains a
# normal sing-box outbound for clients without that URI extension.
set -Eeuo pipefail
export LC_ALL=C
umask 077

CORE=/usr/local/bin/sing-box
CONFIG_DIR=/etc/sing-box
CONFIG=$CONFIG_DIR/config.json
STATE_DIR=/root
LOCK_FILE=/run/lock/privatelink-tuic.lock
SERVICE=sing-box.service

STAGE='' BEFORE='' PORT='' MODE=''
CREATED_DIR=0 CREATED_BACKUP=0 CREATED_META=0 COMMITTED=0 ADDED_UFW=0 SUCCESS=0

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_root() { [[ $(id -u) == 0 ]] || fail 'run as root on the VPS'; }

require_commands() {
  local cmd
  for cmd in "$@"; do command -v "$cmd" >/dev/null 2>&1 || fail "missing command: $cmd"; done
}

lock_changes() {
  exec 9>"$LOCK_FILE"
  flock -n 9 || fail 'another TUIC configuration change is running'
}

names_for() {
  local tag=$1
  [[ $tag =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]] || fail '--tag: 1-32 lower-case letters, digits and dashes; no leading/trailing dash'
  NAME=privatelink-tuic-$tag
  DIR=$CONFIG_DIR/$NAME
  META=$STATE_DIR/$NAME.json
  BACKUP=$CONFIG.before-$NAME
}

service_pid() { systemctl show "$SERVICE" -p MainPID --value; }
process_command() { tr '\0' ' ' <"/proc/$1/cmdline"; }

# "tcp 443" / "udp 8444" for each socket owned by this service, not another process.
listeners_of() {
  local pid=$1
  ss -H -ltnp | awk -v p="pid=$pid," 'index($0, p) { n = split($4, a, ":"); print "tcp " a[n] }'
  ss -H -lunp | awk -v p="pid=$pid," 'index($0, p) { n = split($4, a, ":"); print "udp " a[n] }'
}

wait_for_listeners() {
  local expected=$1 now line missing
  for _ in $(seq 1 30); do
    if systemctl is-active --quiet "$SERVICE"; then
      now=$(listeners_of "$(service_pid)")
      missing=0
      while IFS= read -r line; do
        [[ -z $line ]] && continue
        if ! grep -qxF -- "$line" <<<"$now"; then missing=1; break; fi
      done <<<"$expected"
      if (( ! missing )); then return 0; fi
    fi
    sleep 1
  done
  return 1
}

verify_install() {
  [[ -x $CORE && -f $CONFIG && ! -L $CONFIG ]] || fail "expected the existing sing-box installation ($CORE, $CONFIG)"
  [[ -d $CONFIG_DIR && ! -L $CONFIG_DIR && -d $STATE_DIR && ! -L $STATE_DIR ]] || fail 'configuration/state directory must not be a symlink'
  systemctl is-active --quiet "$SERVICE" || fail 'sing-box is not active; repair the existing service first'
  USER_NAME=$(systemctl show "$SERVICE" -p User --value)
  GROUP_NAME=$(systemctl show "$SERVICE" -p Group --value)
  [[ -n $USER_NAME && $USER_NAME != root && -n $GROUP_NAME ]] || fail 'expected sing-box to run as its own service account'
  PID=$(service_pid)
  [[ $PID =~ ^[1-9][0-9]*$ ]] || fail 'sing-box has no main process'
  local command_line
  command_line=$(process_command "$PID")
  [[ " $command_line " == *" -c $CONFIG "* ]] || fail "the running service does not use $CONFIG"
}

ufw_is_active() {
  command -v ufw >/dev/null 2>&1 || return 1
  local state
  state=$(ufw status 2>/dev/null || true)
  [[ $state == 'Status: active'* ]]
}

inbound_drop_policy() {
  local rules
  if command -v iptables >/dev/null 2>&1; then
    rules=$(iptables -S INPUT 2>/dev/null || true)
    if grep -qx -- '-P INPUT DROP' <<<"$rules"; then return 0; fi
  fi
  if command -v nft >/dev/null 2>&1; then
    rules=$(nft list ruleset 2>/dev/null || true)
    grep -Eq 'hook input .*policy drop' <<<"$rules" && return 0
  fi
  return 1
}

# Only delete a rule carrying our comment; never remove a pre-existing allow rule.
remove_owned_ufw_rule() {
  local port=$1 state
  ufw_is_active || return 0
  state=$(ufw status)
  if grep -Eq "^$port/udp[[:space:]].*# $NAME\$" <<<"$state"; then
    ufw --force delete allow "$port/udp" >/dev/null 2>&1
  fi
}

cleanup_stage() {
  if [[ -n $STAGE && -d $STAGE && ! -L $STAGE && $STAGE == "$CONFIG_DIR"/.privatelink-tuic.* ]]; then
    rm -rf -- "$STAGE"
  fi
}

# Never print sing-box's raw validation output: it may contain parts of a credential.
# Preserve protected recovery material if restoring the original service fails.
undo() {
  local result=$? restored=1
  trap - EXIT INT TERM
  set +e
  if (( ! SUCCESS )); then
    if (( COMMITTED )); then
      restored=0
      if cp -p -- "$STAGE/original.json" "$STAGE/rollback.json" \
        && mv -f -- "$STAGE/rollback.json" "$CONFIG" \
        && systemctl restart "$SERVICE" && wait_for_listeners "$BEFORE"; then
        restored=1
        say 'Rolled back: the original configuration and all original listeners are running.' >&2
      else
        say "CRITICAL: automatic rollback failed; recovery configuration: $STAGE/original.json" >&2
      fi
    fi
    if (( ADDED_UFW )); then
      remove_owned_ufw_rule "$PORT" || say "WARNING: remove the $NAME UDP firewall rule manually." >&2
    fi
    if (( restored && MODE == 1 )); then
      if (( CREATED_META )); then rm -f -- "$META"; fi
      if (( CREATED_BACKUP )); then rm -f -- "$BACKUP"; fi
      if (( CREATED_DIR )); then
        rm -f -- "$DIR/cert.pem" "$DIR/key.pem"
        rmdir -- "$DIR" 2>/dev/null
      fi
    fi
    (( result != 0 )) || result=1
  fi
  if (( restored )); then cleanup_stage; fi
  exit "$result"
}

begin_change() {
  trap undo EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  STAGE=$(mktemp -d "$CONFIG_DIR/.privatelink-tuic.XXXXXX")
  chown "root:$GROUP_NAME" "$STAGE"
  chmod 0750 "$STAGE"
  cp -p -- "$CONFIG" "$STAGE/original.json"
  BEFORE=$(listeners_of "$PID")
}

check_candidate() {
  chown --reference="$CONFIG" "$STAGE/candidate.json"
  chmod --reference="$CONFIG" "$STAGE/candidate.json"
  runuser -u "$USER_NAME" -- "$CORE" check -c "$STAGE/candidate.json" >"$STAGE/check.log" 2>&1 \
    || fail 'sing-box rejected the candidate; the active configuration was not changed'
  cmp -s -- "$STAGE/original.json" "$CONFIG" || fail 'the configuration changed while preparing; nothing was applied'
}

status() {
  need_root
  require_commands python3 systemctl ss
  local version pid
  version=$("$CORE" version 2>/dev/null || true)
  say "== sing-box: ${version%%$'\n'*}; service $(systemctl is-active "$SERVICE" 2>/dev/null || true)"
  pid=$(service_pid 2>/dev/null || true)
  if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
    say '== listeners owned by the service'
    listeners_of "$pid" | sort -u | sed 's/^/  /'
  fi
  say '== configured inbounds (credentials omitted)'
  python3 - "$CONFIG" <<'PY_STATUS'
import json, sys
try:
    with open(sys.argv[1], encoding='utf-8') as handle:
        config = json.load(handle)
    for item in config.get('inbounds', []):
        print('  type={} tag={} listen={}:{} users={}'.format(
            item.get('type'), item.get('tag'), item.get('listen'), item.get('listen_port'),
            len(item.get('users') or [])))
except (OSError, ValueError, TypeError, AttributeError) as error:
    raise SystemExit('could not read the configuration ({})'.format(type(error).__name__))
PY_STATUS
}

add() {
  need_root
  local server='' tag='' seen url path
  MODE=1
  PORT=8445
  while (( $# )); do
    case $1 in
      --server|--port|--tag) (( $# >= 2 )) || fail "missing value for $1" ;;&
      --server) server=$2; shift 2 ;;
      --port) PORT=$2; shift 2 ;;
      --tag) tag=$2; shift 2 ;;
      *) fail "unknown option: $1" ;;
    esac
  done
  [[ $PORT =~ ^[0-9]{1,5}$ ]] || fail '--port must be 1-65535'
  PORT=$((10#$PORT))
  (( PORT >= 1 && PORT <= 65535 )) || fail '--port must be 1-65535'
  require_commands curl python3 openssl ss systemctl runuser install cmp flock stat
  python3 - "$server" <<'PY_IPV4'
import ipaddress, sys
try:
    address = ipaddress.IPv4Address(sys.argv[1])
    if not address.is_global:
        raise ValueError('non-global')
except ValueError:
    raise SystemExit('--server must be this VPS public IPv4 address')
PY_IPV4
  names_for "${tag:-$(date -u +%Y%m%d)}"
  lock_changes
  verify_install
  for url in https://api.ipify.org https://checkip.amazonaws.com; do
    seen=$(curl --noproxy '*' -4fsS --connect-timeout 5 --max-time 12 "$url" | tr -d '[:space:]') \
      || fail 'could not verify this machine public IPv4 address'
    [[ $seen == "$server" ]] || fail "this machine public IPv4 is not $server"
  done
  for path in "$DIR" "$META" "$BACKUP"; do
    [[ ! -e $path && ! -L $path ]] || fail "already exists (choose a new --tag): $path"
  done
  [[ -z $(ss -H -lun "sport = :$PORT") ]] || fail "UDP $PORT is already in use"
  if ! ufw_is_active && inbound_drop_policy; then
    fail "a firewall drops inbound traffic; allow UDP $PORT in that firewall before rerunning"
  fi

  begin_change
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=$server" -addext "subjectAltName=IP:$server" \
    -keyout "$STAGE/key.pem" -out "$STAGE/cert.pem" >/dev/null 2>&1 || fail 'could not create the certificate'
  openssl x509 -in "$STAGE/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary | openssl enc -base64 -A >"$STAGE/pin.txt" \
    || fail 'could not compute the certificate public-key pin'
  CREATED_DIR=1
  install -d -m 0750 -o root -g "$GROUP_NAME" "$DIR"
  install -m 0640 -o root -g "$GROUP_NAME" "$STAGE/cert.pem" "$DIR/cert.pem"
  install -m 0640 -o root -g "$GROUP_NAME" "$STAGE/key.pem" "$DIR/key.pem"
  python3 - "$STAGE" "$server" "$PORT" "$NAME" "$DIR" <<'PY_ADD'
import base64, json, os, pathlib, secrets, sys, urllib.parse, uuid
stage, server, port, name, directory = sys.argv[1:]
stage = pathlib.Path(stage)
with open(stage / 'original.json', encoding='utf-8') as handle:
    config = json.load(handle)
inbounds = config.get('inbounds')
if not isinstance(inbounds, list) or any(not isinstance(item, dict) for item in inbounds):
    raise SystemExit('unexpected inbounds')
if any(item.get('tag') == name for item in inbounds):
    raise SystemExit('tag already present')
credential_uuid = str(uuid.uuid4())
password = secrets.token_urlsafe(32)
pin = (stage / 'pin.txt').read_text(encoding='ascii').strip()
if len(base64.b64decode(pin, validate=True)) != 32:
    raise SystemExit('invalid certificate public-key pin')
inbounds.append({
    'type': 'tuic', 'tag': name, 'listen': '0.0.0.0', 'listen_port': int(port),
    'users': [{'name': 'privatelink', 'uuid': credential_uuid, 'password': password}],
    'congestion_control': 'bbr', 'zero_rtt_handshake': False,
    'tls': {'enabled': True, 'alpn': ['h3'],
            'certificate_path': directory + '/cert.pem', 'key_path': directory + '/key.pem'},
})
query = urllib.parse.urlencode({'sni': server, 'pinSHA256': pin,
                               'congestion_control': 'bbr', 'alpn': 'h3'})
outbound = {
    'type': 'tuic', 'tag': 'usa-vps', 'server': server, 'server_port': int(port),
    'uuid': credential_uuid, 'password': password, 'congestion_control': 'bbr',
    'udp_relay_mode': 'native', 'zero_rtt_handshake': False,
    'tls': {'enabled': True, 'server_name': server, 'alpn': ['h3'],
            'certificate_public_key_sha256': pin},
}
metadata = {
    'protocol': 'tuic', 'server': server, 'port': int(port), 'uuid': credential_uuid,
    'password': password, 'server_name': server, 'certificate_pin': pin,
    'congestion_control': 'bbr', 'inbound_tag': name,
    'share_link': f'tuic://{credential_uuid}:{urllib.parse.quote(password, safe="")}@{server}:{port}/?{query}#{name}',
    'sing_box_client': {'outbounds': [outbound]},
}
for filename, data in (('candidate.json', config), ('metadata.json', metadata)):
    with open(stage / filename, 'x', encoding='utf-8') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    os.chmod(stage / filename, 0o600)
PY_ADD
  check_candidate
  CREATED_BACKUP=1
  cp -p -- "$STAGE/original.json" "$BACKUP"
  chmod 0600 "$BACKUP"
  cmp -s -- "$STAGE/original.json" "$CONFIG" || fail 'the configuration changed before commit; nothing was applied'
  COMMITTED=1
  mv -f -- "$STAGE/candidate.json" "$CONFIG"
  systemctl restart "$SERVICE" || fail 'sing-box did not restart with TUIC'
  wait_for_listeners "$BEFORE"$'\n'"udp $PORT" || fail 'not all original listeners and the new TUIC listener came back'
  if ufw_is_active; then
    seen=$(ufw status)
    if ! grep -Eq "^$PORT/udp[[:space:]]" <<<"$seen"; then
      # Mark before the command: undo also handles a partially successful ufw invocation.
      ADDED_UFW=1
      ufw allow "$PORT/udp" comment "$NAME" >/dev/null || fail 'could not allow the new UDP port in ufw'
    fi
  fi
  CREATED_META=1
  install -m 0600 -o root -g root "$STAGE/metadata.json" "$META"
  SUCCESS=1
  say "Added $NAME: direct TUIC on UDP $PORT (BBR; 0-RTT disabled)."
  say "Client credentials, pinned share link and sing-box outbound: $META (root only)."
  say "Previous configuration: $BACKUP"
  say 'Next: import the protected client link and test both upload and download; no speed gain is assumed.'
}

remove() {
  need_root
  local tag='' expected
  MODE=2
  while (( $# )); do
    case $1 in
      --tag) (( $# >= 2 )) || fail 'missing value for --tag'; tag=$2; shift 2 ;;
      *) fail "unknown option: $1" ;;
    esac
  done
  [[ -n $tag ]] || fail '--tag NAME is required'
  names_for "$tag"
  require_commands python3 ss systemctl runuser cmp flock
  lock_changes
  verify_install
  [[ ! -L $DIR && ! -L $META && ! -L $BACKUP ]] || fail 'managed paths must not be symlinks'
  begin_change
  PORT=$(python3 - "$STAGE" "$NAME" "$DIR" "$META" <<'PY_REMOVE'
import json, os, pathlib, sys
stage, name, directory, metadata = sys.argv[1:]
stage = pathlib.Path(stage)
with open(stage / 'original.json', encoding='utf-8') as handle:
    config = json.load(handle)
inbounds = config.get('inbounds')
if not isinstance(inbounds, list) or any(not isinstance(item, dict) for item in inbounds):
    raise SystemExit('unexpected inbounds')
matches = [item for item in inbounds if item.get('tag') == name]
if len(matches) != 1:
    raise SystemExit('expected exactly one managed listener; active configuration unchanged')
item = matches[0]
tls = item.get('tls') or {}
if (item.get('type') != 'tuic' or tls.get('certificate_path') != directory + '/cert.pem'
        or tls.get('key_path') != directory + '/key.pem'):
    raise SystemExit('the matching tag is not this script managed TUIC listener')
with open(metadata, encoding='utf-8') as handle:
    managed = json.load(handle)
port = item.get('listen_port')
if (managed.get('protocol') != 'tuic' or managed.get('inbound_tag') != name
        or managed.get('port') != port or not isinstance(port, int) or not 1 <= port <= 65535):
    raise SystemExit('managed state does not match the active listener')
# Remove from the CURRENT config, not the backup: later changes and other nodes survive.
config['inbounds'] = [item for item in inbounds if item.get('tag') != name]
with open(stage / 'candidate.json', 'x', encoding='utf-8') as handle:
    json.dump(config, handle, ensure_ascii=False, indent=2)
    handle.write('\n')
os.chmod(stage / 'candidate.json', 0o600)
print(port)
PY_REMOVE
)
  check_candidate
  expected=$(grep -vxF -- "udp $PORT" <<<"$BEFORE" || true)
  COMMITTED=1
  mv -f -- "$STAGE/candidate.json" "$CONFIG"
  systemctl restart "$SERVICE" || fail 'sing-box did not restart after removing TUIC'
  wait_for_listeners "$expected" || fail 'remaining listeners did not come back after removing TUIC'
  SUCCESS=1
  remove_owned_ufw_rule "$PORT" || say "WARNING: remove the $NAME UDP firewall rule manually." >&2
  rm -f -- "$DIR/cert.pem" "$DIR/key.pem" "$META" "$BACKUP"
  rmdir -- "$DIR" 2>/dev/null || true
  say "Removed $NAME (UDP $PORT); other inbounds were preserved."
}

main() {
  case "${1:-status}" in
    status) (( $# <= 1 )) || fail 'status does not accept options'; status ;;
    add) shift; add "$@" ;;
    remove) shift; remove "$@" ;;
    *) say "usage: $0 status | add --server <public IPv4> [--port 8445] [--tag NAME] | remove --tag NAME" >&2; exit 2 ;;
  esac
}

# Sourcing exposes functions for the isolated local test harness; direct execution is normal.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
