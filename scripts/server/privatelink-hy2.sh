#!/usr/bin/env bash
# PrivateLink: one more Hysteria2 (QUIC over UDP) listener, with port hopping, on a VPS that
# already runs this project's sing-box service. Run as root ON THE VPS. Copy it there first:
#   scp -P <ssh port> scripts/server/privatelink-hy2.sh root@<VPS>:/root/
#
#   bash privatelink-hy2.sh status
#       read-only: service, listeners, inbounds (no credentials), hop rules, UDP buffers
#   bash privatelink-hy2.sh add --server <public IPv4> [--port 443] [--hop 20000-20999|none] [--tag NAME]
#       new listener with its own password and certificate; prints where the client link is
#   bash privatelink-hy2.sh remove --tag NAME
#       undo one add (the UDP buffer limit stays raised)
#
# Why UDP: on cross-border paths where TCP is throttled or filtered, UDP/QUIC with port
# hopping (rotating across a server-side NAT port range every 30 s) keeps throughput high
# and avoids single-flow throttling while remaining direct to your own VPS.
#
# What add changes, and nothing else:
#   /etc/sing-box/config.json            one hysteria2 inbound appended; the previous file is
#                                        kept as config.json.before-privatelink-hy2-<tag>
#   /etc/sing-box/privatelink-hy2-<tag>/ self-signed certificate, key, hop.nft
#   nft table inet privatelink_hy2_<tag> redirects the hop ports to the listener (NAT only)
#   privatelink-hy2-<tag>-hop.service    loads that table at boot
#   /etc/sysctl.d/90-privatelink-quic.conf   only if net.core.rmem_max / wmem_max are below
#                                        16 MiB: raises them so the QUIC socket gets the
#                                        buffer it asks for
#   /root/privatelink-hy2-<tag>.json     password, certificate pin and share link (0600)
# sing-box restarts once (a few seconds for connected clients). If the service or any listener
# it had before does not come back, the previous configuration is restored and add fails.
#
# Hop ports: the client changes its UDP port every 30 s, so a carrier that throttles or drops
# one long-lived UDP flow costs one port, not the tunnel. Keep the range below this machine's
# local port range (32768-60999 by default): a redirect there would also catch packets that
# new peers send to the ports sing-box uses for its clients' own UDP traffic.
set -Eeuo pipefail
export LC_ALL=C
umask 077

CORE=/usr/local/bin/sing-box
CONFIG=/etc/sing-box/config.json
SERVICE=sing-box.service
SYSCTL_CONF=/etc/sysctl.d/90-privatelink-quic.conf
UDP_BUFFER=16777216

# State of a running add, read by undo.
STAGE='' BEFORE='' PORT=''
CREATED_DIR=0 CREATED_BACKUP=0 COMMITTED=0 CREATED_UNIT=0 CREATED_META=0 ADDED_UFW=0 SUCCESS=0

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_root() { [[ $(id -u) == 0 ]] || fail 'run as root'; }

# "tcp 443" / "udp 8444" for every listening socket of one process.
listeners_of() {
  local pid=$1
  ss -H -ltnp | awk -v p="pid=$pid," 'index($0, p) { n = split($4, a, ":"); print "tcp " a[n] }'
  ss -H -lunp | awk -v p="pid=$pid," 'index($0, p) { n = split($4, a, ":"); print "udp " a[n] }'
}

service_pid() { systemctl show "$SERVICE" -p MainPID --value; }

# The service is back when it is active and owns every listener in $1 (one per line).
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

names_for() {
  local tag=$1
  [[ $tag =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]] || fail '--tag: lower-case letters, digits and dashes only'
  NAME=privatelink-hy2-$tag
  DIR=/etc/sing-box/$NAME
  META=/root/$NAME.json
  BACKUP=$CONFIG.before-$NAME
  UNIT=$NAME-hop.service
  UNIT_FILE=/etc/systemd/system/$UNIT
  TABLE=${NAME//-/_}
  HOP_FILE=$DIR/hop.nft
}

ufw_is_active() {
  command -v ufw >/dev/null 2>&1 || return 1
  local state
  state=$(ufw status 2>/dev/null || true)
  [[ $state == 'Status: active'* ]]
}

# Something other than ufw drops inbound traffic by default: the listener would be installed
# and then silently unreachable.
inbound_drop_policy() {
  local rules
  if command -v iptables >/dev/null 2>&1; then
    rules=$(iptables -S INPUT 2>/dev/null || true)
    if grep -qx -- '-P INPUT DROP' <<<"$rules"; then return 0; fi
  fi
  rules=$(nft list ruleset 2>/dev/null || true)
  grep -Eq 'hook input .*policy drop' <<<"$rules"
}

status() {
  need_root
  local version pid state rules table found=0
  version=$("$CORE" version 2>/dev/null || true)
  say "== $(. /etc/os-release && printf '%s' "${PRETTY_NAME:-unknown}"), kernel $(uname -r), $(uname -m)"
  say "== sing-box: ${version%%$'\n'*}; service $(systemctl is-active "$SERVICE" 2>/dev/null || true)"
  pid=$(service_pid 2>/dev/null || true)
  if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
    say '== listeners owned by the service'
    listeners_of "$pid" | sort -k1,1 -k2,2n | sed 's/^/  /'
  fi
  say '== inbounds (credentials omitted)'
  if [[ -f $CONFIG ]]; then
    python3 - "$CONFIG" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding='utf-8') as handle:
        config = json.load(handle)
except Exception as error:
    print(f'  unreadable ({type(error).__name__})')
    raise SystemExit(0)
for inbound in config.get('inbounds', []):
    tls = inbound.get('tls') or {}
    kind = 'reality' if (tls.get('reality') or {}).get('enabled') else 'certificate' if tls.get('certificate_path') else '-'
    print(f"  {inbound.get('type')} tag={inbound.get('tag')} listen={inbound.get('listen')}:{inbound.get('listen_port')} "
          f"users={len(inbound.get('users') or [])} tls={kind} obfs={(inbound.get('obfs') or {}).get('type', '-')}")
PY
  fi
  say "== UDP buffer limits: rmem_max=$(sysctl -n net.core.rmem_max) wmem_max=$(sysctl -n net.core.wmem_max) (QUIC wants $UDP_BUFFER)"
  # Datagrams the kernel dropped because a socket buffer was full, since boot. On 2026-11-17
  # this stood at 2087 under the 208 KiB default and stopped growing once the limit was raised.
  rules=$(nstat -az 2>/dev/null || true)
  say "== UDP datagrams dropped for full buffers since boot: receive=$(awk '$1 == "UdpRcvbufErrors" { print $2 }' <<<"$rules") send=$(awk '$1 == "UdpSndbufErrors" { print $2 }' <<<"$rules")"
  say "== local port range: $(tr '\t' '-' </proc/sys/net/ipv4/ip_local_port_range)"
  say '== hop rules (packets counted since each rule was loaded)'
  while read -r _ _ table; do
    [[ $table == privatelink_hy2_* ]] || continue
    found=1
    rules=$(nft list table inet "$table" 2>/dev/null || true)
    grep -E 'dport' <<<"$rules" | sed "s/^[[:space:]]*/  $table: /" || true
  done < <(nft list tables inet 2>/dev/null || true)
  (( found )) || say '  none'
  state=$(command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null || echo 'ufw not installed')
  rules=$(nft list tables 2>/dev/null || true)
  say "== firewall: ${state%%$'\n'*}; nft tables: $(grep -c . <<<"$rules" || true)"
  say '== global addresses'
  ip -o addr show scope global | awk '{ print "  " $2, $3, $4 }'
}

# Undo whatever a failed add created. On success only the staging directory is removed.
undo() {
  local result=$? restored=1
  trap - EXIT
  set +e
  if (( ! SUCCESS )); then
    if (( CREATED_UNIT )); then
      systemctl disable --now "$UNIT" >/dev/null 2>&1
      rm -f -- "$UNIT_FILE"
      systemctl daemon-reload
      nft delete table inet "$TABLE" >/dev/null 2>&1
    fi
    if (( ADDED_UFW )); then ufw --force delete allow "$PORT/udp" >/dev/null 2>&1; fi
    if (( COMMITTED )); then
      restored=0
      if cp -p -- "$STAGE/original.json" "$STAGE/rollback.json" && mv -f -- "$STAGE/rollback.json" "$CONFIG" \
        && systemctl restart "$SERVICE" && wait_for_listeners "$BEFORE"; then
        restored=1
        say 'Rolled back: the previous configuration and its listeners are running again.' >&2
      else
        say "CRITICAL: rollback failed. The previous configuration is $BACKUP; check the service from the console." >&2
      fi
    fi
    if (( restored )); then
      if (( CREATED_META )); then rm -f -- "$META"; fi
      if (( CREATED_BACKUP )); then rm -f -- "$BACKUP"; fi
      if (( CREATED_DIR )); then
        rm -f -- "$DIR/cert.pem" "$DIR/key.pem" "$HOP_FILE"
        rmdir -- "$DIR" 2>/dev/null
      fi
    fi
    if (( result == 0 )); then result=1; fi
  fi
  if [[ -n $STAGE && -d $STAGE && $STAGE == /etc/sing-box/.privatelink-hy2.* ]]; then rm -rf -- "$STAGE"; fi
  exit "$result"
}

add() {
  need_root
  local server='' hop=20000-20999 tag='' hop_first=0 hop_last=0
  PORT=443
  while (( $# )); do
    case $1 in
      --server|--port|--hop|--tag) (( $# >= 2 )) || fail "missing value for $1" ;;&
      --server) server=$2; shift 2 ;;
      --port) PORT=$2; shift 2 ;;
      --hop) hop=$2; shift 2 ;;
      --tag) tag=$2; shift 2 ;;
      *) fail "unknown option: $1" ;;
    esac
  done
  [[ $server =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail '--server <public IPv4 of this VPS> is required'
  [[ $PORT =~ ^[0-9]{1,5}$ ]] || fail '--port must be 1-65535'
  PORT=$((10#$PORT))
  (( PORT >= 1 && PORT <= 65535 )) || fail '--port must be 1-65535'
  if [[ $hop != none ]]; then
    [[ $hop =~ ^([0-9]{1,5})-([0-9]{1,5})$ ]] || fail '--hop must look like 20000-20999, or none'
    hop_first=$((10#${BASH_REMATCH[1]}))
    hop_last=$((10#${BASH_REMATCH[2]}))
    (( hop_first >= 1024 && hop_last <= 65535 && hop_first < hop_last )) || fail '--hop: use ports 1024-65535, first below last'
    hop=$hop_first-$hop_last
  fi
  names_for "${tag:-$(date -u +%Y%m%d)}"

  local cmd url seen user group pid config_owner path low high key raised=0 nft_path
  for cmd in curl python3 openssl ss systemctl runuser install nft sysctl cmp; do
    command -v "$cmd" >/dev/null 2>&1 || fail "missing command: $cmd"
  done
  # Bind this run to the intended machine: the certificate and the client profile carry this
  # address, and two independent services must report it as this machine's own.
  for url in https://api.ipify.org https://checkip.amazonaws.com; do
    seen=$(curl --noproxy '*' -4fsS --connect-timeout 5 --max-time 12 "$url" | tr -d '[:space:]') \
      || fail "could not ask $url for this machine's public IPv4"
    [[ $seen == "$server" ]] || fail "this machine's public IPv4 is not $server"
  done

  [[ -x $CORE && -f $CONFIG && ! -L $CONFIG ]] || fail "expected the existing PrivateLink sing-box install ($CORE, $CONFIG)"
  systemctl is-active --quiet "$SERVICE" || fail 'sing-box service is not active; fix it before adding a listener'
  user=$(systemctl show "$SERVICE" -p User --value)
  group=$(systemctl show "$SERVICE" -p Group --value)
  [[ -n $user && $user != root && -n $group ]] || fail 'sing-box is expected to run as its own account'
  pid=$(service_pid)
  [[ $pid =~ ^[1-9][0-9]*$ ]] || fail 'sing-box has no main process'
  seen=$(tr '\0' ' ' <"/proc/$pid/cmdline")
  [[ $seen == *"-c $CONFIG"* ]] || fail "the running sing-box does not use $CONFIG"
  config_owner=$(stat -c '%U:%G:%a' "$CONFIG")

  for path in "$DIR" "$META" "$BACKUP" "$UNIT_FILE"; do
    [[ ! -e $path && ! -L $path ]] || fail "already exists (pick another --tag, or remove it first): $path"
  done
  [[ -z $(ss -H -lun "sport = :$PORT") ]] || fail "UDP $PORT is already in use"
  if [[ $hop != none ]]; then
    if ss -H -lun | awk -v a="$hop_first" -v b="$hop_last" \
      '{ n = split($4, p, ":"); if (p[n] + 0 >= a && p[n] + 0 <= b) found = 1 } END { exit !found }'; then
      fail "a UDP listener already uses a port inside $hop"
    fi
    read -r low high </proc/sys/net/ipv4/ip_local_port_range
    (( hop_last < low || hop_first > high )) || fail "--hop overlaps this machine's local port range $low-$high"
    nft list tables >/dev/null 2>&1 || fail 'nftables is not usable here; rerun with --hop none'
    ! nft list table inet "$TABLE" >/dev/null 2>&1 || fail "nft table $TABLE already exists"
  fi
  if ! ufw_is_active && inbound_drop_policy; then
    fail "a firewall drops inbound traffic by default; allow UDP $PORT in it, then rerun"
  fi

  # Everything created from here on is undone unless the listener is verified.
  trap undo EXIT
  STAGE=$(mktemp -d /etc/sing-box/.privatelink-hy2.XXXXXX)
  chown "root:$group" "$STAGE"
  chmod 0750 "$STAGE"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=$server" -addext "subjectAltName=IP:$server" \
    -keyout "$STAGE/key.pem" -out "$STAGE/cert.pem" >/dev/null 2>&1 || fail 'could not create the certificate'
  # What the client pins: SHA-256 of the certificate's public key.
  openssl x509 -in "$STAGE/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary | openssl enc -base64 -A >"$STAGE/pin.txt" || fail 'could not compute the certificate pin'

  install -d -m 0750 -o root -g "$group" "$DIR"
  CREATED_DIR=1
  install -m 0640 -o root -g "$group" "$STAGE/cert.pem" "$DIR/cert.pem"
  install -m 0640 -o root -g "$group" "$STAGE/key.pem" "$DIR/key.pem"

  cp -p -- "$CONFIG" "$STAGE/original.json"
  python3 - "$STAGE" "$server" "$PORT" "$hop" "$NAME" "$DIR" <<'PY' || fail 'could not build the new configuration'
import json, os, pathlib, secrets, sys, urllib.parse
stage, server, port, hop, name, directory = sys.argv[1:]
stage = pathlib.Path(stage)
with open(stage / 'original.json', encoding='utf-8') as handle:
    config = json.load(handle)
inbounds = config.get('inbounds')
if not isinstance(inbounds, list) or any(not isinstance(item, dict) for item in inbounds):
    raise SystemExit('unexpected inbounds')
if any(item.get('tag') == name for item in inbounds):
    raise SystemExit('tag already present')
password = secrets.token_urlsafe(32)
pin = (stage / 'pin.txt').read_text(encoding='ascii').strip()
inbounds.append({
    'type': 'hysteria2', 'tag': name, 'listen': '0.0.0.0', 'listen_port': int(port),
    'users': [{'name': 'privatelink', 'password': password}],
    'tls': {'enabled': True, 'alpn': ['h3'],
            'certificate_path': directory + '/cert.pem', 'key_path': directory + '/key.pem'},
})
query = 'pinSHA256=' + urllib.parse.quote(pin, safe='')
if hop != 'none':
    query += '&mport=' + hop
metadata = {
    'protocol': 'hysteria2', 'server': server, 'port': int(port),
    'hop_ports': '' if hop == 'none' else hop, 'password': password,
    'server_name': server, 'certificate_pin': pin, 'inbound_tag': name,
    'share_link': f"hysteria2://{urllib.parse.quote(password, safe='')}@{server}:{port}/?{query}#{name}",
}
for filename, data in (('candidate.json', config), ('metadata.json', metadata)):
    with open(stage / filename, 'x', encoding='utf-8') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    os.chmod(stage / filename, 0o600)
PY
  chown "${config_owner%:*}" "$STAGE/candidate.json"
  chmod "${config_owner##*:}" "$STAGE/candidate.json"
  if ! runuser -u "$user" -- "$CORE" check -c "$STAGE/candidate.json" >"$STAGE/check.log" 2>&1; then
    seen=$(tail -n 1 "$STAGE/check.log")
    fail "sing-box rejected the new configuration: $seen"
  fi

  # Before the restart, so the new QUIC socket is created under the larger limit. The file
  # records the values now in effect, so it can never lower one at the next boot.
  for key in net.core.rmem_max net.core.wmem_max; do
    if (( $(sysctl -n "$key") < UDP_BUFFER )); then sysctl -q -w "$key=$UDP_BUFFER"; raised=1; fi
  done
  if (( raised )); then
    printf '%s\n' '# PrivateLink: buffer limit for the Hysteria2 QUIC socket (privatelink-hy2.sh).' \
      "net.core.rmem_max = $(sysctl -n net.core.rmem_max)" "net.core.wmem_max = $(sysctl -n net.core.wmem_max)" >"$SYSCTL_CONF"
    chmod 0644 "$SYSCTL_CONF"
  fi

  BEFORE=$(listeners_of "$pid")
  cmp -s -- "$STAGE/original.json" "$CONFIG" || fail 'the configuration changed while preparing; nothing was applied'
  cp -p -- "$STAGE/original.json" "$BACKUP"
  chmod 0600 "$BACKUP"
  CREATED_BACKUP=1
  COMMITTED=1
  mv -f -- "$STAGE/candidate.json" "$CONFIG"
  systemctl restart "$SERVICE" || fail 'sing-box did not restart with the new listener'
  wait_for_listeners "$BEFORE"$'\n'"udp $PORT" || fail 'sing-box did not bring back every listener plus the new one'

  if ufw_is_active; then
    seen=$(ufw status)
    if ! grep -Eq "^$PORT/udp[[:space:]]" <<<"$seen"; then
      ufw allow "$PORT/udp" comment "$NAME" >/dev/null || fail "could not allow UDP $PORT in ufw"
      ADDED_UFW=1
    fi
  fi

  if [[ $hop != none ]]; then
    nft_path=$(command -v nft)
    cat >"$HOP_FILE" <<EOF
# PrivateLink Hysteria2 port hopping for $NAME: UDP $hop -> $PORT. Loaded by $UNIT.
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    meta nfproto ipv4 udp dport $hop counter redirect to :$PORT
  }
}
EOF
    CREATED_UNIT=1
    cat >"$UNIT_FILE" <<EOF
[Unit]
Description=PrivateLink Hysteria2 port hopping ($NAME)
After=network-pre.target nftables.service
PartOf=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft_path -f $HOP_FILE
ExecStop=$nft_path delete table inet $TABLE

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$UNIT_FILE"
    systemctl daemon-reload
    systemctl enable --now "$UNIT" >/dev/null 2>&1 || fail 'could not load the hop rule; rerun with --hop none to skip it'
    seen=$(nft list table inet "$TABLE" 2>/dev/null || true)
    [[ $seen == *"redirect to :$PORT"* ]] || fail 'the hop rule is not in place'
  fi

  install -m 0600 -o root -g root "$STAGE/metadata.json" "$META"
  CREATED_META=1
  SUCCESS=1
  say "Added $NAME: Hysteria2 on UDP $PORT$([[ $hop == none ]] || printf ', hop ports %s' "$hop")."
  say "Client link, password and certificate pin: $META (root only)."
  say "Previous configuration: $BACKUP"
  say 'Next: from the client, check that the port and a few hop ports answer, then import the link.'
}

remove() {
  need_root
  local tag='' user group port before seen
  while (( $# )); do
    case $1 in
      --tag) (( $# >= 2 )) || fail 'missing value for --tag'; tag=$2; shift 2 ;;
      *) fail "unknown option: $1" ;;
    esac
  done
  [[ -n $tag ]] || fail '--tag NAME is required'
  names_for "$tag"
  user=$(systemctl show "$SERVICE" -p User --value)
  group=$(systemctl show "$SERVICE" -p Group --value)
  port=$(python3 - "$CONFIG" "$NAME" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as handle:
    config = json.load(handle)
print(next((item.get('listen_port') for item in config.get('inbounds', []) if item.get('tag') == sys.argv[2]), ''))
PY
)
  if [[ -e $UNIT_FILE ]]; then
    systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
    rm -f -- "$UNIT_FILE"
    systemctl daemon-reload
  fi
  nft delete table inet "$TABLE" >/dev/null 2>&1 || true
  if [[ -n $port ]]; then
    systemctl is-active --quiet "$SERVICE" || fail 'sing-box service is not active'
    before=$(listeners_of "$(service_pid)" | grep -vxF -- "udp $port" || true)
    STAGE=$(mktemp -d /etc/sing-box/.privatelink-hy2.XXXXXX)
    trap 'rm -rf -- "$STAGE"' EXIT
    chown "root:$group" "$STAGE"
    chmod 0750 "$STAGE"
    cp -p -- "$CONFIG" "$STAGE/original.json"
    python3 - "$STAGE" "$NAME" <<'PY'
import json, pathlib, sys
stage, name = pathlib.Path(sys.argv[1]), sys.argv[2]
with open(stage / 'original.json', encoding='utf-8') as handle:
    config = json.load(handle)
config['inbounds'] = [item for item in config['inbounds'] if item.get('tag') != name]
with open(stage / 'candidate.json', 'x', encoding='utf-8') as handle:
    json.dump(config, handle, ensure_ascii=False, indent=2)
    handle.write('\n')
PY
    chown --reference="$CONFIG" "$STAGE/candidate.json"
    chmod --reference="$CONFIG" "$STAGE/candidate.json"
    runuser -u "$user" -- "$CORE" check -c "$STAGE/candidate.json" >/dev/null 2>&1 \
      || fail 'sing-box rejected the configuration without this listener; the configuration was left as it is'
    mv -f -- "$STAGE/candidate.json" "$CONFIG"
    if ! systemctl restart "$SERVICE" || ! wait_for_listeners "$before"; then
      cp -p -- "$STAGE/original.json" "$STAGE/rollback.json" && mv -f -- "$STAGE/rollback.json" "$CONFIG"
      systemctl restart "$SERVICE" || true
      fail 'sing-box did not come back without the listener; the configuration was put back'
    fi
    if ufw_is_active; then
      seen=$(ufw status)
      if grep -Eq "^$port/udp[[:space:]].*# $NAME\$" <<<"$seen"; then ufw --force delete allow "$port/udp" >/dev/null 2>&1 || true; fi
    fi
  fi
  rm -f -- "$DIR/cert.pem" "$DIR/key.pem" "$HOP_FILE" "$META" "$BACKUP"
  rmdir -- "$DIR" 2>/dev/null || true
  say "Removed $NAME$([[ -z $port ]] || printf ' (UDP %s)' "$port")."
}

case "${1:-status}" in
  status) status ;;
  add) shift; add "$@" ;;
  remove) shift; remove "$@" ;;
  *) echo "usage: $0 status | add --server <public IPv4> [--port 443] [--hop 20000-20999|none] [--tag NAME] | remove --tag NAME" >&2; exit 2 ;;
esac
