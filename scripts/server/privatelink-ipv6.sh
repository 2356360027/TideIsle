#!/usr/bin/env bash
# PrivateLink VPS IPv6 & sing-box dual-stack enablement.
# Run as root ON THE VPS:
#   bash privatelink-ipv6.sh status
#   bash privatelink-ipv6.sh enable [--address <IPv6/prefix> --gateway <IPv6-gateway>]
#   bash privatelink-ipv6.sh rollback
set -Eeuo pipefail
export LC_ALL=C
umask 077

CORE=/usr/local/bin/sing-box
CONFIG=/etc/sing-box/config.json
SERVICE=sing-box.service
STATE_DIR=/root/privatelink-ipv6-state
SYSCTL_CONF=/etc/sysctl.d/90-privatelink-ipv6.conf
NETPLAN_CONF=/etc/netplan/60-privatelink-ipv6.yaml
ROLLBACK_UNIT=privatelink-ipv6-net-rollback

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_root() { [[ $(id -u) == 0 ]] || fail 'run as root on the VPS'; }

default_if() {
  ip -4 route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}'
}

service_pid() { systemctl show "$SERVICE" -p MainPID --value; }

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

probe_ipv6_exit() {
  local url seen ok=0 first=''
  for url in https://api6.ipify.org https://ipv6.icanhazip.com https://v6.ident.me; do
    seen=$(curl --noproxy '*' -6fsS --connect-timeout 4 --max-time 7 "$url" 2>/dev/null | tr -d '[:space:]' || true)
    if [[ -n $seen ]] && python3 -c "import ipaddress,sys; ip=ipaddress.IPv6Address(sys.argv[1]); raise SystemExit(0 if ip.is_global else 1)" "$seen" 2>/dev/null; then
      [[ -n $first ]] || first=$seen
      ok=$((ok + 1))
    fi
  done
  if (( ok >= 2 )); then
    printf '%s\n' "$first"
    return 0
  fi
  return 1
}

status() {
  need_root
  local dev ipv6_exit=''
  dev=$(default_if)
  say "== default IPv4 interface: ${dev:-none}"
  say '== global addresses'
  ip -o addr show scope global | awk '{ print "  " $2, $3, $4 }'
  say '== IPv6 routes'
  ip -6 route show | sed 's/^/  /'
  say '== IPv6 sysctl'
  for k in net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6 \
           "net.ipv6.conf.${dev}.disable_ipv6" "net.ipv6.conf.${dev}.accept_ra"; do
    printf '  %-42s %s\n' "$k" "$(sysctl -n "$k" 2>/dev/null || echo n/a)"
  done
  say '== netplan files'
  for f in /etc/netplan/*.yaml /etc/netplan/*.yml; do
    [[ -f $f ]] || continue
    say "  --- $f ---"
    sed 's/^/    /' "$f"
  done
  if ipv6_exit=$(probe_ipv6_exit); then
    say "== outbound IPv6 connectivity: OK ($ipv6_exit)"
  else
    say '== outbound IPv6 connectivity: UNREACHABLE'
  fi
  say '== sing-box resolver summary (credentials omitted)'
  if [[ -f $CONFIG ]]; then
    python3 - "$CONFIG" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding='utf-8'))
print('  dns:', json.dumps(cfg.get('dns'), ensure_ascii=False))
print('  route.default_domain_resolver:', json.dumps((cfg.get('route') or {}).get('default_domain_resolver'), ensure_ascii=False))
PY
  fi
}

enable_ipv6() {
  need_root
  local address='' gateway='' dev ipv6_exit='' user before stage
  while (( $# )); do
    case $1 in
      --address) (( $# >= 2 )) || fail 'missing value for --address'; address=$2; shift 2 ;;
      --gateway) (( $# >= 2 )) || fail 'missing value for --gateway'; gateway=$2; shift 2 ;;
      *) fail "unknown option: $1" ;;
    esac
  done
  if [[ -n $address || -n $gateway ]]; then
    [[ -n $address && -n $gateway ]] || fail 'specify both --address <IPv6/prefix> and --gateway <IPv6-gateway>'
    python3 - "$address" "$gateway" <<'PY' || fail 'invalid IPv6 --address or --gateway'
import ipaddress, sys
iface = ipaddress.IPv6Interface(sys.argv[1])
gw = ipaddress.IPv6Address(sys.argv[2])
if not iface.ip.is_global:
    raise SystemExit('address must be global unicast IPv6')
if not (gw.is_global or gw.is_link_local):
    raise SystemExit('gateway must be global or link-local IPv6')
PY
  fi

  dev=$(default_if)
  [[ -n $dev ]] || fail 'could not detect default network interface'
  [[ -x $CORE && -f $CONFIG && ! -L $CONFIG ]] || fail "expected sing-box installation ($CORE, $CONFIG)"
  systemctl is-active --quiet "$SERVICE" || fail 'sing-box service is not active'

  install -d -m 0700 "$STATE_DIR"
  if [[ ! -f $STATE_DIR/sysctl.before ]]; then
    for k in net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6 \
             "net.ipv6.conf.${dev}.disable_ipv6" "net.ipv6.conf.${dev}.accept_ra"; do
      printf '%s=%s\n' "$k" "$(sysctl -n "$k")"
    done >"$STATE_DIR/sysctl.before"
  fi
  cp -p "$(readlink -f "$0")" "$STATE_DIR/privatelink-ipv6.sh"

  cat >"$SYSCTL_CONF" <<EOF
# PrivateLink IPv6 enablement on $dev
net.ipv6.conf.all.disable_ipv6 = 0
net.ipv6.conf.default.disable_ipv6 = 0
net.ipv6.conf.${dev}.disable_ipv6 = 0
net.ipv6.conf.${dev}.accept_ra = 2
EOF
  chmod 0644 "$SYSCTL_CONF"
  sysctl -q -p "$SYSCTL_CONF"

  if [[ -z $address ]]; then
    local discovered
    discovered=$(python3 - <<'PY' 2>/dev/null || true
import glob, ipaddress, re
addr_found = None
gw_found = None
for pattern in ("/etc/netplan/*.yaml", "/etc/netplan/*.yml", "/var/lib/cloud/seed/*/*network*"):
    for path in sorted(glob.glob(pattern)):
        if path.endswith("60-privatelink-ipv6.yaml"):
            continue
        text = open(path, encoding="utf-8", errors="ignore").read()
        for token in re.findall(r"[0-9a-fA-F:]+/[0-9]{1,3}", text):
            try:
                iface = ipaddress.IPv6Interface(token)
                if iface.ip.is_global and not addr_found:
                    addr_found = str(iface)
            except ValueError:
                pass
        for m in re.finditer(r"(?:gateway6|via)\s*:\s*['\"]?([0-9a-fA-F:]{3,})['\"]?", text):
            try:
                gw = ipaddress.IPv6Address(m.group(1))
                if (gw.is_global or gw.is_link_local) and not gw_found:
                    gw_found = str(gw)
            except ValueError:
                pass
if addr_found and gw_found:
    print(f"{addr_found} {gw_found}")
PY
    )
    if [[ -n $discovered ]]; then
      address=${discovered%% *}
      gateway=${discovered#* }
      say "Auto-detected panel/cloud-init IPv6: address=$address gateway=$gateway"
    fi
  fi

  if [[ -n $address ]]; then
    systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true
    systemd-run --quiet --unit="$ROLLBACK_UNIT" --on-active=60s /bin/bash "$STATE_DIR/privatelink-ipv6.sh" rollback
    python3 - "$NETPLAN_CONF" "$dev" "$address" "$gateway" <<'PY'
import ipaddress, pathlib, sys
path, dev, addr, gw = sys.argv[1:]
gw_ip = ipaddress.IPv6Address(gw)
lines = [
    "# PrivateLink static IPv6 configuration",
    "network:",
    "  version: 2",
    "  ethernets:",
    f"    {dev}:",
    "      accept-ra: true",
    "      addresses:",
    f"        - \"{addr}\"",
    "      routes:",
    "        - to: \"::/0\"",
    f"          via: \"{gw}\"",
]
if not gw_ip.is_link_local:
    lines.append("          on-link: true")
p = pathlib.Path(path)
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
p.chmod(0o600)
PY
    netplan apply
    sleep 2
    systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true
  else
    networkctl reconfigure "$dev" >/dev/null 2>&1 || true
    sleep 2
    if ! probe_ipv6_exit >/dev/null 2>&1; then
      systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true
      systemd-run --quiet --unit="$ROLLBACK_UNIT" --on-active=60s /bin/bash "$STATE_DIR/privatelink-ipv6.sh" rollback
      cat >"$NETPLAN_CONF" <<EOF
# PrivateLink SLAAC/DHCPv6 probe
network:
  version: 2
  ethernets:
    ${dev}:
      accept-ra: true
      dhcp6: true
EOF
      chmod 0600 "$NETPLAN_CONF"
      netplan apply
      sleep 4
      systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true
    fi
  fi

  if ! ipv6_exit=$(probe_ipv6_exit); then
    if [[ -f $NETPLAN_CONF ]]; then
      rm -f -- "$NETPLAN_CONF"
      netplan apply || true
    fi
    fail 'OS IPv6 outbound is still unreachable. Pass --address <IPv6/prefix> --gateway <IPv6-gateway> from your VPS control panel.'
  fi
  say "OS IPv6 outbound verified: $ipv6_exit"

  user=$(systemctl show "$SERVICE" -p User --value)
  before=$(listeners_of "$(service_pid)")
  if [[ ! -f $STATE_DIR/config.json.before ]]; then
    cp -p -- "$CONFIG" "$STATE_DIR/config.json.before"
    chmod 0600 "$STATE_DIR/config.json.before"
  fi
  stage=$(mktemp -d /etc/sing-box/.privatelink-ipv6.XXXXXX)
  trap 'rm -rf -- "$stage"' EXIT
  cp -p -- "$CONFIG" "$stage/candidate.json"
  python3 - "$stage/candidate.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
cfg = json.loads(p.read_text(encoding='utf-8'))
route = cfg.setdefault('route', {})
resolver = route.get('default_domain_resolver')
if isinstance(resolver, dict):
    resolver['strategy'] = 'prefer_ipv4'
elif isinstance(resolver, str):
    route['default_domain_resolver'] = {'server': resolver, 'strategy': 'prefer_ipv4'}
else:
    route['default_domain_resolver'] = {'server': 'system-dns', 'strategy': 'prefer_ipv4'}
dns = cfg.get('dns')
if isinstance(dns, dict) and dns.get('strategy') == 'ipv4_only':
    dns['strategy'] = 'prefer_ipv4'
p.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
PY
  chown --reference="$CONFIG" "$stage/candidate.json"
  chmod --reference="$CONFIG" "$stage/candidate.json"
  runuser -u "$user" -- "$CORE" check -c "$stage/candidate.json" >/dev/null 2>&1 \
    || fail 'sing-box rejected dual-stack candidate configuration; active config unchanged'
  mv -f -- "$stage/candidate.json" "$CONFIG"
  if ! systemctl restart "$SERVICE" || ! wait_for_listeners "$before"; then
    cp -p -- "$STATE_DIR/config.json.before" "$stage/rollback.json"
    chown --reference="$CONFIG" "$stage/rollback.json"
    chmod --reference="$CONFIG" "$stage/rollback.json"
    mv -f -- "$stage/rollback.json" "$CONFIG"
    systemctl restart "$SERVICE" || true
    fail 'sing-box failed to restart with dual-stack config; rolled back to previous config'
  fi
  say "sing-box dual-stack resolver enabled (prefer_ipv4); all listeners verified. Exit IPv6: $ipv6_exit"
}

rollback() {
  need_root
  systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true
  if [[ -f $NETPLAN_CONF ]]; then
    rm -f -- "$NETPLAN_CONF"
    netplan apply || true
  fi
  if [[ -f $STATE_DIR/sysctl.before ]]; then
    while IFS='=' read -r k v; do
      [[ -n $k ]] && sysctl -q -w "$k=$v" || true
    done <"$STATE_DIR/sysctl.before"
  fi
  rm -f -- "$SYSCTL_CONF"
  if [[ -f $STATE_DIR/config.json.before ]]; then
    local before
    before=$(listeners_of "$(service_pid)" 2>/dev/null || true)
    cp -p -- "$STATE_DIR/config.json.before" "$CONFIG.rollback"
    chown --reference="$CONFIG" "$CONFIG.rollback"
    chmod --reference="$CONFIG" "$CONFIG.rollback"
    mv -f -- "$CONFIG.rollback" "$CONFIG"
    systemctl restart "$SERVICE"
    [[ -z $before ]] || wait_for_listeners "$before" || true
    rm -f -- "$STATE_DIR/config.json.before"
  fi
  rm -f -- "$STATE_DIR/sysctl.before"
  say 'Rolled back VPS IPv6 and sing-box resolver settings.'
}

case "${1:-status}" in
  status) status ;;
  enable) shift; enable_ipv6 "$@" ;;
  rollback) rollback ;;
  *) echo "usage: $0 status | enable [--address <IPv6/prefix> --gateway <IPv6-gateway>] | rollback" >&2; exit 2 ;;
esac
