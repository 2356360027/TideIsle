#!/usr/bin/env bash
# PrivateLink VPS TCP tuning for high-RTT, lossy cross-border paths (~150-220 ms).
# Run as root ON THE VPS. Copy it there first, e.g. from the project root:
#   scp scripts/server/privatelink-net.sh root@<VPS>:/root/
#
#   bash privatelink-net.sh diagnose        read-only: TCP settings, qdisc, sing-box inbound transports
#   bash privatelink-net.sh sample [secs]   read-only: TCP_INFO of busy :443/:8443 connections every 2 s
#   bash privatelink-net.sh apply           BBR + fq and mux-friendly TCP settings, auto-rollback in 15 min
#   bash privatelink-net.sh confirm         keep the applied settings (cancels the auto-rollback)
#   bash privatelink-net.sh rollback        restore the values saved by apply
#
# Rationale: on lossy long-RTT links, CUBIC congestion windows collapse under peak packet
# loss while BBR + fq pacing avoids treating random loss as congestion collapse. BBR cannot
# reduce physical propagation RTT, but prevents single-stream stalls.
#
#   default_qdisc=fq               pacing queue recommended for BBR
#   tcp_congestion_control=bbr     no cwnd collapse on random loss
#   tcp_slow_start_after_idle=0    warm mux connections keep their window between page loads
#   tcp_notsent_lowat=16384        small replies are not queued behind megabytes of download
#                                  already copied into a shared mux connection's send buffer
#   tcp_no_metrics_save=1          one collapsed connection no longer lowers ssthresh for the next
#   tcp_mtu_probing=1              recover from PMTU black holes instead of stalling
set -euo pipefail

STATE_DIR=/root/privatelink-net-state
CONF=/etc/sysctl.d/90-privatelink-net.conf
MODLOAD=/etc/modules-load.d/privatelink-bbr.conf
UNIT=privatelink-net-rollback
KEYS=(
  net.core.default_qdisc
  net.ipv4.tcp_congestion_control
  net.ipv4.tcp_slow_start_after_idle
  net.ipv4.tcp_notsent_lowat
  net.ipv4.tcp_no_metrics_save
  net.ipv4.tcp_mtu_probing
)
declare -A TARGET=(
  [net.core.default_qdisc]=fq
  [net.ipv4.tcp_congestion_control]=bbr
  [net.ipv4.tcp_slow_start_after_idle]=0
  [net.ipv4.tcp_notsent_lowat]=16384
  [net.ipv4.tcp_no_metrics_save]=1
  [net.ipv4.tcp_mtu_probing]=1
)

need_root() {
  if [[ $(id -u) -ne 0 ]]; then echo "run as root" >&2; exit 1; fi
}

default_if() {
  ip -4 route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}'
}

root_qdisc() {
  tc qdisc show dev "$1" | awk '/ root / { print $2; exit }'
}

singbox_configs() {
  local line
  line=$(systemctl cat sing-box 2>/dev/null | grep -E '^ExecStart=' | tail -n 1 || true)
  if [[ $line =~ -c[[:space:]]+([^[:space:]]+) ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ $line =~ -C[[:space:]]+([^[:space:]]+) ]]; then
    ls -1 "${BASH_REMATCH[1]}"/*.json 2>/dev/null || true
  else
    echo /etc/sing-box/config.json
  fi
}

print_settings() {
  local k
  for k in "${KEYS[@]}"; do
    printf '  %-38s %-10s (target %s)\n' "$k" "$(sysctl -n "$k")" "${TARGET[$k]}"
  done
}

diagnose() {
  need_root
  local dev f
  dev=$(default_if)
  echo "== kernel $(uname -r); available CC: $(sysctl -n net.ipv4.tcp_available_congestion_control)"
  print_settings
  echo "== $dev root qdisc: $(root_qdisc "$dev")"
  tc -s qdisc show dev "$dev" | sed -n '1,3p'
  echo "== cached tcp_metrics entries: $(ip tcp_metrics show 2>/dev/null | wc -l)"
  if [[ -f $STATE_DIR/sysctl.before ]]; then echo "== applied by this script; saved values in $STATE_DIR"; fi
  if systemctl is-active --quiet "$UNIT.timer"; then echo "== auto-rollback armed: $(systemctl show -p NextElapseUSecRealtime --value "$UNIT.timer")"; fi
  echo "== sing-box $(sing-box version 2>/dev/null | head -n 1 || echo 'not in PATH')"
  echo "== inbound transport fields (credentials omitted)"
  while read -r f; do
    [[ -f $f ]] || continue
    python3 - "$f" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path) as handle:
        cfg = json.load(handle)
except Exception as error:
    print(f"  {path}: unreadable ({type(error).__name__})")
    sys.exit(0)
for inbound in cfg.get("inbounds", []):
    users = inbound.get("users") or []
    flows = sorted({user.get("flow", "") for user in users})
    mux = inbound.get("multiplex") or {}
    brutal = bool((mux.get("brutal") or {}).get("enabled"))
    print(f"  {inbound.get('type')} port={inbound.get('listen_port')} flows={flows} "
          f"multiplex(enabled={mux.get('enabled')}, padding={mux.get('padding')}, brutal={brutal}) "
          f"tcp_fast_open={inbound.get('tcp_fast_open')}")
dns = cfg.get("dns") or {}
print(f"  dns.strategy={dns.get('strategy')}")
for outbound in cfg.get("outbounds", []):
    print(f"  outbound {outbound.get('type')}[{outbound.get('tag')}] "
          f"domain_strategy={outbound.get('domain_strategy')} domain_resolver={outbound.get('domain_resolver')}")
PY
  done < <(singbox_configs)
}

sample() {
  local secs=${1:-30}
  local end=$((SECONDS + secs))
  echo "Established TCP on :443/:8443 with >64 KiB acknowledged, every 2 s for ${secs}s (peer addresses omitted)."
  while ((SECONDS < end)); do
    echo "-- $(date -u +%H:%M:%S) UTC"
    ss -tinH state established '( sport = :443 or sport = :8443 )' | awk '
      $1 ~ /^[0-9]+$/ && $3 ~ /:[0-9]+$/ { n = split($3, local, ":"); port = local[n]; next }
      {
        cc = "?"; cwnd = "-"; ssthresh = "-"; rtt = "-"; retrans = "0"; lost = "0"; rate = "-"; acked = 0
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^(cubic|reno|bbr[0-9]*)$/) cc = $i
          else if ($i ~ /^cwnd:/) cwnd = substr($i, 6)
          else if ($i ~ /^ssthresh:/) ssthresh = substr($i, 10)
          else if ($i ~ /^rtt:/) rtt = substr($i, 5)
          else if ($i ~ /^bytes_retrans:/) retrans = substr($i, 15)
          else if ($i ~ /^lost:/) lost = substr($i, 6)
          else if ($i == "delivery_rate") rate = $(i + 1)
          else if ($i ~ /^bytes_acked:/) acked = substr($i, 13) + 0
        }
        if (acked > 65536)
          printf "  :%-5s %-5s cwnd=%-5s ssthresh=%-5s rtt=%-15s lost=%-4s bytes_retrans=%-10s delivery=%-12s acked=%d\n",
            port, cc, cwnd, ssthresh, rtt, lost, retrans, rate, acked
      }'
    sleep 2
  done
}

apply() {
  need_root
  if systemctl is-active --quiet "$UNIT.timer"; then echo "auto-rollback already armed; run confirm or rollback first" >&2; exit 1; fi
  if [[ -f $STATE_DIR/sysctl.before ]]; then echo "already applied; run rollback first" >&2; exit 1; fi
  modprobe tcp_bbr
  if ! grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then echo "kernel has no BBR" >&2; exit 1; fi
  local dev qdisc k
  dev=$(default_if)
  qdisc=$(root_qdisc "$dev")
  install -d -m 700 "$STATE_DIR"
  for k in "${KEYS[@]}"; do printf '%s=%s\n' "$k" "$(sysctl -n "$k")"; done > "$STATE_DIR/sysctl.before"
  printf '%s %s\n' "$dev" "$qdisc" > "$STATE_DIR/qdisc.before"
  if [[ -e $CONF ]]; then cp -p "$CONF" "$STATE_DIR/conf.before"; fi
  cp -p "$(readlink -f "$0")" "$STATE_DIR/privatelink-net.sh"
  {
    echo "# PrivateLink lossy long-RTT tuning. Undo: bash $STATE_DIR/privatelink-net.sh rollback"
    for k in "${KEYS[@]}"; do echo "$k = ${TARGET[$k]}"; done
  } > "$CONF"
  echo tcp_bbr > "$MODLOAD"
  sysctl -q -p "$CONF"
  tc qdisc replace dev "$dev" root fq
  ip tcp_metrics flush all 2>/dev/null || true
  systemd-run --quiet --unit="$UNIT" --on-active=15min /bin/bash "$STATE_DIR/privatelink-net.sh" rollback
  print_settings
  echo "Applied for NEW connections; existing connections keep their old algorithm."
  echo "Reconnect PrivateLink, repeat the download test, then run: bash $0 confirm   (or: rollback)"
  echo "Without confirm, everything is restored automatically in 15 minutes."
}

confirm() {
  need_root
  systemctl stop "$UNIT.timer" 2>/dev/null || true
  if [[ -f $STATE_DIR/sysctl.before ]]; then
    echo "Kept. Previous values stay in $STATE_DIR for a later: bash $STATE_DIR/privatelink-net.sh rollback"
  else
    echo "Nothing applied by this script."
  fi
}

rollback() {
  need_root
  systemctl stop "$UNIT.timer" 2>/dev/null || true
  if [[ ! -f $STATE_DIR/sysctl.before ]]; then echo "Nothing to roll back."; return; fi
  local k value dev qdisc
  while IFS='=' read -r k value; do sysctl -q -w "$k=$value"; done < "$STATE_DIR/sysctl.before"
  read -r dev qdisc < "$STATE_DIR/qdisc.before"
  if [[ -n $qdisc ]]; then tc qdisc replace dev "$dev" root "$qdisc"; fi
  rm -f "$CONF" "$MODLOAD"
  if [[ -f $STATE_DIR/conf.before ]]; then cp -p "$STATE_DIR/conf.before" "$CONF"; fi
  rm -f "$STATE_DIR/sysctl.before" "$STATE_DIR/qdisc.before" "$STATE_DIR/conf.before"
  echo "Restored previous TCP settings for new connections."
}

case "${1:-diagnose}" in
  diagnose) diagnose ;;
  sample) sample "${2:-30}" ;;
  apply) apply ;;
  confirm) confirm ;;
  rollback) rollback ;;
  *) echo "usage: $0 diagnose | sample [secs] | apply | confirm | rollback" >&2; exit 2 ;;
esac
