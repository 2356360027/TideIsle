#!/usr/bin/env bash
# Executed only after the GUI's explicit deployment confirmation.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY
base=/etc/tideisle-docker
name=tideisle-hy2
image=tideisle-local:1.14.0
test "$(id -u)" = 0
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) exit 1;; esac
test -d /run/systemd/system
case "$(uname -m)" in
x86_64) arch=amd64; digest=2375de6999f4f56ab46b4fc5ddf26a6aba1d3e61a0f4e7ddec2f4690457d5f63 ;;
arm64|aarch64) arch=arm64; digest=04d9b40bc98dc55b6f509ce3292145c65478f65866bea64826ebb2f382385088 ;;
*) exit 1;; esac
if [[ -e $base || -L $base ]];then
  test ! -L "$base" && test "$(stat -c %u:%a "$base")" = 0:700 || exit 1
  test -f "$base/node" && test ! -L "$base/node" && test "$(stat -c %u:%a "$base/node")" = 0:600 || exit 1
  test "$(docker inspect -f '{{.State.Running}}' "$name")" = true
  if [[ $1 == read ]];then cat "$base/node";else echo existing;fi
  exit 0
fi
test "$1" != read
for p in /root/privatelink-vless.json /etc/sing-box /root/privatelink-hy2-init.json;do test ! -e "$p";done
! command -v sing-box >/dev/null || exit 1
command -v ss >/dev/null
busy=$(ss -H -lun 'sport = :24443')
test -z "$busy"
if command -v docker >/dev/null;then
  containers=$(docker ps -aq)
  test -z "$containers"
  test -z "$(docker images -q "$image")"
elif [[ -e /var/lib/docker || -e /etc/docker || -e /var/lib/containerd ]];then exit 1;fi
if [[ $1 == check ]];then echo fresh;exit;fi
test "$1" = deploy
exec 9>/run/tideisle-docker.lock
flock -n 9
test ! -e "$base"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
deps=(ca-certificates curl openssl tar)
if ! command -v docker >/dev/null;then deps+=(docker.io);fi
apt-get update -q >&2
apt-get -y --no-remove --no-upgrade --no-install-recommends install "${deps[@]}" >&2
systemctl enable --now docker >&2
test -z "$(docker ps -aq)"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
asset=sing-box-1.14.0-linux-$arch
curl -fsSL --proto '=https' --proto-redir '=https' --max-time 180 "https://github.com/SagerNet/sing-box/releases/download/v1.14.0/$asset.tar.gz" -o "$stage/core.tgz"
printf '%s  %s\n' "$digest" "$stage/core.tgz" | sha256sum -c - >&2
tar -xzf "$stage/core.tgz" -C "$stage" "$asset/sing-box"
tar -C "$stage/$asset" -cf - sing-box | docker import - "$image" >&2
mkdir "$stage/config"
cd "$stage/config"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout key.pem -out cert.pem -days 825 -subj /CN=tide.internal -addext 'subjectAltName=DNS:tide.internal' 2>/dev/null
pin=$(openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
pass=$(openssl rand -hex 32)
cat >server.json <<CONFIG
{"log":{"disabled":true},"inbounds":[{"type":"hysteria2","listen":"0.0.0.0","listen_port":24443,"users":[{"password":"$pass"}],"tls":{"enabled":true,"certificate_path":"/conf/cert.pem","key_path":"/conf/key.pem"}}],"outbounds":[{"type":"direct"}],"route":{"rules":[{"ip_is_private":true,"action":"reject"}]}}
CONFIG
chmod 600 server.json key.pem cert.pem
docker run --rm --network none --cap-drop ALL --read-only -v "$PWD:/conf:ro" "$image" /sing-box check -c /conf/server.json >&2
mkdir -m700 "$base"
mkdir -m700 "$base/config"
install -m600 server.json key.pem cert.pem "$base/config/"
printf '%s\n%s\n' "$pass" "$pin" >"$base/node"
docker run -d --name "$name" --network host --restart unless-stopped --cap-drop ALL --security-opt no-new-privileges --read-only --pids-limit 256 -v "$base/config:/conf:ro" "$image" /sing-box run -c /conf/server.json >&2
sleep 2
test "$(docker inspect -f '{{.State.Running}}' "$name")" = true
ss -H -lun 'sport = :24443' | grep -q .
