#!/usr/bin/env bash
# Runs the image as a company would, joins a laptop, and attacks its settings.
#   scripts/test-image.sh 1.2.3 dist/1.2.3    (after scripts/image.sh)
set -euo pipefail
v=$1; from=$(cd "$2" && pwd); i=trickdrill-server:$v; n=trickdrill-test-$$; work=$(mktemp -d); p=18099; u=http://127.0.0.1:$p
trap 'docker rm -f $n >/dev/null 2>&1 || true; docker volume rm -f $n $n-2 >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
fail() { echo "FAILED: $1"; docker logs $n 2>&1 | grep -v '^  ' | tail -5; exit 1; }
ok() { echo "ok: $1"; }
seen() { grep "$@" >/dev/null; } # reads all, so that the sender does not break
up() { for _ in $(seq 50); do curl -fsS -o /dev/null "$u/login" 2>/dev/null && return; sleep 0.2; done; fail "no answer"; }
arch=$(docker image inspect -f '{{.Architecture}}' "$i"); tar -xzf "$from/trickdrill_${v}_linux_$arch.tar.gz" -C "$work"

for a in amd64 arm64; do [ "$(docker image inspect -f '{{.Architecture}}' "$i-$a")" = $a ] || fail "the image for $a"; done
id=$(docker create "$i-arm64"); docker cp -q "$id:/usr/local/bin/trickdrill-server" "$work/arm"; docker rm -v "$id" >/dev/null
tar -xzOf "$from/trickdrill_${v}_linux_arm64.tar.gz" ./trickdrill-server | cmp - "$work/arm" || fail "the ARM program is another one"
ok "both systems, with the released program"

if docker run --rm "$i" --listen :8088 >"$work/out" 2>&1; then fail "it started without https"; fi
seen "without https" <"$work/out" || fail "it does not say why"; ok "refuses to be open without https"

docker run -d --name $n --read-only --cap-drop ALL --security-opt no-new-privileges -p 127.0.0.1:$p:8088 -v $n:/data \
  "$i" --listen :8088 --behind-proxy --url "$u" >/dev/null
up; token=$(docker logs $n 2>&1 | grep -A2 'Administrator token' | tail -1 | tr -d ' ')
docker cp -q $n:/usr/local/bin/trickdrill-server - | tar -xO | cmp - "$work/trickdrill-server" || fail "another program"
[ "$(docker top $n -eo pid,uid | tail -1 | awk '{print $2}' | tr -d ' ')" = 65532 ] || fail "it does not run as the user it should"
if docker exec $n sh -c true >/dev/null 2>&1; then fail "it has a shell"; fi
ok "runs without root, rights, shell or a writable system"

curl -fsS -c "$work/jar" --data-urlencode "token=$token" -o /dev/null "$u/login"
code=$(curl -fsS -b "$work/jar" --data-urlencode "owner=ana@example.com" "$u/laptops/new" | grep -oE "$p [a-z0-9]+" | cut -d' ' -f2)
export HOME="$work/home" XDG_STATE_HOME="$work/home/state"; mkdir -p "$HOME"
"$work/trickdrill" plant --owner ana@example.com >/dev/null; "$work/trickdrill" join "$u" "$code" >/dev/null || fail "join"
page() { curl -fsS -b "$work/jar" "$u/" | seen ana@example.com; }
page || fail "the laptop is not on the page"; ok "a laptop joins"

docker rm -f $n >/dev/null
docker run -d --name $n -p 127.0.0.1:$p:8088 -v $n:/data "$i" --listen :8088 --behind-proxy --url "$u" >/dev/null; up
if docker logs $n 2>&1 | seen 'Administrator token'; then fail "a new token: the data was lost"; fi
curl -fsS -c "$work/jar" --data-urlencode "token=$token" -o /dev/null "$u/login"; page || fail "the laptop is gone"
ok "a new container keeps the data"

docker exec $n trickdrill-server --data /data --check-history >/dev/null || fail "check of the history"
docker exec $n trickdrill-server --data /data --backup /tmp/backup >/dev/null || fail "backup"
docker cp -q $n:/tmp/backup "$work/backup"; chmod 644 "$work/backup"; chmod 755 "$work"
docker run --rm -v $n-2:/data -v "$work/backup:/backup:ro" "$i" --data /data/new --restore /backup >/dev/null || fail "restore"
docker run --rm -v $n-2:/data "$i" --data /data/new --check-history >/dev/null || fail "the restored history"
ok "backup, restore and check"

s=$(date +%s); docker stop -t 9 $n >/dev/null; [ $(($(date +%s) - s)) -lt 8 ] && [ "$(docker inspect -f '{{.State.ExitCode}}' $n)" = 0 ] || fail "it does not end by itself"
ok "ends when asked"; echo "All good."
