#!/usr/bin/env bash
# Try filtered egress by hand, on a machine with Docker.
#
# It allows one host, asks `trickdrill-shield containerize --allow-egress` for a
# compose file, brings it up, and checks from inside the agent that the wall
# holds: no direct route out, the allowed host permitted through the proxy, a
# forbidden one refused. It needs a running Docker daemon with the compose
# plugin; without one it says so and stops, rather than pretend.
#
#   SHIELD=./trickdrill-shield scripts/try-egress.sh
#
# The shield binary is run inside the proxy container, so it must be a static
# build (the released binary is) or the image (IMAGE=, default alpine) must
# match its libc.
set -euo pipefail

shield=${SHIELD:-trickdrill-shield}
image=${IMAGE:-alpine:3.20}

command -v "$shield" >/dev/null 2>&1 || { echo "need trickdrill-shield on the PATH, or SHIELD=/path/to/it" >&2; exit 2; }
if ! docker compose version >/dev/null 2>&1; then
  echo "SKIP: no Docker with the compose plugin here. Run this where Docker runs." >&2
  exit 0
fi
shield=$(command -v "$shield"); [ "${shield#/}" = "$shield" ] && shield="$PWD/$shield"

work=$(mktemp -d); trap 'docker compose -f "$work/fence.yml" down --remove-orphans >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
export HOME="$work/home"; mkdir -p "$HOME" "$work/project"
printf 'AWS_SECRET_ACCESS_KEY=AKIAsecretshouldnotleak\n' > "$work/project/.env"
printf 'package main\n' > "$work/project/main.go"

"$shield" allow example.com >/dev/null      # one host allowed, to show allow vs deny
(cd "$work/project" && SHIELD="$shield" "$shield" containerize --allow-egress --image "$image" -- sh -c 'sleep 1') > "$work/fence.yml" 2>/dev/null

probe='
sleep 1
echo "direct=$(env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy wget -T3 -q -O- http://93.184.216.34/ >/dev/null 2>&1 && echo REACHED || echo blocked)"
auth=$(printf "%s" "$HTTPS_PROXY" | sed -E "s#^https?://([^@]+)@.*#\1#"); b64=$(printf "%s" "$auth" | base64 | tr -d "\n")
hit(){ printf "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: Basic %s\r\n\r\n" "$1" "$1" "$b64" | timeout 6 nc egress 8080 2>/dev/null | head -1 | tr -d "\r"; }
echo "allowed=$(hit example.com)"
echo "forbidden=$(hit forbidden.invalid)"
'
out=$(cd "$work" && docker compose -f fence.yml run --rm agent sh -c "$probe" 2>/dev/null | grep -E "^(direct|allowed|forbidden)=")
echo "$out"

fail=0
grep -q "^direct=blocked$"            <<<"$out" || { echo "FAIL: the agent reached the network directly, bypassing the proxy"; fail=1; }
grep -q "^forbidden=.*403"            <<<"$out" || { echo "FAIL: a forbidden host was not refused"; fail=1; }
if grep -q "^allowed=.*403" <<<"$out"; then echo "FAIL: the allowed host was refused"; fail=1; fi
grep -qE "^allowed=.*(200|502)"       <<<"$out" || echo "NOTE: allowed host gave an unexpected line (200 or 502 expected)"

if [ "$fail" = 0 ]; then
  echo "PASS: filtered egress held - no bypass, allowed host permitted, forbidden refused."
else
  echo "the egress fence did not hold; see the failures above" >&2; exit 1
fi
