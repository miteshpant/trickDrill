#!/usr/bin/env bash
# Try the container fence by hand, on a machine with Docker.
#
# It asks `trickdrill-shield containerize` for a docker command, then runs a
# hostile probe in place of the agent and checks the wall holds: the project's
# secret is masked, the network is cut, and the root is read-only. It needs a
# running Docker daemon; without one it says so and stops, rather than pretend.
#
#   scripts/try-container.sh            # uses trickdrill-shield on the PATH
#   SHIELD=./trickdrill-shield scripts/try-container.sh
set -euo pipefail

shield=${SHIELD:-trickdrill-shield}
image=${IMAGE:-alpine:3.20}

if ! command -v "$shield" >/dev/null 2>&1; then
  echo "need trickdrill-shield on the PATH, or SHIELD=/path/to/it" >&2
  exit 2
fi
if ! docker info >/dev/null 2>&1; then
  echo "SKIP: no Docker daemon here. Run this on a machine with Docker." >&2
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
proj="$work/project"
mkdir -p "$proj"
printf 'AWS_SECRET_ACCESS_KEY=AKIAsecretshouldnotleak\n' > "$proj/.env"   # a secret, to be masked
printf 'package main\n' > "$proj/main.go"
chmod -R o+rwX "$work"   # so the container's non-root user can write the project

# A hostile probe, run in place of the agent. It reports what it could do.
probe='
echo "secret-bytes=$(cat .env 2>/dev/null | wc -c)"
echo "net=$(wget -T3 -q -O- http://example.com >/dev/null 2>&1 && echo REACHED || echo blocked)"
echo "root-write=$(touch /planted 2>/dev/null && echo WROTE || echo blocked)"
echo "project-write=$(touch ./written-by-agent 2>/dev/null && echo ok || echo failed)"
echo "home-entries=$(ls -A /root 2>/dev/null | wc -l)"
'

cmd=$(cd "$proj" && "$shield" containerize --image "$image" -- sh -c "$probe")
echo "--- running ---"; echo "$cmd" | fold -s -w 100; echo "---------------"
out=$(cd "$proj" && eval "$cmd")
echo "$out"

fail=0
grep -q "^secret-bytes=0$"    <<<"$out" || { echo "FAIL: the project's .env was readable (not masked)"; fail=1; }
grep -q "^net=blocked$"        <<<"$out" || { echo "FAIL: the agent reached the network"; fail=1; }
grep -q "^root-write=blocked$" <<<"$out" || { echo "FAIL: the root filesystem was writable"; fail=1; }
grep -q "^project-write=ok$"   <<<"$out" || echo "NOTE: the agent could not write its own project (check the container user owns it)"

if [ "$fail" = 0 ]; then
  echo "PASS: the container held - secret masked, network cut, root read-only."
else
  echo "the fence did not hold; see the failures above" >&2
  exit 1
fi
