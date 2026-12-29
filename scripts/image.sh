#!/usr/bin/env bash
# Makes the image of trickdrill-server from the files of a release, after checking them.
#   scripts/image.sh 1.2.3 dist/1.2.3               for this computer only: trickdrill-server:1.2.3
#   scripts/image.sh 1.2.3 dist/1.2.3 --push NAME   for x86-64 and ARM, sent to NAME:1.2.3; LATEST=1 also to NAME:latest
# With --push the last line is the image's digest.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
v=${1:-}; [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ -f "${2:-}/SHA256SUMS" ] || { echo "usage: scripts/image.sh 1.2.3 FOLDER [--push NAME]" >&2; exit 1; }
from=$(cd "$2" && pwd); c=$(mktemp -d); trap 'rm -rf "$c"' EXIT
mkdir "$c/data" "$c/doc"
for a in amd64 arm64; do
  f=trickdrill_${v}_linux_$a.tar.gz
  (cd "$from" && grep " $f\$" SHA256SUMS | sha256sum --check --strict --quiet) || { echo "$f is not the file that SHA256SUMS lists" >&2; exit 1; }
  mkdir "$c/$a" "$c/all-$a"; tar -xzf "$from/$f" -C "$c/all-$a"
  mv "$c/all-$a/trickdrill-server" "$c/$a/"
done
cp "$c"/all-amd64/LICENSE* "$c/all-amd64/LICENSING.md" "$c/doc/"
u=https://github.com/miteshpant/trickDrill
labels=(source="$u" url="$u" version="$v" revision="$(git -C "$here" rev-parse HEAD)" licenses=FSL-1.1-ALv2 title="TrickDrill server"
  description="One page for a company: which AI agent on its laptops would take a key. It only receives and never commands a laptop.")
args=(--file "$here/packaging/Dockerfile" --provenance=false); for l in "${labels[@]}"; do args+=(--label "org.opencontainers.image.$l"); done
if [ "${3:-}" = --push ]; then
  name=${4:?the name of the image}; args+=(--platform linux/amd64,linux/arm64 --push --tag "$name:$v")
  # The labels of an image for two systems are read from its index.
  for l in "${labels[@]}"; do args+=(--annotation "index:org.opencontainers.image.$l"); done
  [ "${LATEST:-}" != 1 ] || args+=(--tag "$name:latest")
  docker buildx build "${args[@]}" --metadata-file "$c/meta.json" "$c" >&2
  python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$c/meta.json"
else
  docker buildx build "${args[@]}" --platform linux/arm64 --load --tag "trickdrill-server:$v-arm64" "$c"
  docker buildx build "${args[@]}" --platform linux/amd64 --load --tag "trickdrill-server:$v-amd64" "$c"
  docker tag "trickdrill-server:$v-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" "trickdrill-server:$v"
fi
