#!/usr/bin/env bash
# Does Homebrew still hand out what the release holds? Compares the formulas in a
# copy of the tap with a downloaded release, and the files with their checksums.
#   scripts/check-tap.sh RELEASE_FOLDER TAP_FOLDER
set -euo pipefail
out=$1 tap=$2 bad=0
say() { echo "$*" >&2; bad=1; }
(cd "$out" && sha256sum --check --strict --quiet SHA256SUMS) || say "the release's files are not the ones it lists"
for p in trickdrill trickdrill-shield; do
  if [ ! -f "$out/$p.rb" ]; then say "the release has no $p.rb"
  elif ! cmp -s "$out/$p.rb" "$tap/Formula/$p.rb"; then say "the formula of $p in the tap is not the one in the release"
  elif ! grep -q sha256 "$out/$p.rb"; then say "the formula of $p names no checksum"
  fi
  # Each checksum in the formula must be one that the release lists.
  while read -r sum; do
    grep -q "^$sum " "$out/SHA256SUMS" || say "the formula of $p names a file that the release does not have: $sum"
  done < <(grep -oE '\b[0-9a-f]{64}\b' "$out/$p.rb" 2>/dev/null)
done
[ $bad = 0 ] && echo "Homebrew hands out what the release holds."
exit $bad
