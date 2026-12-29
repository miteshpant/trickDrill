#!/usr/bin/env bash
# Prints what CHANGELOG.md says about one version. Fails if it says nothing.
#   scripts/changes.sh 1.2.3 [file]
set -euo pipefail
awk -v v="$1" '/^## /{on=($2==v); next} on{print; if(NF) n++} END{exit !n}' "${2:-$(dirname "$0")/../CHANGELOG.md}" ||
  { echo "CHANGELOG.md says nothing about $1" >&2; exit 1; }
