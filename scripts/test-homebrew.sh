#!/usr/bin/env bash
# Installs the formulas of a built release with Homebrew, from the files here
# instead of GitHub, runs the programs and removes all again.
#   scripts/test-homebrew.sh dist/1.2.3
set -euo pipefail
out=$(cd "$1" && pwd); tap=trickdrill-test/local
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1 HOMEBREW_NO_REQUIRE_TAP_TRUST=1
brew tap-new --no-git "$tap" >/dev/null
trap 'brew uninstall --force trickdrill trickdrill-shield >/dev/null 2>&1 || true; brew untap --force "$tap" >/dev/null 2>&1 || true' EXIT
for p in trickdrill trickdrill-shield; do
  sed "s#https://github.com/miteshpant/trickdrill/releases/download/v[0-9.]*/#file://$out/#" "$out/$p.rb" >"$(brew --repository "$tap")/Formula/$p.rb"
  ! grep -q "releases/download" "$(brew --repository "$tap")/Formula/$p.rb"
  brew install "$tap/$p"
  brew test "$tap/$p"
done
[ -x "$(brew --prefix)/bin/trickdrill-server" ]
[ "$(uname)" != Darwin ] || "$(brew --prefix)/bin/trickdrill-shield" check
echo "Homebrew installs both."
