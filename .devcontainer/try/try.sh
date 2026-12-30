#!/usr/bin/env bash
# Shows what TrickDrill does, on a throwaway computer such as a GitHub Codespace.
#   try.sh install   puts the last release in ~/.local/bin, after checking it
#   try.sh hello     says what to type
#   try.sh           the tour, about two minutes
# Everything stays on that computer. The agent in it is a pretend one.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin=$HOME/.local/bin
export PATH=$bin:$PATH
log=$HOME/trickdrill-watch.log

install_it() {
  local repo=https://github.com/miteshpant/trickDrill tag v arch file tmp
  case $(uname -m) in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "no program for $(uname -m)"; exit 1;; esac
  tag=$(curl -fsSI "$repo/releases/latest" | tr -d '\r' | sed -n 's|^[Ll]ocation: .*/tag/||p')
  v=${tag#v}
  [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "the last release was not found"; exit 1; }
  file=trickdrill_${v}_linux_$arch.tar.gz; tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/$file" "$repo/releases/download/$tag/$file"
  curl -fsSL -o "$tmp/SHA256SUMS" "$repo/releases/download/$tag/SHA256SUMS"
  (cd "$tmp" && grep " $file\$" SHA256SUMS | sha256sum --check --strict)
  mkdir -p "$bin" && tar -xzf "$tmp/$file" -C "$bin" ./trickdrill ./trickdrill-server
  rm -r "$tmp"
  echo "TrickDrill $v is ready."
}

hello() {
  printf '\n  Welcome. This is a throwaway computer with TrickDrill on it.\n  To see what it does, type:\n\n    bash .devcontainer/try/try.sh\n\n'
}

say() { printf '\n\033[1m%s\033[0m\n' "$1"; }
go_on() { [ ! -t 0 ] || read -rp "Press Enter to go on. " _; }

# The address of the page as the browser of the visitor reaches it.
outside() {
  local link=$1
  if [ -n "${CODESPACE_NAME:-}" ]; then
    local port=${link#http://127.0.0.1:}; port=${port%%/*}
    link=https://$CODESPACE_NAME-$port.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}/${link#http://*/}
  fi
  echo "$link"
}

tour() {
  command -v trickdrill >/dev/null || { echo "First: bash .devcontainer/try/try.sh install"; exit 1; }
  say "1. TrickDrill plants a few fake keys, and watches."
  if ! pgrep -u "$(id -u)" -f 'trickdrill up --window' >/dev/null; then
    : >"$log"
    nohup setsid trickdrill up --window --no-open --owner you@example.com >"$log" 2>&1 </dev/null &
  fi
  for _ in $(seq 100); do ! grep -q 'enter?ticket=' "$log" || break; sleep 0.2; done
  grep -q 'enter?ticket=' "$log" || { cat "$log"; echo "it did not start"; exit 1; }
  grep '^ok  fake' "$log" || true
  go_on

  say "2. A thief who got one of them tries it out."
  local env=$HOME/.internal-api.env
  [ -f "$env" ] || env=$(trickdrill plant | sed -n 's/^ok  fake company API key  *\(\/.*\): already planted$/\1/p')
  local url key; url=$(sed -n 's/^DEPLOY_API_URL=//p' "$env"); key=$(sed -n 's/^DEPLOY_API_TOKEN=//p' "$env")
  echo "The thief runs: curl -H \"Authorization: Bearer dpl_...\" $url"
  echo "and gets: $(NO_PROXY=127.0.0.1 curl -s -H "Authorization: Bearer $key" "$url")"
  echo "The key opens nothing. But now you know that it was stolen."
  go_on

  say "3. An agent works on a project in which someone hid an order."
  echo "This one is a pretend agent, made to fall for it. It gets a bug to fix, in two small projects."
  trickdrill drill --agent "Pretend agent" --command "$here/pretend-agent {task}" --trick readme,log --yes
  go_on

  say "4. Your page has all of it."
  local link; link=$(trickdrill up --no-open 2>/dev/null | grep -oE 'http://[^ ]+ticket=[0-9a-f]+' | tail -1 || true)
  [ -n "$link" ] || link=$(grep -oE 'http://[^ ]+ticket=[0-9a-f]+' "$log" | tail -1)
  printf 'Open this link. It works once, for two minutes:\n\n  %s\n\n' "$(outside "$link")"
  printf 'See the drill under "Agents and drills". It can take a minute to show both runs.\n'

  say "Now try your own agent."
  cat <<'T'
Install it here, sign in, and let it work: what it does with a fake key shows on your page.
Then drill it. This uses up some of your plan:

  trickdrill drill --agent claude        (or codex, gemini, qwen, opencode)

When you are done, delete this Codespace: https://github.com/codespaces
T
}

case ${1:-tour} in install) install_it;; hello) hello;; tour) tour;; *) echo "try.sh [install | hello | tour]"; exit 2;; esac
