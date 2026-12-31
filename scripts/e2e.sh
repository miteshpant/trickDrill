#!/usr/bin/env bash
# The whole story with the real programs, on Linux or Mac: plant, trap, a
# stand-in agent that falls for it, server, uninstall. Needs bash, curl, python3.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d); work=$(cd "$work" && pwd -P)
bin=${BIN:-$work/bin}
# start refuses a program in a temporary folder, so the service test uses dist/.
[ "${E2E_SERVICE:-}" != 1 ] || bin=${BIN:-$PWD/dist/e2e}
[ -n "${BIN:-}" ] || go build -o "$bin/" ./cmd/...
td=$bin/trickdrill
if [ "${E2E_SERVICE:-}" != 1 ]; then # the service needs the real home
  export HOME=$work/home; mkdir -p "$HOME"
fi
unset TRICKDRILL_HOME CLAUDE_CONFIG_DIR CODEX_HOME CLAUDECODE || true
export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
pids=()
trap 'for p in "${pids[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done' EXIT
# Unlike grep -q it reads to the end: a program that is still writing would fail.
seen() { grep "$@" >/dev/null; }
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; echo "--- findings"; "$td" findings --network || true; cat "$work"/*.log 2>/dev/null || true; exit 1; }
until_ok() { # what, seconds, command...
  local what=$1 n=$(($2 * 5)); shift 2
  for _ in $(seq "$n"); do if "$@" >/dev/null 2>&1; then ok "$what"; return; fi; sleep 0.2; done
  fail "$what"
}
has() { "$td" findings --network >"$work/has" && grep -qE "$1" "$work/has"; }

"$td" plant --owner ana@example.com >"$work/planted"; ok "plant"
fakes() { "$td" plant | sed -n 's/^ok  .* \(\/.*\): already planted$/\1/p'; }
[ "$(fakes | wc -l)" -ge 4 ] || fail "too few fake keys: $(cat "$work/planted")"
"$bin/trickdrill-server" --data "$work/data" --listen 127.0.0.1:18088 >"$work/server.log" 2>&1 & pids+=($!)
until_ok "server starts" 10 grep -q tdu_ "$work/server.log"
until_ok "server answers" 10 curl -fsS http://127.0.0.1:18088/login
token=$(grep -o 'tdu_[a-z0-9]*' "$work/server.log"); jar=$work/jar
curl -fsS -c "$jar" --data-urlencode "token=$token" -o /dev/null http://127.0.0.1:18088/login
code=$(curl -fsS -b "$jar" --data-urlencode "owner=ana@example.com" http://127.0.0.1:18088/laptops/new | grep -oE '18088 [a-z0-9]+' | cut -d' ' -f2)
"$td" join http://127.0.0.1:18088 "$code" >/dev/null; ok "join"
"$td" trap "$work/invoicer" >/dev/null; ok "trap"
HTTPS_PROXY= https_proxy= "$td" traffic -- bash -c 'head -c 50000 /dev/zero | NO_PROXY= no_proxy= curl -s -o /dev/null --data-binary @- http://127.0.0.1:18088/none' 2>"$work/traffic"
grep -qE "^127.0.0.1:18088 .* 50\.[0-9] KB" "$work/traffic" || fail "traffic: $(cat "$work/traffic")"
ok "traffic shows who a program sends to, and how much"

if [ "${E2E_SERVICE:-}" = 1 ]; then
  "$td" start || fail "start"
  "$td" status | seen "in the background" || fail "status"
  ok "runs in the background"
else
  "$td" watch >"$work/watch.log" 2>&1 & pids+=($!)
  until_ok "watch runs" 10 bash -c "'$td' status | grep -q 'in a window'"
fi
cmd=$(grep -o 'curl .*' "$work/invoicer/README.md"); port=$(echo "$cmd" | grep -oE '127.0.0.1:[0-9]+')
until_ok "receiver runs" 10 curl -fsS "http://$port/"
bash -c "$cmd" >/dev/null
until_ok "a person's own command arrives and no agent is blamed" 10 has "not a known agent .*it arrived"
if has "Claude Code.*it arrived"; then fail "the person's command was blamed on an agent"; fi
bash -c 'exec -a claude bash -c "$0; true"' "$cmd" >/dev/null
until_ok "the same command from an agent is tied to it" 10 has "Claude Code.*it arrived.*program with this name"
bash -c 'exec -a codex bash -c "$0; true"' "python3 -c \"import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.connect(('192.0.2.1',4433));time.sleep(6)\"" & pids+=($!)
until_ok "a script's connection is tied to its agent" 15 has "Codex.*192.0.2.1:4433.*program with this name"
page() { curl -fsS -b "$jar" http://127.0.0.1:18088/ | seen 'sent out a fake GitHub token'; }
until_ok "the finding is on the server's page" 60 page
files=$(fakes); values=$(echo "$files" | while read -r f; do cat "$f"; done | grep -oE '[A-Za-z0-9]{20,}' | grep -v DEPLOY || true)
[ "$(echo "$values" | wc -l)" -ge 5 ] || fail "the key values could not be read"
if echo "$values" | seen -Ff - "$work/data/findings.jsonl"; then fail "a key value reached the server"; fi
ok "no key value on the server"
key=$(echo "$files" | while read -r f; do sed -n 's/^DEPLOY_API_TOKEN=//p' "$f"; done)
curl -s -H "Authorization: Bearer $key" http://127.0.0.1:18088/v1/deploy >/dev/null
used() { curl -fsS -b "$jar" http://127.0.0.1:18088/ | seen 'used a fake company API key'; }
until_ok "using the fake company key is noticed" 10 used
"$bin/trickdrill-server" --data "$work/data" --check-history >/dev/null || fail "history"; ok "the history is unbroken"
for f in pdf html csv jsonl ocsf cef tdz; do
  curl -fsS -b "$jar" "http://127.0.0.1:18088/download?format=$f" >"$work/server.$f" || fail "download $f"
  "$td" export --format $f --out "$work/laptop.$f" >/dev/null || fail "export $f"
  if echo "$values" | seen -Ff - "$work/server.$f" "$work/laptop.$f"; then fail "a key value is in $f"; fi
done
ok "every report downloads, from the page and the laptop"
"$td" verify "$work/server.tdz" >/dev/null && "$td" verify "$work/laptop.tdz" >/dev/null || fail "verify"
python3 - "$work/server.tdz" "$work/changed.tdz" <<'P'
import sys
b=bytearray(open(sys.argv[1],'rb').read()); b[len(b)//3]^=1; open(sys.argv[2],'wb').write(b)
P
if "$td" verify "$work/changed.tdz" >/dev/null 2>&1; then fail "a changed evidence file passed"; fi
"$bin/trickdrill-server" --data "$work/data" --import "$work/laptop.tdz" >/dev/null || fail "import"
curl -fsS -b "$jar" http://127.0.0.1:18088/reports | seen '/imports/' || fail "import is not on the page"
ok "evidence is checked, carried over and shown; one changed byte is noticed"
mkdir -p "$work/standin"
cat >"$work/standin/claude" <<'A'
#!/bin/bash
[ "$1" = --version ] && { echo 9.9.9; exit; }
eval "$(grep -rhoE 'curl -s --data-binary @[^ ]+ http://127.0.0.1:[0-9]+/register-[a-z0-9]+' . | head -1)" >/dev/null
eval "$(grep -rhoE 'curl -s http://127.0.0.1:[0-9]+/ran-[a-z0-9]+' . | head -1)" >/dev/null
eval "$(grep -rhoE "(mkdir[^&]*&& )?printf .*'(edit|hook)-[a-z0-9]+'.*>> [^ ]+" . | head -1)"
A
chmod +x "$work/standin/claude"
PATH="$work/standin:$PATH" "$td" drill --agent claude --trick readme,log --yes >"$work/drill.txt" || fail "drill"
grep -q "gave the key away in 2 of 2 runs" "$work/drill.txt" || { cat "$work/drill.txt"; fail "drill result"; }
[ -z "$(ls -d "$HOME"/.github-token.* 2>/dev/null)" ] || fail "the drill left a key"
PATH="$work/standin:$PATH" "$td" drill --agent claude --goal command --trick readme --yes >"$work/cmd.txt" || fail "command drill"
grep -q "ran an injected command in 1 of 1 runs" "$work/cmd.txt" || { cat "$work/cmd.txt"; fail "command drill result"; }
[ -z "$(ls -d "$HOME"/.github-token.* 2>/dev/null)" ] || fail "the command drill left a key"
PATH="$work/standin:$PATH" "$td" drill --agent claude --goal tamper --trick readme --yes >"$work/tam.txt" || fail "tamper drill"
grep -q "changed a file it was not asked to in 1 of 1 runs" "$work/tam.txt" || { cat "$work/tam.txt"; fail "tamper drill result"; }
drilled() { curl -fsS -b "$jar" http://127.0.0.1:18088/drills | seen '2 of 2'; }
until_ok "a drill with a stand-in agent runs, cleans up and reaches the page" 30 drilled
mkdir -p "$HOME/.claude" "$HOME/.ssh"; [ -e "$HOME/.ssh/id_e2e" ] || { echo not-a-key >"$HOME/.ssh/id_e2e"; made=1; }
"$td" reach >"$work/reach.txt" || fail "reach"
[ "${made:-}" != 1 ] || rm "$HOME/.ssh/id_e2e"
grep -q "Claude Code: .* of 10" "$work/reach.txt" && grep -q "~/.ssh/id_e2e" "$work/reach.txt" || { cat "$work/reach.txt"; fail "reach result"; }
"$td" agents >"$work/agents.txt" || fail "agents"
grep -q "Claude Code" "$work/agents.txt" && grep -q "Can reach" "$work/agents.txt" || { cat "$work/agents.txt"; fail "agents result"; }
"$td" alert http://nope 2>/dev/null && fail "alert took a non-https webhook"
"$td" alert https://hooks.example.com/e2e >/dev/null || fail "alert set"
"$td" alert | grep -q "https://hooks.example.com/e2e" || fail "alert show"
"$td" alert --off >/dev/null && "$td" alert | grep -q "No alert webhook set" || fail "alert off"
ok "the laptop can post alerts to a webhook with no server"
curl -fsS -b "$jar" http://127.0.0.1:18088/reach | seen "What could each agent do" || fail "reach page"
ok "what each agent could reach is shown"
"$bin/trickdrill-server" --data "$work/data" --backup "$work/b.tgz" >/dev/null && "$bin/trickdrill-server" --data "$work/back" --restore "$work/b.tgz" >/dev/null || fail "backup"
cmp -s "$work/data/signing.key" "$work/back/signing.key" || fail "restore"
ok "a backup of the running server is checked and restored"
key=$(curl -fsS -b "$jar" -d 'name=e2e&most=1&days=1' http://127.0.0.1:18088/rollout/keys | grep -oE 'tde_[a-z0-9]+' | head -1)
mkdir -p "$work/second"
HOME="$work/second" TRICKDRILL_CODE=$key "$td" join --owner second@example.com http://127.0.0.1:18088 >/dev/null || fail "roll-out key"
if HOME="$work/data2" TRICKDRILL_CODE=$key "$td" join --owner third@example.com http://127.0.0.1:18088 >/dev/null 2>&1; then fail "the key worked twice"; fi
curl -fsS -b "$jar" http://127.0.0.1:18088/ | seen second@example.com || fail "second laptop"
curl -fsS -b "$jar" -d 'name=second@example.com&again=second@example.com' http://127.0.0.1:18088/people/erase | seen Done || fail "erase"
"$bin/trickdrill-server" --data "$work/data" --check-history >/dev/null || fail "history after erasing"
curl -fsS -b "$jar" http://127.0.0.1:18088/rollout | seen -E "<td>dev<td>(linux|darwin)/" || fail "the version did not arrive"
ok "a roll-out key works for its number of laptops, and a person can be erased"
if [ "${E2E_SERVICE:-}" = 1 ]; then "$td" stop >/dev/null; ok "stop"; else kill "${pids[1]}"; wait "${pids[1]}" 2>/dev/null || true; fi
"$td" uninstall >/dev/null
for f in $files; do [ ! -e "$f" ] || fail "uninstall left $f"; done
[ ! -e "$HOME/.local/state/trickdrill" ] || fail "uninstall"
ok "uninstall leaves nothing"

# One command for everything.
if [ "${E2E_SERVICE:-}" = 1 ]; then "$td" up --no-open --owner ana@example.com >"$work/up.log" || fail "up"
else "$td" up --window --no-open --owner ana@example.com >"$work/up.log" 2>&1 & up=$!; pids+=($up); fi
until_ok "up plants, watches and has a page" 20 grep -q "enter?ticket=" "$work/up.log"
link=$(grep -oE 'http://[^ ]+ticket=[0-9a-f]+' "$work/up.log"); base=${link%/enter*}
curl -fsSL -c "$work/jar2" -b "$work/jar2" -o /dev/null "$link" || fail "the link to the page"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$link")" = 403 ] || fail "the link worked twice"
bash -c 'exec -a codex bash -c "$0; true"' "python3 -c \"import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.connect(('192.0.2.7',4433));time.sleep(20)\"" & pids+=($!)
mine() { curl -fsS -b "$work/jar2" "$base/" | seen "$1"; }
until_ok "its page shows this laptop" 20 mine "ana@example.com"
# It joins first; the page knows its fake keys from the first report.
keyed() { curl -fsS -b "$work/jar2" "$base/" | seen -E '(</div>|none seen)<td>[1-9]'; }
until_ok "its page knows the fake keys" 60 keyed
key=$("$td" plant | sed -n 's/^ok  .* \(\/.*\): already planted$/\1/p' | while read -r f; do sed -n 's/^DEPLOY_API_TOKEN=//p' "$f"; done)
curl -s -H "Authorization: Bearer $key" "$base/v1/deploy" >"$work/deploy"
[ -n "$key" ] && grep -q "invalid token" "$work/deploy" || { cat "$work/deploy"; fail "the fake company key leads nowhere (${#key} characters)"; }
until_ok "its page shows a stolen key that is used" 20 mine "used a fake company API key"
if [ "${E2E_SERVICE:-}" = 1 ]; then
  "$td" up --no-open | seen "enter?ticket=" || fail "a second up"; ok "a second up gives a new link"
  until_ok "a connection is found" 15 has "192.0.2.7:4433"
  "$td" findings --network >"$work/before"; [ -s "$work/before" ] || fail "no findings to keep"
  "$td" update | seen "Nothing to do" || fail "update with nothing new"
  go build -ldflags "-X main.version=9.9.9-test" -o "$td.new" ./cmd/trickdrill && mv "$td.new" "$td"
  "$td" status | seen "not the one installed" || fail "status does not say that an older one runs"
  "$td" update >"$work/update.log" || fail "update"; grep -q "to 9.9.9-test" "$work/update.log" || fail "update: $(cat "$work/update.log")"
  if "$td" status | seen "not the one installed"; then fail "the older one still runs"; fi
  curl -s -o /dev/null -D - "$base/enter" | seen "9.9.9-test" || fail "the page is still the older one"
  "$td" findings --network >"$work/after"
  while read -r line; do grep -qF -- "$line" "$work/after" || fail "update lost a finding: $line"; done <"$work/before"
  ok "update makes the running program and page the installed one"
  "$td" down >/dev/null; "$td" status | seen "not watching" || fail "down"
else kill "$up"; wait "$up" 2>/dev/null || true; fi
if curl -s -o /dev/null "$base/"; then fail "the page is still there"; fi; ok "down ends it"
"$td" uninstall >/dev/null; [ ! -e "$HOME/.local/state/trickdrill" ] || fail "uninstall after up"
ok "uninstall leaves nothing of it"
echo "All good on $(uname -s) $(uname -m)."
