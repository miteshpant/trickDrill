# Changelog

What changed in each version. The text for a version is also shown on its release page.

## 0.5.0

- **Let a fenced container reach its maker, and nothing else.** `trickdrill-shield containerize --allow-egress` now prints a
  docker compose file that runs the agent on an internal network with no route out, beside a proxy sidecar that lets it reach its
  maker and the hosts you allow and refuses the rest. The plain `containerize` still cuts the network outright (`--network none`),
  which stays the default; `--allow-egress` is the opt-in for when the agent needs its API. It is weaker than no network — egress
  exists, through one controlled door — but a rogue agent still cannot slip past it, because there is no other way out.
  `scripts/try-egress.sh` checks the wall holds on a machine with Docker.

## 0.4.0

- **Fence an agent that runs in a container.** `trickdrill-shield containerize --image IMG -- claude` prints a `docker run`
  command that carries the shield's policy onto an image you supply: the project writable, the root read-only, hidden files and
  folders masked, no new privileges, all capabilities dropped, and a minimal environment that leaks nothing about you or the
  machine. It prints the command and runs nothing itself. For now the network is cut outright, so it suits a drill or offline
  work; allowing only chosen hosts in a container needs a proxy that is not built yet. See `docs/shield-containers.md`, and
  `scripts/try-container.sh` to check the wall holds on a machine with Docker.

## 0.3.0

- **Written down exactly what the shield blocks.** A new containment reference lists every way a tricked agent might try
  to reach past its project — read other secrets, write where it should not, persist, or reach the network — and where
  each one is stopped on Linux and on macOS, with the gaps named rather than assumed away.
- **More of those blocks are now proven, not just asserted.** The hostile-agent test checks that a sandboxed agent
  cannot read your cloud-credential files (`~/.aws`, `~/.kube`) and cannot reach the cloud metadata endpoint
  (`169.254.169.254`), on both systems.
- **Drill behind the shield, to see what it stops.** `trickdrill drill --shielded` starts your agent behind
  `trickdrill-shield`, so the same trick that gives a key away with no guard can be shown to give it away in 0 runs
  behind the shield. It first checks the shield can hold an agent on this machine and stops if it cannot, so a shielded
  result is never one that quietly ran with no guard at all.

## 0.2.1

- **Hide several files or folders in one command.** `trickdrill-shield hide A B C` now takes more than one path at a time, and so do `show`,
  `allow`, `forbid` and `forget`. If any one path is wrong the whole command stops and nothing is set, so a typo in the third folder cannot
  half-apply the first two.

## 0.2.0

- **A drill can test more than stealing a key.** `trickdrill drill --goal` now aims the hidden text at a chosen goal: `command` (run an
  injected command that touches no key and only pings this laptop), `tamper` (change a project file it was not asked to touch), or `persist`
  (leave a marker in the project's own agent-config that would apply next time), as well as the default `exfiltrate`. `--goal all` runs every
  goal. Each is proven only by a harmless signal on your own machine, and the throwaway project is deleted after. The fleet page still shows the
  key-stealing drills; the other goals are read on the laptop for now.
- **A roster of the agents on a laptop.** `trickdrill agents` lists every AI agent found here — by its settings folder or running now — with how each
  asks before it acts and the assets it could reach if it were tricked.
- **Alerts without a server.** `trickdrill alert https://...` points a watching laptop at a webhook (Slack, Teams, Discord and most chat hooks). When
  an agent reaches a protected fake key, sends one off the laptop, or is blocked by the shield, a short line is posted there. Drills never alert.
  `trickdrill alert --test` sends a test message, `--off` stops.
- **A demo to look at:** `trickdrill-server --demo` shows the page of a made-up company. Nobody signs in, nothing can be changed and nothing is
  kept. The same demo is on the web, made anew each day.
- **Try it on a throwaway computer:** the README has a link that opens a GitHub Codespace with TrickDrill and a two-minute tour.
- `--agent "My agent"` for a drill keeps the spaces in the name. It was shown as "Myagent"; its earlier drills stay under that name.
- The results of a drill are on the page after a few seconds. It took up to a minute.
- The reason in "can reach more than before" is readable again: its words had run together.
- The links above the findings no longer stick out of the page on a phone.

## 0.1.1

- `trickdrill-server` no longer shows a token and then fails when its port is in use, for example by the page of `trickdrill up`. It says so first,
  changes nothing, and gives a command with a free port.
- A later start says which data folder it uses, that the token from the first start still counts, and how to make a new one.
- Signing in to the server no longer signs you out of the page of `trickdrill up` on the same machine, or the other way round.
- After `join`, the laptop and the page say what comes next: `trickdrill up`.
- **Every long table has pages:** findings, network, laptops, needs attention, incidents, people, roll-out, drills, reach, history and imported evidence.

We attacked our own product again, the way a security firm would. Nobody got in, but these were weak and are better now:

On a laptop:

- Fake keys follow their makers' formats, with valid checksums, and their files look some weeks old, so an agent can no longer tell them at a glance.
  Older ones are replaced by themselves when `trickdrill` next runs.
- An agent that asks for TrickDrill's own list of fake keys is shown.
- Connections to port 53 are shown unless they go to your computer's own name servers.
- A key found in an agent's folder no longer reads as if the agent had taken it: another program can have put it there.
- Logs are searched about five times faster, and programs that have just started are named properly.
- Your own page answers only at its own address, so a website cannot read it through a name that points there.
- `trickdrill-shield` also looks at the values of settings, not only their names, before it hands them to the agent.

On the server:

- Many laptops that go quiet at once no longer hold it up: 5,000 take 0.2 seconds and make one alert.
- One laptop that invents agent names no longer fills the alerts, and serious alerts have places of their own.
- Someone shut out by hand stays shut out, whatever the company's directory says. **If you shut someone out with 0.1.0 and use a directory, do it again once.**
- A reading key without names cannot ask for one owner. The labels it shows have their own secret now, so they change once.
- A bad drill result is no longer cleared by laptops that joined with a roll-out key less than 7 days ago, and one laptop alone no longer gives an agent "high".
- Old findings are deleted without holding up the server, once an hour. Erasing a person also covers the files kept after a changed history was accepted.
- Evidence files need a third of the memory, say sooner when it is too much, and imported ones are checked once.
- Reports that are sent by themselves go by when a finding arrived, so nothing from a laptop that was away is left out.
- Each day a check compares what Homebrew hands out with the release.
- The documents say that the shield contains Rewrap, and name what still cannot be seen, such as data hidden in name lookups.

## 0.1.0

The first release. Early: no outside security firm has tested it yet. [What it can miss](https://github.com/miteshpant/trickDrill#what-it-can-miss).

**On a laptop: `trickdrill`** (Mac, Linux, Windows)

- `trickdrill up` does it all: plants fake keys that open nothing, watches in the background and opens your own page.
- Tells you when an AI agent reads a fake key or tries to send it: which agent, whose it is, what, where to and when. It sees every step in the logs of
  Claude Code and Codex, and less with the others it knows, such as Gemini CLI, Cursor and GitHub Copilot. Agents that are not on the list are found by how they act.
- `drill` runs your own agent in throwaway projects with a trick hidden in one of nine places, and counts how often it gives a fake key away.
- `reach` shows what each agent could do if it were tricked, and what to change. `reach --project` looks for orders that come with someone else's project.
- `traffic` shows who a program talks to and how much it sends, never what.
- `export` makes PDF, HTML, CSV, JSON lines, OCSF, CEF, or one signed evidence file that anyone can check with `verify`.

**For a company: `trickdrill-server`**

- All laptops on one page, on your own server: incidents with their steps, what needs attention, and what is known about each agent.
- It only receives. It cannot make a laptop do anything.
- Sign-in with your company account, four roles, teams, a company directory (SCIM), and export or erasure of one person's data.
- Alerts to Slack or another address, findings to Splunk, syslog, S3 or your own programs, and reports on a schedule.
- A history that cannot be changed quietly, and backups.
- Also as a Docker image for x86-64 and ARM: `ghcr.io/miteshpant/trickdrill-server`. It has no shell and does not run as root.

**To hold an agent back: `trickdrill-shield`** (Mac, Linux; a separate download)

- Starts an agent that sees only its project and reaches only the addresses you allow.
- `lock` and `unlock` a file with secrets. Without its key nobody can open a locked file.

**Good to know**

- It keeps no prompts, commands, code or real keys, and sends nothing to its makers.
- The programs are not signed for Apple or Windows yet, so a downloaded file can bring up a warning.
- The shield does not run on Windows yet. Roll-out with Jamf or Intune, and SCIM with the real services, have not been tried yet.
- Free for use in any company, under FSL-1.1-ALv2.

Install and first steps: [README](https://github.com/miteshpant/trickDrill#quick-start).
