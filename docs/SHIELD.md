# TrickDrill Shield

`trickdrill-shield` starts an AI agent behind a guard. The agent can reach only the addresses you allow, and sees only its
project. It is a program of its own: `trickdrill` watches and never blocks, and does not contain or start the shield.

    cd my-project
    trickdrill-shield check             # can this computer hold an agent?
    trickdrill-shield run -- claude

It needs no administrator rights, changes no system setting and leaves nothing running. **It holds only an agent you start with it.**

## What the agent gets

| | |
| --- | --- |
| Network | Its own maker, encrypted, on port 443. All else is blocked and listed at the end. `allow NAME` opens one, `allow code` GitHub and package sources |
| Files it may change | The project, and the agent's own folder. Its settings, hooks and plugins there are read-only, and so are your git hooks and `.git/config`. On Linux the shield makes an empty one of the agent's settings where there is none, so that the agent cannot |
| Files it may read | Programs, and tools in your home folder such as `~/.nvm`. **The rest of your home folder is not there**: no `~/.ssh`, `~/.aws` or other projects |
| Secrets in the project | `.env`, `.npmrc`, `*.pem` and the like are hidden. `hide PATH` adds one, `show PATH` opens one |
| Environment | Variables whose name or value looks like a secret are left out, except the agent's own sign-in; the end of a run names them. A short password under an ordinary name, such as `CONFIG=hunter2`, looks like nothing and gets through |
| Other programs | It cannot reach Docker, your SSH agent, other terminals or services of your desktop. Local sockets that are in the project at the start are covered |

At the end it lists what was reached and blocked, and files that changed and can start programs later, such as git hooks or
editor tasks. **Look at those first**, before you use git, an editor or the agent in that folder. If you use `trickdrill` too, the shield ends an agent whose own log shows it took a fake key.

If any part of the guard cannot be put in place, the agent does not start.

## Locking a file with secrets

    trickdrill-shield lock .env         # .env.rwp instead of .env, and a key to write down
    trickdrill-shield unlock .env       # readable again; lock it when you are done, with the same key

**What it promises: while a file is locked, a copy of it is useless without its key.** Nothing more:

- While it is unlocked, every program you run can read it, also a bad package. That includes an agent you start without the guard.
- Backups, git history and the disk itself can still hold the readable one. For git it looks, and says so. Replace a secret that may have been seen.
- It cannot tell if someone put an older locked copy back.
- **Without the key nobody can open it, not even us.** Keep the key in your password manager.
- One key for one person. A team should use a password manager or a store for secrets, which can share and replace them.

The program makes the key (80 random bits), has you type it back, opens the locked file again from disk to compare, and only then asks if it may remove the
readable one. If the file was changed meanwhile, nothing is lost: it stays. If the computer goes down in between, look into the folder `.trickdrill-lock-…` beside it: the readable file
can be in there. Git does not take that folder, and the guard hides it.
It takes ordinary files up to 1 MB, on macOS and Linux, on disks that know hard links (not exFAT). Locked files are in the [Rewrap](https://github.com/miteshpant/rewrap) format with AES-256-GCM; the key goes through
PBKDF2-SHA256 with 1,000,000 rounds (recipient type `pbkdf2-sha256-1m`, which only this program opens for now). Behind the guard, `*.rwp` files are hidden.

## In a container

The guard above fences a process the shield starts on the host; it does not reach into a container the shield did not start. To
fence an agent that runs in a container, `trickdrill-shield containerize --image IMG -- claude` prints a `docker run` command that
carries the same policy onto an image you supply: the project bound in read-write, the root read-only, hidden paths masked,
privileges dropped, and a minimal environment that leaks nothing about you or the machine. It prints the command and runs nothing
itself.

    cd my-project
    trickdrill-shield containerize --image node:20 -- claude -p "fix the test"

By default the network is cut (`--network none`): good for a drill or offline work. `--allow-egress` instead prints a docker compose
file where the agent runs on an internal network with no route out but a proxy sidecar, which lets it reach its maker and the hosts
you allow and refuses the rest — weaker than no network at all, but the agent can work. What this does and does not cover, and how to
check it on a Docker host, is in [the shield and containers](shield-containers.md).

## For a company

Your software for managing laptops (Intune, Jamf and others) can put a policy on each. TrickDrill's server cannot: it sends laptops nothing.

    {"agents": ["Claude Code", "Codex"], "allow": ["docs.example.com"], "forbid": ["mcp-proxy.anthropic.com"],
     "hide": ["~/clients"], "people_may_add": false}

| | |
| --- | --- |
| Linux | `/etc/trickdrill-shield/policy.json` |
| macOS | `/Library/Application Support/TrickDrill Shield/policy.json` |

It wins over a person's own rules; without `people_may_add` they can only forbid and hide more. The file and its folders must belong
to root, and nobody else may be able to write them. If a policy is there but not so, or holds a word the shield does not know, no
agent starts. A person can still start an agent without the shield: TrickDrill's page shows how many agents ran behind it, and
approved agents can be set there.

## What it writes down

For each run, in `~/.local/state/trickdrill-shield`: the agent's name, start and end, how many tries were blocked, how many files that can
start programs changed, whether it was ended for taking a fake key, and whether a policy counted. No folder, address or file name. If `trickdrill` runs too, it reads
these numbers and reports them with the rest. Other programs of the same person can write there as well, so they are shown as "written by the
shield on this laptop", and never make anything else look better.

## What it does not do

- **It cannot tell what is sent to an allowed address.** The agent's maker gets what the agent reads. An address you allow, GitHub
  above all, can also carry data away. It checks the name used to set up encryption; a large provider that serves many names
  behind it could be used to reach another one.
- **Connectors of your Claude account** (mail, files, chat and others you added at claude.ai) work at Anthropic, not on your laptop. An agent
  can use them to read or send things, and the shield sees only that it reached `mcp-proxy.anthropic.com`. To keep an agent from them:
  `trickdrill-shield forbid mcp-proxy.anthropic.com`.
- Through your company's proxy, the proxy looks up names, so the shield cannot see if one leads inside your network.
- Hidden project files are the usual names. A secret inside ordinary code is readable. So are the agent's own logs of other projects.
- Hidden files are those there at the start. On Linux, so are covered sockets: one that a program outside opens in the project later can be used.
- A build file, a script or a test that the agent changed is ordinary work, and is not listed. `git diff` shows it.
- `git config`, `git remote add` and remembering a branch's remote do not work inside: a line in `.git/config` can start a program, and
  many shells run git by themselves as soon as the agent ends. Do these outside.
- A second name (hard link) for a hidden file, or a program outside that replaces it, can show it. On Linux the second ends the agent, within a moment.
- Files the agent writes can hold anything. Look at them before you run them.
- Ending an agent for taking a fake key is a help against a tricked agent. A hostile one can write its log as it likes.
- It is not a virtual machine: a hole in the system's kernel opens it.

## Systems

| | |
| --- | --- |
| Linux 5.12 or later, x86-64 and ARM | Full. Not as root, not in Windows' Linux, often not in containers |
| Ubuntu 23.10 and later | An administrator must allow it once: `sudo install -m 644 apparmor-profile /etc/apparmor.d/trickdrill-shield && sudo apparmor_parser -r /etc/apparmor.d/trickdrill-shield`. That is for the program in `/usr/bin` or `/usr/local/bin`; from Homebrew, copy it there first, as `brew info trickdrill-shield` says |
| macOS | By the system's own sandbox. The agent can use your Keychain, because its sign-in may be there; an item asks you unless you allowed it always. It can read files that `mktemp` makes for other programs. Servers it starts cannot be opened, not even by itself. If the shield itself is killed, the agent keeps running, without network |
| Windows | Not yet. It refuses, and does not pretend |

An agent's own sandbox may not start inside this one. Second working copies (`git worktree`) work, but git in them does not.
