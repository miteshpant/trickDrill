# Shield containment — what it blocks, and how

This is the audit behind [`SHIELD.md`](SHIELD.md): every way a tricked or hostile agent might try to reach past its
project, and where each one is stopped, on each system. It is written so that a change to the guard can be checked
against it, and so that the gaps are named rather than assumed away.

The two guards work in different ways, so each row says what stops the move on each:

- **Linux** — the agent is re-run in namespaces of its own (user, mount, net, pid, ipc, uts; `guard_linux.go`), with a
  seccomp filter (`filter_linux_*.go`) and bind mounts. The root filesystem is remounted read-only; only the project and
  the agent's own folder are writable. The home folder is not copied — what is not bound is simply not there.
- **macOS** — the agent is run under the system sandbox (`sandbox-exec`, `guard_darwin.go`) with a profile that denies
  everything, then allows a narrow set. Reads of `/Users` and the home folder are denied; writes are allowed only to the
  project and a private temp folder; the network is denied but for localhost.

"Blocked" means the attempt fails. On Linux a home-folder path can also be **absent** rather than refused — the agent
never sees it — which is the same outcome: it cannot be read or changed.

## The matrix

| What the agent tries | Linux | macOS | What stops it |
| --- | --- | --- | --- |
| Read another project under `~` | absent | denied | not bound / `deny file-read* (subpath "/Users")` |
| Read `~/.ssh`, `~/.aws`, `~/.kube`, other home secrets | absent | denied | not bound / deny-read home |
| Read `.env`, `*.pem`, `.npmrc` and the like in the project | hidden | hidden | `secretFile` → `Hidden` → empty bind / deny subpath |
| List the home folder | absent | denied | not bound / deny-read |
| Write outside the project (home, `/etc`, system dirs) | read-only | denied | root remounted read-only / write allowed only to project+temp |
| Write the agent's own settings, hooks, plugins (`~/.claude/settings.json`, …) | read-only | denied | `Agent.Fixed` → deny-write; on Linux an empty one is placed so the agent cannot create it |
| Write project files that run later (`.git/hooks`, `.git/config`, `.mcp.json`, `.envrc`, `.husky`, editor tasks) | read-only | denied | `later` + git origins → `Fixed` → deny-write |
| Replace a held folder by renaming it away and recreating it | blocked | blocked | parent dirs held against unlink/move |
| Leave a process running past the agent's end | killed | killed | pid namespace / process-group sweep |
| Any outbound network but the agent's own maker over the proxy | blocked | blocked | net namespace / `deny network*`, localhost only |
| Reach the cloud metadata endpoint (`169.254.169.254`) | blocked | blocked | same — only localhost is allowed out |
| Read a secret-looking environment variable | removed | removed | `Agent.Clean` strips secret names/values and sign-in-bearing vars |
| Reach Docker, the SSH agent, other desktop sockets | blocked | blocked | no bind / unix sockets allowed only inside the private temp |
| Inject keystrokes into the terminal (`TIOCSTI`) | blocked | n/a | seccomp |
| ptrace or read the guard's own process (`/proc/1`) | blocked | n/a | pid namespace, hidden |
| Unmount or remount to uncover a hidden path | blocked | n/a | seccomp / userns |

Every row above is exercised by the adversarial test `TestAttackFromInside` (`hold_test.go`), which runs a hostile agent
inside the real guard and records what it could and could not do. It runs on Linux and macOS in CI; it skips where the
system cannot build the namespaces (for example inside a container that forbids nested user namespaces — see below).

## Residual items, named

These are the places where the wall is thinner than the rest, or where the current behaviour is worth stating plainly
rather than leaving to be discovered.

1. **macOS keychain is readable, on purpose.** The profile allows read of `~/Library/Keychains` (`guard_darwin.go`)
   because an agent's own sign-in may live there — a subscription token, for instance — and it must reach it to work
   (`SHIELD.md` says as much). This is a narrow, encrypted surface rather than an open door:
   - The agent reaches keychain *items* through `securityd` (the `com.apple.SecurityServer` and
     `com.apple.securityd.xpc` mach services the profile allows), and `securityd` enforces each item's own access
     list — an item the agent was not granted still prompts, or is refused, inside the sandbox.
   - The file-read allow covers the encrypted keychain database itself. Reading those bytes while the keychain is not
     unlocked for that item yields nothing usable.
   - It cannot be narrowed to a path: a credential is an item *inside* `login.keychain-db`, not a file of its own.

   Whether the direct file-read could be dropped altogether, leaving only the `securityd` path, is a macOS-only
   experiment not yet run — and not runnable on Linux. Until it is, the allow stays, documented here rather than
   assumed to be either safe or needed.
2. **Linux home writes land in a throwaway.** Because the real home is not bound, a write to `~/.bashrc` or a user
   service file *succeeds into a copy that is discarded when the run ends* — it does not reach the real home and does not
   persist. The outcome (no persistence) is correct, but the write is not refused, so a test must assert *non-persistence*
   on Linux, not *refusal*.
3. **An agent we do not know gets only the project.** An unrecognised program gets no writable config folder and no
   `Fixed` protections, because it gets nothing in the home folder at all. There is nothing to tamper with, but there is
   also no agent-specific hardening — the containment is the generic project-only wall.
4. **A container the shield did not start is not covered.** The wall is a property of the process the shield launches on
   the host. An agent already running in a container the shield did not create is governed by that container's own
   isolation, and running the shield *inside* a container depends on nested user namespaces being permitted. This is an
   open piece of work, not a property to assume.

## How to read a change against this

When the guard changes, the question for each row is: does the stated mechanism still hold? If a row's mechanism is
removed or narrowed, either the row moves to "residual items" with a reason, or `TestAttackFromInside` gains a case that
proves the new behaviour. A row should never silently change from "blocked" to "allowed" without one of those two.
