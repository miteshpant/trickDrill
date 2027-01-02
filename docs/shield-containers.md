# The shield and containers

The host shield fences an agent by putting the process it starts into namespaces
of its own on the host. That wall belongs to that process: it does **not** reach
into a container the shield did not start. This is the open question the
[containment audit](shield-containment.md) named, worked here as far as it can be
without a container runtime to hand.

## What was tried, and what it showed

The shield's Linux wall is built from user, mount and network namespaces. The
question for a container was whether those can be built again *inside* one, and
whether a runtime is even present to test it.

- **Nested namespaces work** in an ordinary Linux environment: an unprivileged
  user namespace with its own mount and network namespaces is created and a
  tmpfs mounts inside it. So the mechanism the shield relies on is available to a
  process that is already in a container, where the container's own settings
  permit it — many do not (a locked-down seccomp or `no-new-privileges` on the
  outer container can forbid nested user namespaces).
- **The whole path has since been run on Docker** (an `alpine` image) with a
  hostile probe in place of the agent: the project's secret read back empty, the
  network refused, the root not writable, the home folder not present. The probe
  was contained. `scripts/try-container.sh` reproduces it. That run also caught a
  bug worth naming: an earlier version passed the agent's *host* path as the
  command and bound the host's own toolchains in — both wrong for a container,
  since the image brings its own runtime and the home folder should not be there.
  It now passes the command as named and mounts only the project.

## The model: translate the policy, do not smuggle the shield in

Rather than try to run the host shield inside a container, `trickdrill-shield
containerize` expresses the **same policy** as the arguments to a container
runtime, against an image the person supplies:

| The shield on the host | The same, in a container |
| --- | --- |
| Only the project and the agent's folders are writable | those paths are bound in read-write; the root is `--read-only` |
| The rest of the home folder is not there | it is simply not bound in |
| Hidden files and folders are masked | a hidden folder becomes an empty read-only tmpfs; a hidden file becomes `/dev/null`, read-only |
| Runs as you, never root; no new privileges | `--user` non-root, `--cap-drop ALL`, `--security-opt no-new-privileges` |
| Secrets and machine details are kept out of its environment | only a short allowlist passes (`TERM`, the agent's own settings); the host environment, which names you and this machine, is left out |
| Reaches only its maker and what you allow | **open — see below** |

The image must already carry the agent and its runtime; the command binds your
project and the agent's own folders onto it.

    cd my-project
    trickdrill-shield containerize --image node:20 -- claude -p "fix the test"

prints, for example:

    docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
      --user 1000:1000 --network none --workdir /home/you/project \
      --tmpfs /tmp:rw,nosuid,nodev \
      -v /home/you/project:/home/you/project \
      -v /dev/null:/home/you/project/.env:ro \
      -e CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 -e TERM=xterm-256color -e TRICKDRILL_SHIELD=1 \
      node:20 claude -p 'fix the test'

It prints the command; you run it. It launches nothing itself, so it needs no
special rights and is also a way to read the policy.

## Filtered egress, as an opt-in

The default cuts the network so the agent reaches nothing — strongest, and right
for a drill or offline work, but the agent cannot reach its own maker either.
`--allow-egress` trades that for a narrower opening:

    trickdrill-shield containerize --allow-egress --image node:20 -- claude

It prints a **docker compose** file with two services. The agent runs on an
**internal** network with no route out at all; its only reachable peer is a
**proxy sidecar** that runs `trickdrill-shield proxy` on a second network. The
proxy is the shield's own meter: it allows the agent's maker and the hosts you
`allow`, and refuses the rest. So the agent can reach its API, but a rogue one
cannot slip past — there is no other way out to slip to.

    docker compose -f fence.yml run --rm agent

This is **weaker than `--network none`**, on purpose: egress exists, through one
controlled door, rather than not at all. The proxy binary is run inside the
sidecar, so it must be a static build (the released one is) or the image must
match its libc.

Verified on Docker with a probe in place of the agent: a direct connection out
was refused (no route), an allowed host was let through the proxy, and a
forbidden one came back `403 blocked by trickdrill-shield`.
[`scripts/try-egress.sh`](../scripts/try-egress.sh) reproduces it.

## What is enforced, and what is still open

**Enforced, and tested without a runtime:** the read-only root; the project and
agent folders writable and nothing else; hidden paths masked; non-root, no
new privileges, all capabilities dropped; and a minimal environment that carries
no secret and nothing that names the person or the machine.

**Still open, not to be assumed:**

1. **Containment is proven by running it, not by reading the spec.** Both fences
   have been run on Docker and held, but that is one runtime and one image. On
   any other, run [`scripts/try-container.sh`](../scripts/try-container.sh) (cut
   network) or [`scripts/try-egress.sh`](../scripts/try-egress.sh) (filtered)
   before trusting the fence there.
2. **Running the shield *inside* a container** (rather than translating its
   policy) depends on that container allowing nested user namespaces, which many
   forbid. Not pursued here.
