# Security

## Reporting a problem

Please report privately, not in a public issue: on this repository's **Security** tab, choose **Report a
vulnerability**. Do not include real keys or other people's data.

We aim to answer within 5 working days, to say within 10 whether we agree, and to fix a serious problem
within 30. When it is fixed we publish what it was and thank you by name, if you like.

Only the newest version gets fixes.

## What counts

Anything that breaks a promise in the [threat model](docs/THREAT-MODEL.md), for example:

- a prompt, command, file content or key leaves the laptop, or lands in a log
- the server can make a laptop do something
- a laptop can report as another, or read anything from the server
- someone sees findings that their role should not show
- the history can be changed without `trickdrill verify` noticing
- `plant` overwrites a file, or `unplant` removes one that is not ours

Already known, and listed in the README under *What it can miss*: ways for an agent to avoid being noticed, and that a
person can stop or fool the program under their own account. New ways are still welcome.

## Checking a download

Each release has a file `SHA256SUMS`, a parts list (`.spdx.json`), and a record from GitHub of which commit and
build made it (GitHub makes these for public repositories). The server's Docker image is made from the same files and has such a record too. The README shows how to check. Builds are repeatable: with the same commit and Go version,
`scripts/release.sh VERSION` on Linux gives the same files.
