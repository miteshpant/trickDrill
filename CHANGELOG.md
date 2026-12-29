# Changelog

What changed in each version. The text for a version is also shown on its release page.

## 0.1.1

- `trickdrill-server` no longer shows a token and then fails when its port is in use, for example by the page of `trickdrill up`. It says so first,
  changes nothing, and gives a command with a free port.
- A later start says which data folder it uses, that the token from the first start still counts, and how to make a new one.
- Signing in to the server no longer signs you out of the page of `trickdrill up` on the same machine, or the other way round.
- After `join`, the laptop and the page say what comes next: `trickdrill up`.
- The documents now say that the shield contains Rewrap, and name two limits of the server.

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
