# Privacy

For the person who has to decide whether TrickDrill may run on employees' laptops. This describes what the software
does. It is not legal advice. There is also a [notice to give to employees](NOTICE-FOR-EMPLOYEES.md).

**You run it.** The server is yours. Nothing is sent to the makers of TrickDrill: no usage counts, no check for
updates, no crash reports.

## What is read, what is kept

| Read on the laptop | Kept |
| --- | --- |
| Logs and files of AI agents, which hold prompts and code | Which fake key turned up, in which agent, the name of the tool, the host, the time, the session's number |
| The list of the user's own programs and how they were started | The agent's name; the program's name for connections; the script's name for an agent not on our list |
| The names of settings in a program's environment | Nothing of the values |
| Network connections of AI agents and what they started | Address, port, direction, time |
| `trickdrill traffic`: what passes the meter, still encrypted | The address's name, how much, how often. The content is passed on unread |
| What `trickdrill-shield` wrote about its runs, if it is used | How many agents it held, how many tries it blocked, whether it ended one. No address, folder or file name |
| Settings of AI agents | Points such as "runs commands without asking", and numbers |
| Whether usual places of real keys exist | How many. The places are shown on the laptop only. They are never opened |

**Never kept or sent:** prompts, answers, commands, code, file contents, any key.

Along with a finding goes **the owner**, the name of the laptop, its kind of system and TrickDrill's version. That is
personal data in most countries, because it names a person and what a tool did in their name.

## Who sees it, and for how long

- The server deletes findings after **180 days**; `--keep-days` changes it. The laptop's own list stays on it until `trickdrill uninstall`.
  The record of administrators' actions is kept.
- Administrators and auditors see everyone, managers only their team, viewers everyone without names of administrators' actions.
  If a viewer should not see everyone, make them a manager.
- What administrators do on the page is recorded, and the record cannot be changed quietly. Commands run on the server's own machine
  (backup, import) are not.
- **A person's data:** the People page exports it, and erases it. Incidents about them go too, and so do lines about them in files kept after a changed history was accepted. An erased entry leaves only its hash, so that the rest can
  still be proven unchanged. A name stays in the record of
  administrators' actions where one of them typed it, for example "made a code for a laptop of Ana". Backups, alerts already sent and copies in your SIEM are yours to clean.
- Alerts and exports go only where an administrator sends them. For a SIEM or a chat in another country the usual rules apply.

## Before you turn it on

1. Tell people. It is there to catch agents, not them, and it works no worse when it is known.
2. Ask the works council or its like, where there is one.
3. Decide who is a viewer, and how long you keep findings.
4. Agree that a finding is a question to the person, not a verdict. Agents act by themselves. The page "What we know about each agent"
   sums up agents and names no one; if only one person uses an agent, colleagues may still guess who. Viewers see "fewer than 3 laptops" there.
