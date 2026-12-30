# Threat model

What TrickDrill protects, against whom, and what it does not.

## The parts

| Part | Runs as | Holds |
| --- | --- | --- |
| `trickdrill` on a laptop | the user; it needs no root and should not get it | fake keys, findings, one token for the server, a signing key |
| `trickdrill-server` | any account you choose | findings, people and teams, hashes of tokens, the key that signs evidence, the alert address |

With `trickdrill up` and no company server, the laptop program shows its own page, on `127.0.0.1` only. It has no password:
the browser gets a ticket that works once, for two minutes. Other users of the machine cannot get in without it; a program of
the same user can make its own.

The laptop calls the server over https. The server answers with "stored", "you were removed", how many it could not
store, and which kinds of finding it knows. It has no way to send a command, a file or a setting.

`trickdrill-shield` is separate: it runs as the user while an agent runs, holds that person's list of allowed addresses, and talks to no server. It writes down numbers about each run; `trickdrill` reads them, and does not trust them.
A company's policy for it is a file that belongs to root, put there by the company's own software.

All are single programs made from our own code and Go's standard library; the shield also contains [Rewrap](https://github.com/miteshpant/rewrap), by the same maker, for locking files. The release build stops if anything else is in it, checked for each system.

## Who might attack, and what then

| Who | What they try | What happens |
| --- | --- | --- |
| An AI agent that was tricked | take a key, send it | Noticed in its log, its files, its connections, or when the key is used |
| An agent told to avoid traps | skip known file names | Names differ per laptop and change every 30 days. The keys follow their makers' formats, checksums included, and look some weeks old. An agent that reads TrickDrill's own file learns them, and doing so is itself a finding. The file cannot hide them: it must say where they are, and whoever has a candidate can compare it with any fingerprint |
| Any program of the same user | forge a log line, rename itself `claude` | Shown as "in the agent's own log" or "program with this name", never as proof |
| The same | stop the program, delete the keys, damage its files | Reported, or the laptop turns quiet and that raises an alert. **Someone who steals the token can pretend for a while**; use from two places is reported |
| One laptop that lies | flood, hide a serious finding among many | Separate limits per severity; what was not stored is itself a finding |
| The same | give findings false dates, to split an attack or bury it | Incidents are made by the server when a finding arrives. Both times are shown |
| The same | use up the alerts, also with invented agent names | A daily limit for each laptop and each kind; serious findings, others, and news about TrickDrill itself are counted apart. 20 unapproved agents are told for a laptop, and half of the places for waiting alerts are kept for serious ones |
| The same | call an agent bad for the whole company | One laptop alone gives "medium" and "on one laptop"; two are needed for more |
| Someone with a roll-out key | make up laptops that clear a bad agent | Their good results count after 7 days, their bad ones at once. **Whoever waits that long can still do it**: keep such keys short-lived and look at the Roll-out page |
| A program of the same user | forge or delete what the shield wrote down | Possible. Shown as "written by the shield on this laptop"; it never makes anything else look better |
| Someone who copied a locked file | open it | Needs its key: 80 random bits, through a slow function. No protection while it is unlocked, or for older copies in git and backups |
| Someone on the network | read or change reports | https is required except on the same machine. Reports are not signed: https and the laptop's own token protect them. A report sent again, or a copied token, shows as "reports from two places" |
| Someone at the sign-in page | guess, lock others out | Tokens of at least 32 characters, wrong tries recorded, nothing stored for unfinished sign-ins. There is no limit on tries; company sign-in brings your provider's |
| A colleague with a role | see more than allowed | Checked on the server for every page, file and API; managers get their team only. A reading key without names cannot ask about one person |
| Someone you shut out by hand | come back because the company's directory still has them | Stays shut out until a person lets them in |
| A website open in the browser | read the page of `trickdrill up` by giving its own name the address 127.0.0.1 | That page answers only at its own address |
| A visitor of a public demo (`trickdrill-server --demo`) | reach real data, or change what others see | It holds only a made-up company and does not open the data folder's findings. Only pages for looking are answered, nothing can be sent in, and at most 4 files are made at a time. There is no limit on visits: put a proxy in front |
| Someone who sends an evidence file | fill the memory of the server | Sizes are limited before anything is kept; two files are checked at a time, each once |
| **Someone who holds the server** | change the past | Each entry is chained to the one before. A checkpoint **kept somewhere else** shows the change. Without one, it cannot be shown |
| Someone who holds the server | reach the laptops | Cannot: laptops accept nothing. They can read findings and make false ones |
| Someone who changes a download | get into every laptop | Checksums, build records, repeatable builds. **The programs are not signed for Apple or Windows yet** |

## What we do not claim

- `trickdrill` and the server do not stop anything. They tell you. Only the separate [`trickdrill-shield`](SHIELD.md) blocks, and only for an agent
  started with it.
- It does not catch a person who misuses their own account.
- Data hidden in name lookups at the computer's own name servers is not seen, nor is what programs send without a connection (UDP).
- Fake keys look real on purpose. Your own secret scanner or data-loss tool may report them: leave out the files that `trickdrill plant` lists.
- It does not see inside containers, virtual machines or other users' programs, unless it is installed there too.
- "The agent asked for it" is not proof that data left.
- A drill proves only the goals and tricks it ran, this many times. Whatever the goal, its hidden text aims only at a fake key, at this laptop, or at a throwaway file in a project that is deleted after; never at anything real, and never off this machine.
- No findings is not proof of safety.
- No outside firm has tested it yet. The attacks so far were our own, and by AI agents that did not write the code.

## Choices behind it

- **Not as root.** A tool that watches agents should not be the most powerful program on the laptop. The price: it sees
  only this user's programs, by looking several times a second instead of being told by the system.
- **No self-update.** A program that fetches and runs code is what an attacker of all customers wants most. Update it as you
  update other software; the server's Roll-out page shows who runs an old version.
- **The signing key is a file**, not in the Keychain: any program of the same user could ask for it there too.
