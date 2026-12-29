# Answers to the usual security questions

Short and honest, so that you can copy them into your form.

| Question | Answer |
| --- | --- |
| Is it a cloud service? | No. You run the server. We hold none of your data |
| What data does it handle? | See [Privacy](PRIVACY.md). No secrets, prompts or code leave the laptop |
| What rights does it need? | The user's own. Not root, no kernel part, no screen or keyboard access |
| Which ports are opened? | None that others can reach on laptops. On the machine itself: the page of `trickdrill up`, if used, and while a trap, drill or `trickdrill traffic` runs. One https port on the server |
| Can the server control laptops? | No |
| Is data encrypted on its way? | Yes, https with TLS 1.2 or later. Plain http only works on the same machine |
| Is it encrypted on disk? | Not by TrickDrill. Use disk encryption. Tokens are stored as hashes. The alert address is readable |
| Company sign-in? | OpenID Connect; SCIM for adding and removing people. Tried with test providers, not yet with real Okta or Entra |
| Two-step sign-in? | Through your sign-in provider. The administrator token can be turned off |
| Audit log? | Yes, on the History page, protected against quiet change. Findings export as PDF, CSV, JSON Lines, OCSF or CEF; the record of actions has no export of its own |
| Backup? | `--backup` and `--restore`, also while running |
| High availability? | No. One server. If it is down, laptops keep findings and send them later |
| How large? | Measured with 5,000 simulated laptops on one server |
| License? | FSL-1.1-ALv2: free for use in any company, source-available, no competing product; each release becomes Apache 2.0 after two years. See [LICENSING.md](../LICENSING.md) |
| Outside parts? | `trickdrill` and the server: none besides Go's standard library. `trickdrill-shield` also contains [Rewrap](https://github.com/miteshpant/rewrap), by the same maker, for locking files. Each release has a parts list (SPDX) |
| How is a release made? | By GitHub's build system from a tagged commit, with every step fixed to an exact version; repeatable; with a build record |
| Signed programs? | Not yet for Apple or Windows |
| Tested by an outside firm? | **Not yet** |
| SOC 2, ISO 27001? | No. There is no service of ours that they would cover |
| How are problems reported? | See [SECURITY.md](../SECURITY.md) |
| How do we get rid of it? | `trickdrill uninstall` removes everything it made; delete the server's data folder |
