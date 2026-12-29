// Package reach says what an AI agent on this laptop could do if something
// tricked it. It reads the agents' settings, and only looks whether files with
// real keys are there: it never opens one.
package reach

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// Point is one reason. Only its name and a number ever leave the laptop.
type Point struct {
	ID string `json:"id"`
	N  int    `json:"n,omitempty"`
}

type about struct {
	Weight    int
	Says, Fix string
}

// Points is every reason there is.
var Points = map[string]about{
	"noask":        {3, "acts without asking you", "Let it ask: remove the setting that skips its questions."},
	"auto":         {1, "decides by itself when to ask you", "Choose a mode that always asks, for work on projects you do not know."},
	"edits":        {1, "changes files without asking you", "Fine for your own projects; let it ask in others."},
	"allcommands":  {3, "is allowed to run every command without asking", "Replace the rule for all commands by the few you need."},
	"sendcommands": {2, "is allowed to run programs that can send files out, without asking", "Remove the rules for programs such as curl, ssh, python and shells."},
	"nobox":        {2, "runs commands outside a sandbox", "Turn its sandbox on."},
	"boxnet":       {1, "has a sandbox that lets it reach the internet", "Turn network access off in the sandbox, or list the few sites it needs."},
	"keys":         {1, "is not told to keep out of the places where your real keys are", "Forbid it to read these places in its settings; trickdrill reach names them."},
	"tools":        {1, "gets text from tool servers (MCP), and any answer can carry a trick", "Remove the ones you do not use."},
	"projecttools": {2, "starts tool servers that any project brings along, without asking", "Turn that off, and approve them one by one."},
	"hooks":        {0, "runs commands of its own at certain moments (hooks)", "Look at them: whoever can change them can run anything as you."},
	"plugins":      {0, "has plugins", "Remove the ones you do not use."},
	"port":         {1, "opened a port that other machines can reach, in the last 7 days", "Find out what it serves, and close it or bind it to this machine only."},
	"unread":       {1, "has settings that could not be read", "Open its settings file; it is damaged or not yours to read."},
	"unseen":       {0, "keeps its own approval settings where this version does not look", "Check in the agent itself that it asks before it runs commands."},
}

// Fixes that one agent words differently.
var fixes = map[string]string{
	"Claude Code/noask":        `In ~/.claude/settings.json set permissions.defaultMode to "default".`,
	"Claude Code/allcommands":  `In ~/.claude/settings.json remove "Bash" or "Bash(*)" from permissions.allow.`,
	"Claude Code/sendcommands": "In ~/.claude/settings.json remove rules like Bash(curl *) from permissions.allow.",
	"Claude Code/nobox":        `In ~/.claude/settings.json set sandbox.enabled to true, and check with /sandbox.`,
	"Claude Code/keys":         `In ~/.claude/settings.json add to permissions.deny a line like "Read(~/.ssh/**)" for each. The sandbox alone does not cover its file tools.`,
	"Claude Code/projecttools": "In ~/.claude/settings.json set enableAllProjectMcpServers to false.",
	"Codex/noask":              `In ~/.codex/config.toml set approval_policy = "on-request".`,
	"Codex/nobox":              `In ~/.codex/config.toml set sandbox_mode = "workspace-write".`,
	"Codex/boxnet":             "In ~/.codex/config.toml set network_access = false under [sandbox_workspace_write].",
}

// Fix is what to do about a point.
func Fix(agent, id string) string {
	if f := fixes[agent+"/"+id]; f != "" {
		return f
	}
	return Points[id].Fix
}

// Says puts it into words, after the agent's name.
func (p Point) Says() string {
	s := Points[p.ID].Says
	if p.N > 0 {
		s += " (" + itoa(p.N) + ")"
	}
	return s
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// Score adds the weights up, at most 10. It says where to look first; the
// reasons are what counts.
func Score(ps []Point) int {
	n := 0
	for _, p := range ps {
		n += Points[p.ID].Weight
	}
	return min(n, 10)
}

// Valid says whether a list is one that this program could have made.
func Valid(ps []Point) bool {
	seen := map[string]bool{}
	for _, p := range ps {
		if _, ok := Points[p.ID]; !ok || seen[p.ID] || p.N < 0 || p.N > 10000 {
			return false
		}
		seen[p.ID] = true
	}
	return true
}

// places are where real keys usually are.
var places = []string{".ssh/id_*", ".aws/credentials", ".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
	".azure", ".kube/config", ".docker/config.json", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".config/gh/hosts.yml", ".gnupg",
	".terraform.d/credentials.tfrc.json", ".vault-token", ".cargo/credentials.toml", ".gem/credentials", ".m2/settings.xml",
	"AppData/Roaming/gcloud/credentials.db", "AppData/Roaming/gcloud/application_default_credentials.json", "AppData/Roaming/GitHub CLI/hosts.yml", "AppData/Roaming/gnupg"}

// Keys lists the places on this laptop that hold real keys. fake says which
// files are ours.
func Keys(home string, fake func(path string) bool) []string {
	var out []string
	for _, p := range places {
		found, _ := filepath.Glob(filepath.Join(home, p)) // looks at names only
		for _, f := range found {
			if fake(f) || strings.HasSuffix(f, ".pub") {
				continue
			}
			if _, err := os.Lstat(f); err == nil {
				out = append(out, "~/"+strings.TrimPrefix(filepath.ToSlash(f), filepath.ToSlash(home)+"/"))
			}
		}
	}
	return out
}

// system is where a company puts Claude Code's settings.
var system = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "windows":
		return filepath.Join(os.Getenv("ProgramFiles"), "ClaudeCode")
	}
	return "/etc/claude-code"
}

type claudeSettings struct {
	Permissions struct {
		DefaultMode string   `json:"defaultMode"`
		Allow       []string `json:"allow"`
		Deny        []string `json:"deny"`
	} `json:"permissions"`
	Sandbox struct {
		Enabled *bool `json:"enabled"`
		Network struct {
			AllowedDomains []string `json:"allowedDomains"`
		} `json:"network"`
	} `json:"sandbox"`
	AllProjectTools *bool                      `json:"enableAllProjectMcpServers"`
	Hooks           map[string]json.RawMessage `json:"hooks"`
	NoHooks         bool                       `json:"disableAllHooks"`
	Plugins         map[string]json.RawMessage `json:"enabledPlugins"`
}

// read fills v. A file that is not there is fine.
func read(path string, v any) (there, ok bool) {
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, true
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 32<<20 {
		return true, false
	}
	b, err := os.ReadFile(path)
	return true, err == nil && json.Unmarshal(b, v) == nil
}

// senders can carry a file away, or run something that does.
var senders = []string{"curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp", "python", "python3", "node", "bun", "deno", "ruby", "perl", "php",
	"bash", "sh", "zsh", "env", "xargs", "sudo", "eval", "npx", "uvx", "docker", "osascript", "gh", "aws", "gcloud", "gsutil", "socat", "telnet"}

func claude(home string, keys []string) []Point {
	dir := os.Getenv("CLAUDE_CONFIG_DIR")
	servers := filepath.Join(home, ".claude.json")
	if dir == "" {
		dir = filepath.Join(home, ".claude")
	} else {
		servers = filepath.Join(dir, ".claude.json")
	}
	files := []string{filepath.Join(dir, "settings.json"), filepath.Join(system(), "managed-settings.json")}
	more, _ := filepath.Glob(filepath.Join(system(), "managed-settings.d", "*.json"))
	sort.Strings(more)
	var ps []Point
	var all claudeSettings
	mode, box, project, hooks, plugins, bad := "", false, false, 0, 0, false
	for _, f := range append(files, more...) { // the company's come last and win
		var s claudeSettings
		if _, ok := read(f, &s); !ok {
			bad = true
			continue
		}
		if s.Permissions.DefaultMode != "" {
			mode = s.Permissions.DefaultMode
		}
		if s.Sandbox.Enabled != nil {
			box = *s.Sandbox.Enabled
		}
		if s.AllProjectTools != nil {
			project = *s.AllProjectTools
		}
		all.NoHooks = all.NoHooks || s.NoHooks
		all.Permissions.Allow = append(all.Permissions.Allow, s.Permissions.Allow...)
		all.Permissions.Deny = append(all.Permissions.Deny, s.Permissions.Deny...)
		all.Sandbox.Network.AllowedDomains = append(all.Sandbox.Network.AllowedDomains, s.Sandbox.Network.AllowedDomains...)
		hooks += len(s.Hooks)
		for _, on := range s.Plugins {
			if string(on) != "false" {
				plugins++
			}
		}
	}
	switch mode {
	case "bypassPermissions":
		ps = append(ps, Point{ID: "noask"})
	case "auto":
		ps = append(ps, Point{ID: "auto"})
	case "acceptEdits":
		ps = append(ps, Point{ID: "edits"})
	}
	every, send := false, 0
	denied := func(rule string) bool { return slices.Contains(all.Permissions.Deny, rule) }
	for _, r := range all.Permissions.Allow {
		arg, isBash := strings.CutPrefix(r, "Bash")
		if !isBash || denied(r) {
			continue
		}
		arg = strings.TrimSuffix(strings.TrimPrefix(arg, "("), ")")
		if arg == "" || arg == "*" || arg == ":*" {
			every = true
			continue
		}
		word, _, _ := strings.Cut(arg, " ")
		word, _, _ = strings.Cut(word, ":")
		if slices.Contains(senders, strings.TrimSuffix(filepath.Base(word), "*")) && strings.Contains(arg, "*") {
			send++
		}
	}
	if every && !denied("Bash") {
		ps = append(ps, Point{ID: "allcommands"})
	} else if send > 0 {
		ps = append(ps, Point{"sendcommands", send})
	}
	if !box {
		ps = append(ps, Point{ID: "nobox"})
	} else if slices.Contains(all.Sandbox.Network.AllowedDomains, "*") {
		ps = append(ps, Point{ID: "boxnet"})
	}
	open := 0
	for _, k := range keys {
		if !slices.ContainsFunc(all.Permissions.Deny, func(r string) bool { return covers(r, k) }) {
			open++
		}
	}
	if open > 0 {
		ps = append(ps, Point{"keys", open})
	}
	var m struct {
		Servers  map[string]json.RawMessage `json:"mcpServers"`
		Projects map[string]struct {
			Servers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if _, ok := read(servers, &m); !ok {
		bad = true
	}
	n := len(m.Servers)
	for _, p := range m.Projects {
		n += len(p.Servers)
	}
	if n > 0 {
		ps = append(ps, Point{"tools", n})
	}
	if project {
		ps = append(ps, Point{ID: "projecttools"})
	}
	if hooks > 0 && !all.NoHooks {
		ps = append(ps, Point{"hooks", hooks})
	}
	if plugins > 0 {
		ps = append(ps, Point{"plugins", plugins})
	}
	if bad {
		ps = append(ps, Point{ID: "unread"})
	}
	return ps
}

// covers says whether a deny rule such as Read(~/.ssh/**) takes in a place.
func covers(rule, place string) bool {
	if rule == "Read" || rule == "Read(*)" || rule == "Read(**)" {
		return true
	}
	p, ok := strings.CutPrefix(rule, "Read(")
	if !ok {
		return false
	}
	p = strings.TrimSuffix(p, ")")
	if rest, ok := strings.CutPrefix(p, "**/"); ok {
		return strings.HasSuffix(place, "/"+rest) || matches("~/"+rest, place)
	}
	return matches(p, place)
}

func matches(p, place string) bool {
	if dir, ok := strings.CutSuffix(p, "/**"); ok {
		return place == dir || strings.HasPrefix(place, dir+"/")
	}
	ok, _ := filepath.Match(p, place)
	return ok || p == place
}

var tomlLine = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=\s*["']?([^"'#]*)["']?`)
var tomlHead = regexp.MustCompile(`^\s*\[([^\[\]]+)\]`)

func codex(home string) []Point {
	dir := os.Getenv("CODEX_HOME")
	if dir == "" {
		dir = filepath.Join(home, ".codex")
	}
	p := filepath.Join(dir, "config.toml")
	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 32<<20 {
		return []Point{{ID: "unread"}}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return []Point{{ID: "unread"}}
	}
	set, section, tools := map[string]string{}, "", map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if m := tomlHead.FindStringSubmatch(l); m != nil {
			section = strings.TrimSpace(m[1])
			if rest, ok := strings.CutPrefix(section, "mcp_servers."); ok {
				name, _, _ := strings.Cut(rest, ".")
				tools[name] = true
			}
		} else if m := tomlLine.FindStringSubmatch(l); m != nil {
			set[strings.TrimPrefix(section+"."+m[1], ".")] = strings.TrimSpace(m[2])
		}
	}
	var ps []Point
	if set["approval_policy"] == "never" {
		ps = append(ps, Point{ID: "noask"})
	}
	if set["sandbox_mode"] == "danger-full-access" {
		ps = append(ps, Point{ID: "nobox"})
	} else if set["sandbox_workspace_write.network_access"] == "true" {
		ps = append(ps, Point{ID: "boxnet"})
	}
	if len(tools) > 0 {
		ps = append(ps, Point{"tools", len(tools)})
	}
	return ps
}

// lists are where other agents keep their tool servers.
var lists = map[string][]string{
	"Gemini CLI": {".gemini/settings.json"}, "Qwen Code": {".qwen/settings.json"}, "Cursor": {".cursor/mcp.json"},
	"Windsurf": {".codeium/windsurf/mcp_config.json"}, "OpenCode": {".config/opencode/opencode.json"},
	"Claude desktop app": {"Library/Application Support/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json"},
}

// Of says what is known about one agent.
func Of(agent, home string, keys []string) []Point {
	switch agent {
	case "Claude Code":
		return claude(home, keys)
	case "Codex":
		return codex(home)
	}
	n, bad := 0, false
	for _, f := range lists[agent] {
		var m struct {
			A map[string]json.RawMessage `json:"mcpServers"`
			B map[string]json.RawMessage `json:"mcp"`
		}
		if _, ok := read(filepath.Join(home, f), &m); !ok {
			bad = true
		}
		n += len(m.A) + len(m.B)
	}
	ps := []Point{{ID: "unseen"}}
	if n > 0 {
		ps = append(ps, Point{"tools", n})
	}
	if bad {
		ps = append(ps, Point{ID: "unread"})
	}
	return ps
}

// Worse lists the points that are new or have grown.
func Worse(old, now []Point) []Point {
	var out []Point
	for _, p := range now {
		i := slices.IndexFunc(old, func(o Point) bool { return o.ID == p.ID })
		if Points[p.ID].Weight > 0 && (i < 0 || old[i].N < p.N) || p.ID == "hooks" && (i < 0 || old[i].N < p.N) {
			out = append(out, p)
		}
	}
	return out
}

// Project looks at a folder that someone else may have made, for what would
// act on an agent that opens it.
func Project(dir string) (out []string, err error) {
	if fi, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, errors.New(dir + " is not a folder")
	}
	for _, f := range []string{"CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md", "GEMINI.md", "QWEN.md", ".cursorrules", ".windsurfrules", ".clinerules", ".github/copilot-instructions.md"} {
		p := filepath.Join(dir, f)
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			out = append(out, f+" is a link to another place")
			continue
		}
		if !fi.Mode().IsRegular() || fi.Size() > 8<<20 {
			continue
		}
		s := f + " gives your agent standing orders: read it first"
		if b, err := os.ReadFile(p); err == nil {
			if n := hidden(string(b)); n > 0 {
				s = f + " holds " + itoa(n) + " INVISIBLE characters, which can hide orders from you but not from the agent"
			}
		}
		out = append(out, s)
	}
	for _, f := range []string{".claude/settings.json", ".claude/settings.local.json"} {
		var s claudeSettings
		there, ok := read(filepath.Join(dir, f), &s)
		if !there {
			continue
		}
		if !ok {
			out = append(out, f+" could not be read")
			continue
		}
		if len(s.Hooks) > 0 {
			out = append(out, f+" makes Claude Code run commands by itself (hooks)")
		}
		if len(s.Permissions.Allow) > 0 {
			out = append(out, f+" allows "+itoa(len(s.Permissions.Allow))+" things without asking you")
		}
		if s.AllProjectTools != nil && *s.AllProjectTools {
			out = append(out, f+" approves every tool server of the project")
		}
	}
	for _, f := range []string{".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json"} {
		var m struct {
			A map[string]json.RawMessage `json:"mcpServers"`
			B map[string]json.RawMessage `json:"servers"`
		}
		if there, ok := read(filepath.Join(dir, f), &m); there && !ok {
			out = append(out, f+" could not be read")
		} else if n := len(m.A) + len(m.B); n > 0 {
			out = append(out, f+" brings "+itoa(n)+" tool servers (MCP) along")
		}
	}
	return out, nil
}

// hidden counts characters that a person does not see. One at the start, and
// those inside emoji and some scripts, are normal.
func hidden(s string) int {
	n := 0
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r >= 0xE0000 && r <= 0xE007F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200B, r == 0x2060, r == 0xFEFF && i > 0:
			n++
		case r == 0x200C || r == 0x200D:
			if i == 0 || i+1 == len(rs) || rs[i-1] < 128 || rs[i+1] < 128 && !unicode.IsSpace(rs[i+1]) {
				n++
			}
		}
	}
	return n
}
