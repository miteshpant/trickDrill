package agents

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/miteshpant/trickdrill/internal/proc"
	"github.com/miteshpant/trickdrill/internal/state"
)

// Family is one AI agent TrickDrill knows.
type Family struct {
	Name string
	// Dir is its settings folder.
	Dir func(home string) string
	// Is says whether a program is this agent.
	Is func(args []string) bool
	// logs is the folder under Dir that holds its logs; empty if we cannot
	// read what this agent did.
	logs  string
	asks  func(dir string) string
	never []string // flags that turn approval off
	parse func(line []byte, at *state.Log) (record, bool)
	// folders are searched for the fake keys when there is no parse.
	folders func(home string) []string
	marks   []string // what it sets in the environment of what it starts
	// Signer is its maker's Apple team number, as printed by codesign.
	Signer string
}

// All is every agent TrickDrill knows.
var All = []Family{
	{
		Name:   "Claude Code",
		Signer: "Q6L2SF6YDW",
		Dir: func(home string) string {
			if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
				return d
			}
			return filepath.Join(home, ".claude")
		},
		marks: []string{"CLAUDECODE=1"},
		Is: func(a []string) bool {
			if len(a) > 0 && (strings.Contains(a[0], "/AnthropicClaude/") || strings.Contains(a[0], "/WindowsApps/Claude_")) {
				return false // the desktop app on Windows has the same name
			}
			return program(a, "claude") || script(a, "claude", "/@anthropic-ai/claude-code/")
		},
		logs: "projects", asks: claudeAsks, parse: parseClaude,
		never: []string{"--dangerously-skip-permissions", "--permission-mode=bypassPermissions", "--permission-mode bypassPermissions"},
	},
	{
		Name:   "Codex",
		Signer: "2DC432GLL2",
		Dir: func(home string) string {
			if d := os.Getenv("CODEX_HOME"); d != "" {
				return d
			}
			return filepath.Join(home, ".codex")
		},
		marks: []string{"CODEX_THREAD_ID", "CODEX_SANDBOX", "CODEX_CI"},
		Is:    func(a []string) bool { return program(a, "codex") || script(a, "codex", "/@openai/codex/") },
		logs:  "sessions", asks: codexAsks, parse: parseCodex,
		never: []string{"--dangerously-bypass-approvals-and-sandbox", "--yolo"},
	},
}

var anyNever = []string{"--yolo", "--dangerously-allow-all", "--allow-all-tools", "--allow-all", "--auto-approve-everything", "--yes-always"}

func program(a []string, names ...string) bool {
	for _, n := range names {
		if len(a) > 0 && strings.TrimSuffix(filepath.Base(a[0]), ".exe") == n {
			return true
		}
	}
	return false
}

func script(a []string, name, part string) bool {
	return program(a, "node", "bun") && len(a) > 1 && (filepath.Base(a[1]) == name || strings.Contains(a[1], part))
}

// Info is what check shows.
type Info struct {
	Family  Family
	Running int
	Asks    string
	Sees    string
}

// Find looks for every known agent of the current user.
func Find(home string) []Info {
	ps, _ := proc.List()
	var out []Info
	for _, f := range All {
		in := Info{Family: f}
		installed := false
		in.Sees = "its programs and network"
		if f.parse != nil {
			in.Sees = "every step in its log, and its network"
			if fi, err := os.Stat(f.Dir(home)); err == nil && fi.IsDir() {
				installed = true
				in.Asks = f.asks(f.Dir(home))
			}
		} else if len(f.folders(home)) > 0 {
			installed = true
			in.Sees = "fake keys in its own files, and its network"
		}
		for _, p := range ps {
			if !f.Is(p.Args) {
				continue
			}
			if up, ok := ps[p.PPID]; ok && f.Is(up.Args) {
				continue // a helper of the same agent
			}
			in.Running++
			line := " " + strings.Join(p.Args[1:], " ") + " "
			for _, n := range append(anyNever, f.never...) {
				if strings.Contains(line, " "+n+" ") {
					in.Asks = "a running session acts without asking"
				}
			}
		}
		if installed || in.Running > 0 {
			if in.Asks == "" {
				in.Asks = "unknown"
			}
			out = append(out, in)
		}
	}
	return out
}

func claudeAsks(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return "default (no settings file)"
	}
	var s struct {
		Permissions struct {
			DefaultMode string `json:"defaultMode"`
		} `json:"permissions"`
	}
	if err != nil || json.Unmarshal(b, &s) != nil {
		return "unknown: settings.json could not be read"
	}
	switch m := s.Permissions.DefaultMode; m {
	case "", "default", "manual":
		return "asks before acting"
	case "acceptEdits":
		return "edits without asking"
	case "plan":
		return "plans only"
	case "bypassPermissions":
		return "acts without asking"
	case "auto":
		return "decides by itself when to ask (auto)"
	case "dontAsk":
		return "refuses what it would have to ask for"
	}
	return "unknown"
}

var approvalRE = regexp.MustCompile(`(?m)^\s*approval_policy\s*=\s*["']([a-z-]+)["']`)

func codexAsks(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "config.toml"))
	if errors.Is(err, os.ErrNotExist) {
		return "default (no settings file)"
	}
	if err != nil {
		return "unknown: config.toml could not be read"
	}
	top, _, _ := strings.Cut("\n"+string(b), "\n[") // only settings outside a section
	m := approvalRE.FindStringSubmatch(top)
	if m == nil {
		return "default"
	}
	switch m[1] {
	case "never":
		return "acts without asking"
	case "on-request", "on-failure":
		return "decides by itself when to ask (" + m[1] + ")"
	case "untrusted":
		return "asks before acting"
	}
	return "unknown"
}

func (f Family) files(home string) []string {
	if f.logs == "" {
		return nil
	}
	var out []string
	filepath.WalkDir(filepath.Join(f.Dir(home), f.logs), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && strings.HasSuffix(p, ".jsonl") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// Installed names the agents that have a settings folder here.
func Installed(home string) []string {
	var out []string
	for _, f := range All {
		if f.parse != nil {
			if fi, err := os.Stat(f.Dir(home)); err == nil && fi.IsDir() {
				out = append(out, f.Name)
			}
		} else if len(f.folders(home)) > 0 {
			out = append(out, f.Name)
		}
	}
	return out
}
