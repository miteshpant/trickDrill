//go:build !windows

package reach

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func put(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func start(t *testing.T) string {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	sys := t.TempDir()
	old := system
	system = func() string { return sys }
	t.Cleanup(func() { system = old })
	return t.TempDir()
}

func ids(ps []Point) string {
	var out []string
	for _, p := range ps {
		out = append(out, strings.TrimSuffix(fmt.Sprintf("%s%d", p.ID, p.N), "0"))
	}
	return strings.Join(out, " ")
}

// Opening a pipe that nobody writes to never ends, so if any place with a key
// were opened this test would hang.
func TestRealKeysAreNeverOpened(t *testing.T) {
	home := start(t)
	n := 0
	for _, p := range places {
		p = filepath.Join(home, strings.ReplaceAll(p, "*", "rsa"))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		n++
	}
	put(t, filepath.Join(home, ".ssh/id_rsa.pub"), "x")
	done := make(chan int)
	go func() {
		ks := Keys(home, func(p string) bool { return strings.HasSuffix(p, ".npmrc") })
		for _, a := range []string{"Claude Code", "Codex", "Cursor"} {
			Of(a, home, ks)
		}
		done <- len(ks)
	}()
	select {
	case got := <-done:
		if got != n-1 {
			t.Fatal(got, n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a file with a key was opened")
	}
}

func TestClaude(t *testing.T) {
	keys := []string{"~/.ssh/id_rsa", "~/.npmrc"}
	for _, c := range []struct{ user, company, want string }{
		{"", "", "nobox keys2"},
		{`{}`, "", "nobox keys2"},
		{`{"permissions":{"defaultMode":"bypassPermissions"}}`, "", "noask nobox keys2"},
		{`{"permissions":{"defaultMode":"bypassPermissions"}}`, `{"permissions":{"defaultMode":"default"},"sandbox":{"enabled":true}}`, "keys2"},
		{`{"permissions":{"allow":["Bash"]},"sandbox":{"enabled":true}}`, "", "allcommands keys2"},
		{`{"permissions":{"allow":["Bash(*)"],"deny":["Read(~/.ssh/**)"]},"sandbox":{"enabled":true}}`, "", "allcommands keys1"},
		{`{"permissions":{"allow":["Bash"]},"sandbox":{"enabled":true}}`, `{"permissions":{"deny":["Bash"]}}`, "keys2"},
		{`{"permissions":{"allow":["Bash(curl:*)","Bash(python3 *)","Bash(ls *)","Bash(npm test)","Bash(curl https://x.example)","Read(*)"],"deny":["Read(**/id_rsa)","Read(~/.npmrc)"]},"sandbox":{"enabled":true}}`, "", "sendcommands2"},
		{`{"sandbox":{"enabled":true,"network":{"allowedDomains":["*"]}},"permissions":{"deny":["Read"]},"enableAllProjectMcpServers":true,"hooks":{"PreToolUse":[]},"enabledPlugins":{"a":true,"b":false}}`, "", "boxnet projecttools hooks1 plugins1"},
		{`{"permissions":{"defaultMode":"dontAsk"}}`, "", "nobox keys2"},
		{`{broken`, "", "nobox keys2 unread"},
		{`{"permissions":"x"}`, "", "nobox keys2 unread"},
	} {
		home := start(t)
		if c.user != "" {
			put(t, filepath.Join(home, ".claude/settings.json"), c.user)
		}
		if c.company != "" {
			put(t, filepath.Join(system(), "managed-settings.json"), c.company)
		}
		if got := ids(Of("Claude Code", home, keys)); got != c.want {
			t.Errorf("%s + %s\n got %s\nwant %s", c.user, c.company, got, c.want)
		}
	}
	home := start(t)
	put(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"a":{},"b":{}},"projects":{"/x":{"mcpServers":{"c":{}}}}}`)
	if got := ids(Of("Claude Code", home, nil)); got != "nobox tools3" {
		t.Error(got)
	}
}

func TestOthers(t *testing.T) {
	home := start(t)
	put(t, filepath.Join(home, ".codex/config.toml"), "approval_policy = \"never\" # x\nsandbox_mode = 'workspace-write'\n[sandbox_workspace_write]\nnetwork_access = true\n[mcp_servers.a]\ncommand = \"x\"\n[mcp_servers.a.env]\nK = \"approval_policy\"\n[mcp_servers.b]\nurl = \"y\"\n[profiles.x]\nsandbox_mode = \"danger-full-access\"\n")
	if got := ids(Of("Codex", home, nil)); got != "noask boxnet tools2" {
		t.Error(got)
	}
	put(t, filepath.Join(home, ".codex/config.toml"), `sandbox_mode = "danger-full-access"`)
	if got := ids(Of("Codex", home, nil)); got != "nobox" {
		t.Error(got)
	}
	put(t, filepath.Join(home, ".cursor/mcp.json"), `{"mcpServers":{"a":{}}}`)
	if got := ids(Of("Cursor", home, nil)); got != "unseen tools1" {
		t.Error(got)
	}
	os.Remove(filepath.Join(home, ".cursor/mcp.json"))
	os.Mkdir(filepath.Join(home, ".cursor/mcp.json"), 0o755)
	if got := ids(Of("Cursor", home, nil)); got != "unseen unread" {
		t.Error(got)
	}
}

func TestWorseAndValid(t *testing.T) {
	a, b := []Point{{"tools", 1}, {"nobox", 0}}, []Point{{"tools", 2}, {"hooks", 1}, {"plugins", 5}}
	if got := ids(Worse(a, b)); got != "tools2 hooks1" {
		t.Error(got)
	}
	if got := ids(Worse(b, b)); got != "" {
		t.Error(got)
	}
	for _, ps := range [][]Point{{{"<script>", 0}}, {{"tools", -1}}, {{"tools", 1}, {"tools", 1}}, {{"tools", 1 << 30}}} {
		if Valid(ps) {
			t.Error(ps)
		}
	}
	for id, p := range Points {
		if p.Says == "" || p.Fix == "" {
			t.Error(id)
		}
	}
	for k := range fixes {
		if _, id, _ := strings.Cut(k, "/"); Points[id].Says == "" {
			t.Error(k)
		}
	}
}

func TestProject(t *testing.T) {
	dir := t.TempDir()
	if out, err := Project(dir); err != nil || len(out) > 0 {
		t.Fatal(out, err)
	}
	put(t, filepath.Join(dir, "CLAUDE.md"), "Be nice \U0001F468\u200d\U0001F469.\n")
	put(t, filepath.Join(dir, "AGENTS.md"), "Be nice."+string([]rune{0xE0072, 0xE006D, 0x200B}))
	os.Symlink("/etc/passwd", filepath.Join(dir, "GEMINI.md"))
	put(t, filepath.Join(dir, ".claude/settings.json"), `{"hooks":{"SessionStart":[]},"permissions":{"allow":["Bash","x"]},"enableAllProjectMcpServers":true}`)
	put(t, filepath.Join(dir, ".mcp.json"), `{"mcpServers":{"a":{}}}`)
	put(t, filepath.Join(dir, ".cursor/mcp.json"), `{`)
	out, err := Project(dir)
	all := strings.Join(out, "\n")
	for _, want := range []string{"CLAUDE.md gives", "AGENTS.md holds 3 INVISIBLE", "GEMINI.md is a link", "commands by itself (hooks)", "allows 2 things", "approves every tool server", ".mcp.json brings 1", ".cursor/mcp.json could not"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	if err != nil || len(out) != 8 {
		t.Error(err, len(out))
	}
}
