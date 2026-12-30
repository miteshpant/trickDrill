package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/trickdrill/internal/state"
)

func TestReachAndItsChanges(t *testing.T) {
	l := newLab(t).plant()
	l.write(".ssh/id_rsa", "REALSECRET")
	out := l.must("reach")
	if !strings.Contains(out, "Claude Code: 3 of 10") || !strings.Contains(out, "~/.ssh/id_rsa") || strings.Contains(out, "REALSECRET") {
		t.Fatal(out)
	}
	a := &app{home: l.home, owner: "ana", machine: "m", store: state.Store{Dir: filepath.Join(l.home, ".local/state/trickdrill")}}
	look := func() (n int) {
		l.edit(func(s *state.State) { n = len(a.reachChanged(s)) })
		return n
	}
	if look() != 0 || look() != 0 {
		t.Fatal("the first look is not a change")
	}
	l.write(".claude/settings.json", `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	if look() != 1 || look() != 0 {
		t.Fatal("a change should be told once")
	}
	os.Remove(filepath.Join(l.home, ".claude/settings.json"))
	if look() != 0 {
		t.Fatal("less is not worse")
	}
	if out := l.must("findings"); !strings.Contains(out, "can reach more than before") || !strings.Contains(out, "in the agent's settings") {
		t.Fatal(out)
	}
	st, web, _ := l.serve()
	code, _ := st.NewCode("ana@example.com")
	l.must("join", web.URL, code)
	l.must("leave")
	ls, _ := st.Snapshot()
	if len(ls[0].Agents) != 1 || len(ls[0].Agents[0].Reach) != 2 || ls[0].Agents[0].Reach[0].ID != "nobox" {
		t.Fatalf("%+v", ls[0].Agents)
	}
}

// TestAgentsCommand: the roster lists each known agent it finds and the assets
// that agent could reach, and ends with the by-name count.
func TestAgentsCommand(t *testing.T) {
	l := newLab(t).plant()
	l.write(".claude/settings.json", `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	out := l.must("agents")
	if !strings.Contains(out, "Claude Code") {
		t.Fatalf("agent not listed: %s", out)
	}
	if !strings.Contains(out, "Can reach") {
		t.Fatalf("assets the agent can reach are not shown: %s", out)
	}
	if !strings.Contains(out, "agents are known by name") {
		t.Fatalf("missing the roster footer: %s", out)
	}
}

func (l *lab) write(name, s string) {
	l.t.Helper()
	p := filepath.Join(l.home, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		l.t.Fatal(err)
	}
}
