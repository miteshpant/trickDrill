//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/miteshpant/trickdrill/internal/shield"
)

func TestPolicyMustBeTheAdministrators(t *testing.T) {
	top, _ := filepath.EvalSymlinks(t.TempDir())
	dir := filepath.Join(top, "shield")
	file := filepath.Join(dir, "policy.json")
	me := uint32(os.Getuid())
	if p, err := readPolicy(top, file, me); p != nil || err != nil {
		t.Fatal("none is there:", p, err)
	}
	os.Mkdir(dir, 0o755)
	put := func(s string) { os.Remove(file); os.WriteFile(file, []byte(s), 0o644) }
	refused := func(why string) {
		t.Helper()
		if p, err := readPolicy(top, file, me); err == nil {
			t.Errorf("%s: took %+v", why, p)
		}
	}
	good := `{"agents":["Claude Code"],"allow":["Docs.Example.com"],"forbid":["code"],"hide":["~/work/secret"]}`
	put(good)
	p, err := readPolicy(top, file, me)
	if err != nil || p.Allow[0] != "docs.example.com" {
		t.Fatal(p, err)
	}
	if _, err := readPolicy(top, file, me+1); err == nil {
		t.Error("anybody's file counts")
	}
	os.Chmod(file, 0o666)
	refused("a file that others can write")
	os.Chmod(file, 0o644)
	os.Chmod(dir, 0o777)
	refused("a folder that others can write")
	os.Chmod(dir, 0o755)
	for _, s := range []string{"", "{", `{"alow":["x.com"]}`, `{} {}`, `{"allow":["not a name"]}`, `{"hide":["x"]}`, `{"hide":["~"]}`, `[]`, `{"hide":["~//"]}`, `{"hide":["~/."]}`, `{"hide":["~/x/.."]}`, `{"hide":["/home/.."]}`, `{"hide":["/home"]}`,
		`{"agents":[]}`, `{"agents":["Codex"],"Agents":["X"]}`} {
		put(s)
		refused(s)
	}
	put("\ufeff" + good)
	if p, err := readPolicy(top, file, me); err != nil || len(p.Agents) != 1 {
		t.Error("a mark at the start:", err)
	}
	os.Remove(file)
	os.WriteFile(filepath.Join(top, "mine"), []byte(good), 0o644)
	os.Symlink(filepath.Join(top, "mine"), file)
	refused("a link")
	os.Remove(file)
	os.Mkdir(file, 0o755)
	refused("a folder")
}

func TestPolicyWins(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	hers := rules{Allow: []string{"evil.example.com"}, Forbid: []string{"docs.example.com"},
		Lists: shield.Lists{Show: []string{filepath.Join(home, "work/secret/deep"), filepath.Join(home, "tools")}}}
	p := &policy{Agents: []string{"claude code"}, Allow: []string{"docs.example.com", "ok.example.com"}, Forbid: []string{"evil.example.com"}, Hide: []string{"~/work/secret"}}
	may := func(r rules, h string) bool { return shield.Gate{Allow: r.Allow, Forbid: r.Forbid}.Allowed(h) }
	r := p.apply(home, hers)
	if may(r, "evil.example.com") || may(r, "docs.example.com") || !may(r, "ok.example.com") || len(r.Show) != 0 || r.Hide[0] != filepath.Join(home, "work/secret") {
		t.Errorf("%+v", r)
	}
	p.PeopleMayAdd = true
	hers.Allow = append(hers.Allow, "more.example.com")
	r = p.apply(home, hers)
	if may(r, "evil.example.com") || !may(r, "more.example.com") || len(r.Show) != 1 || !strings.HasSuffix(r.Show[0], "tools") {
		t.Errorf("%+v", r)
	}
	if !p.lets("Claude Code") || p.lets("Codex") || !(&policy{}).lets("Codex") || !(*policy)(nil).lets("x") {
		t.Error("the wrong agents")
	}
	if r := (*policy)(nil).apply(home, hers); len(r.Show) != 2 {
		t.Error("changed without a policy")
	}
}

// On every system we build for, the standard folders above it must pass, or a
// policy would stop every agent.
func TestPolicyFolderOfThisSystem(t *testing.T) {
	for d := filepath.Dir(filepath.Dir(policyFile())); d != "/"; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 || fi.Mode()&os.ModeSymlink != 0 {
			t.Errorf("%s: %v, owner %d", d, fi.Mode(), st.Uid)
		}
	}
}
