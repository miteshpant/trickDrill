//go:build !windows

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/rwp"
)

// typist answers as a person would.
type typist struct {
	key, wrong string
	yes        string
	said       []string
	onYes      func()
}

func (p *typist) say(s string) { p.said = append(p.said, s) }
func (p *typist) secret(s string) error {
	p.key = regexp.MustCompile(`(\w{4}-){3}\w{4}`).FindString(s)
	return nil
}
func (p *typist) ask(q string, hidden bool) (string, error) {
	p.said = append(p.said, q)
	if hidden {
		if p.wrong != "" {
			return p.wrong, nil
		}
		return p.key, nil
	}
	if p.onYes != nil {
		p.onYes()
	}
	return p.yes, nil
}

func folder(t *testing.T, content string) (string, func() string) {
	dir := t.TempDir()
	f := filepath.Join(dir, ".env")
	os.WriteFile(f, []byte(content), 0o644)
	return f, func() string {
		es, _ := os.ReadDir(dir)
		var ns []string
		for _, e := range es {
			ns = append(ns, e.Name())
		}
		return strings.Join(ns, " ")
	}
}

func TestLockUnlockLockAgain(t *testing.T) {
	t.Parallel()
	const text = "A=1\nKEY=\"-----BEGIN\nx\n\"\r\n\x00\xff"
	f, ls := folder(t, text)
	p := &typist{yes: "y"}
	l := &locker{who: p}
	if err := l.lock(f); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f + locked)
	if ls() != ".env.rwp" || !rwp.IsRWP(b) || bytes.Contains(b, []byte("BEGIN")) || bytes.Contains(b, []byte(".env")) {
		t.Fatal(ls())
	}
	if fi, _ := os.Stat(f + locked); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
	if err := l.unlock(f + locked); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(f)
	if fi, _ := os.Stat(f); string(got) != text || fi.Mode().Perm() != 0o600 || ls() != ".env .env.rwp" {
		t.Fatalf("%q %s", got, ls())
	}
	if err := l.unlock(f); err == nil {
		t.Error("wrote over a readable file")
	}
	key := p.key
	os.WriteFile(f, []byte("A=2"), 0o600)
	if err := l.lock(f); err != nil || p.key != key || ls() != ".env.rwp" {
		t.Fatal(err, ls())
	}
	if err := l.unlock(f); err != nil {
		t.Fatal(err)
	}
	if got, _ = os.ReadFile(f); string(got) != "A=2" {
		t.Errorf("%q", got)
	}
}

func TestLockChangesNothingWithoutKeyAndYes(t *testing.T) {
	t.Parallel()
	for _, p := range []*typist{{yes: ""}, {yes: "n"}, {yes: "y", wrong: "0000-0000-0000-0000"}, {yes: "y", wrong: "short"}} {
		f, ls := folder(t, "A=1")
		if err := (&locker{who: p}).lock(f); err == nil || ls() != ".env" {
			t.Error(err, ls())
		}
	}
	// Nor does a wrong key replace the older one.
	f, ls := folder(t, "A=1")
	p := &typist{yes: "y"}
	(&locker{who: p}).lock(f)
	was, _ := os.ReadFile(f + locked)
	os.WriteFile(f, []byte("A=2"), 0o600)
	p.wrong = "0000-0000-0000-0000"
	err := (&locker{who: p}).lock(f)
	if now, _ := os.ReadFile(f + locked); err == nil || !bytes.Equal(now, was) || ls() != ".env .env.rwp" {
		t.Error(err, ls())
	}
}

// An editor that saves while it asks loses nothing.
func TestLockWhileAnEditorSaves(t *testing.T) {
	t.Parallel()
	f, ls := folder(t, "A=1")
	p := &typist{yes: "y", onYes: func() { os.WriteFile(f, []byte("A=2"), 0o600) }}
	if err := (&locker{who: p}).lock(f); err == nil {
		t.Error("no word about it")
	}
	if b, _ := os.ReadFile(f); string(b) != "A=2" || ls() != ".env .env.rwp" {
		t.Errorf("%q %s", b, ls())
	}
	// By another file put in its place.
	f, ls = folder(t, "A=1")
	p.onYes = func() { os.WriteFile(f+"~", []byte("A=1"), 0o600); os.Rename(f+"~", f) }
	if err := (&locker{who: p}).lock(f); err == nil || ls() != ".env .env.rwp" {
		t.Error(err, ls())
	}
	// Right after it was taken aside.
	f, ls = folder(t, "A=1")
	p.onYes = nil
	l := &locker{who: p, step: func(s string) {
		if s == "aside" {
			os.WriteFile(f, []byte("A=3"), 0o600)
		}
	}}
	if err := l.lock(f); err == nil || ls() != ".env .env.rwp" {
		t.Error(err, ls())
	}
	// Someone puts a file where the locked one goes.
	f, _ = folder(t, "A=1")
	p.onYes = func() { os.WriteFile(f+locked, []byte("theirs"), 0o600) }
	err := (&locker{who: p}).lock(f)
	a, _ := os.ReadFile(f)
	b, _ := os.ReadFile(f + locked)
	if err == nil || string(a) != "A=1" || string(b) != "theirs" {
		t.Error(err, string(a), string(b))
	}
}

// Whatever moment it is killed in, the content is there.
func TestLockKilled(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"written", "placed", "aside"} {
		f, _ := folder(t, "A=1")
		p := &typist{yes: "y"}
		func() {
			defer func() { recover() }()
			l := &locker{who: p, step: func(s string) {
				if s == when {
					panic("killed")
				}
			}}
			l.lock(f)
		}()
		found := false
		filepath.WalkDir(filepath.Dir(f), func(p string, _ os.DirEntry, _ error) error {
			if b, _ := os.ReadFile(p); string(b) == "A=1" {
				found = true
			}
			return nil
		})
		if !found {
			t.Error(when)
		}
		if when == "placed" { // can be done again
			if err := (&locker{who: p}).lock(f); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestLockRefuses(t *testing.T) {
	f, ls := folder(t, "A=1")
	dir := filepath.Dir(f)
	os.Symlink(f, filepath.Join(dir, "link"))
	os.WriteFile(filepath.Join(dir, "two"), nil, 0o600)
	os.Link(filepath.Join(dir, "two"), filepath.Join(dir, "second"))
	os.WriteFile(filepath.Join(dir, "big"), make([]byte, lockSize+1), 0o600)
	os.WriteFile(filepath.Join(dir, "x.rwp"), nil, 0o600)
	was := ls()
	for _, n := range []string{"link", "two", "big", "x.rwp", "none", "."} {
		if err := (&locker{who: &typist{yes: "y"}}).lock(filepath.Join(dir, n)); err == nil {
			t.Error("locked", n)
		}
	}
	if ls() != was {
		t.Error(ls())
	}
	t.Setenv("TRICKDRILL_SHIELD", "1")
	if err := (&app{}).lockCommand("lock", f); err == nil || !strings.Contains(err.Error(), "guard") {
		t.Error(err)
	}
}

type other struct{ fileKey }

func (o other) Wrap(dek []byte) (rwp.Recipient, error) {
	r, err := o.fileKey.Wrap(dek)
	r.Type = "pbkdf2-sha256-9999m"
	return r, err
}

func TestLockedFileChanged(t *testing.T) {
	t.Parallel()
	k := newKey()
	seal := func(ws ...rwp.Wrapper) []byte {
		var b bytes.Buffer
		if err := rwp.Encrypt(&b, strings.NewReader("A=1"), rwp.EncryptOptions{Policy: "p", Recipients: ws}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	good := seal(k)
	if b, err := openLocked(good, k); err != nil || string(b) != "A=1" {
		t.Fatal(err)
	}
	if _, err := openLocked(good, newKey()); !errors.Is(err, errKey) {
		t.Error(err)
	}
	step := 1
	if len(good) > 40 {
		step = len(good) / 40
	}
	for i := 0; i < len(good); i += step {
		b := bytes.Clone(good)
		b[i] ^= 1
		if _, err := openLocked(b, k); err == nil {
			t.Error("took a change at", i)
		}
	}
	for n := range 3 {
		if _, err := openLocked(good[:len(good)-1-n*9], k); err == nil {
			t.Error("took a cut file")
		}
	}
	for _, b := range [][]byte{seal(k, k), seal(other{k}), nil, []byte("RWP")} { // refused before any work
		if ours(b) == nil {
			t.Error("took it")
		}
	}
	if _, err := io.ReadAll(bytes.NewReader(good)); err != nil {
		t.Fatal(err)
	}
}

func TestKeyAsTyped(t *testing.T) {
	t.Parallel()
	k := newKey()
	for _, s := range []string{k.String(), strings.ToUpper(k.String()), " " + string(k) + "\t", strings.ReplaceAll(k.String(), "-", " ")} {
		if got, err := readKey(s); err != nil || got != k {
			t.Error(s, err)
		}
	}
	if got, _ := readKey("OoIl-0000-0000-0000"); got != "0011000000000000" {
		t.Error(got)
	}
	if newKey() == k {
		t.Error("not by chance")
	}
}

// A folder's own git settings start nothing, and git's history is looked into.
func TestLockAsksGit(t *testing.T) {
	t.Parallel()
	f, _ := folder(t, "A=1")
	dir := filepath.Dir(f)
	git := func(args ...string) {
		c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=a", "-c", "user.email=a@example.com"}, args...)...)
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", args, b)
		}
	}
	says := func() string { return strings.Join(stays(f), "\n") }
	git("init", "-q")
	if s := says(); strings.Contains(s, "history") || !strings.Contains(s, "*.rwp") {
		t.Error(s)
	}
	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*.rwp\n"), 0o600)
	git("add", ".")
	git("commit", "-qm", "x")
	if s := says(); !strings.Contains(s, "is in git") || strings.Contains(s, "*.rwp") {
		t.Error(s)
	}
	git("rm", "-q", "--cached", ".env")
	git("commit", "-qm", "y")
	if s := says(); !strings.Contains(s, "history") {
		t.Error(s)
	}
	// The trap: a file is missing, and fetching it would start a program.
	mark := filepath.Join(dir, "started")
	b, _ := exec.Command("git", "-C", dir, "rev-parse", "HEAD:.gitignore").Output()
	id := strings.TrimSpace(string(b))
	for _, a := range [][]string{{"core.repositoryformatversion", "1"}, {"extensions.partialClone", "origin"}, {"remote.origin.url", dir}, {"remote.origin.promisor", "true"}, {"remote.origin.uploadpack", "touch '" + mark + "'; false;"}} {
		git("config", a[0], a[1])
	}
	git("update-index", "--skip-worktree", ".gitignore")
	os.Remove(filepath.Join(dir, ".gitignore"))
	os.Remove(filepath.Join(dir, ".git", "objects", id[:2], id[2:]))
	exec.Command("git", "-C", dir, "check-ignore", "-q", "x").Run()
	if _, err := os.Stat(mark); err != nil {
		t.Log("this git does not fall for it") // nothing to prove then
	}
	os.Remove(mark)
	says()
	if _, err := os.Stat(mark); err == nil {
		t.Error("git started the folder's program")
	}
}
