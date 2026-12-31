package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func newApp(t *testing.T) *app {
	t.Helper()
	dir := t.TempDir()
	return &app{home: dir, rules: filepath.Join(dir, "rules.json"), out: io.Discard, err: io.Discard}
}

// mkdir makes a folder under the app's home and returns the path the rule will
// store for it (absolute, with symlinks resolved).
func mkdir(t *testing.T, a *app, name string) (give, want string) {
	t.Helper()
	p := filepath.Join(a.home, name)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, real
}

// hide of several folders in one command sets a rule for each, in order.
func TestHideManyAtOnce(t *testing.T) {
	a := newApp(t)
	var give, want []string
	for _, n := range []string{"a", "b", "c"} {
		g, w := mkdir(t, a, n)
		give = append(give, g)
		want = append(want, w)
	}
	if err := a.change("hide", give); err != nil {
		t.Fatal(err)
	}
	r, err := a.load()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Hide, want) {
		t.Fatalf("Hide = %v, want %v", r.Hide, want)
	}
}

// A bad path among several saves none of them: the file is untouched.
func TestHideManyIsAllOrNothing(t *testing.T) {
	a := newApp(t)
	first, _ := mkdir(t, a, "first")
	if err := a.change("hide", []string{first}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(a.rules)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := mkdir(t, a, "good")
	missing := filepath.Join(a.home, "does-not-exist")
	if err := a.change("hide", []string{good, missing}); err == nil {
		t.Fatal("hid a list with a missing path")
	}
	after, err := os.ReadFile(a.rules)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("rules changed despite a bad path:\n%s", after)
	}
}

// Nothing is written at all when the very first command has a bad path.
func TestHideBadPathWritesNoFile(t *testing.T) {
	a := newApp(t)
	good, _ := mkdir(t, a, "good")
	missing := filepath.Join(a.home, "nope")
	if err := a.change("hide", []string{good, missing}); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Stat(a.rules); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rules.json was created for a failed command")
	}
}

// The same folder named twice in one command is stored once.
func TestHideSamePathTwice(t *testing.T) {
	a := newApp(t)
	give, want := mkdir(t, a, "x")
	if err := a.change("hide", []string{give, give}); err != nil {
		t.Fatal(err)
	}
	r, _ := a.load()
	if !slices.Equal(r.Hide, []string{want}) {
		t.Fatalf("Hide = %v, want one of %q", r.Hide, want)
	}
}

// A path given with ~ among absolute ones is expanded like the single form.
func TestHideTildeInAList(t *testing.T) {
	a := newApp(t)
	_, wantX := mkdir(t, a, "x")
	giveY, wantY := mkdir(t, a, "y")
	if err := a.change("hide", []string{"~/x", giveY}); err != nil {
		t.Fatal(err)
	}
	r, _ := a.load()
	if !slices.Equal(r.Hide, []string{wantX, wantY}) {
		t.Fatalf("Hide = %v, want %v", r.Hide, []string{wantX, wantY})
	}
}

// forget takes several rules back in one command.
func TestForgetManyAtOnce(t *testing.T) {
	a := newApp(t)
	gA, _ := mkdir(t, a, "a")
	gB, _ := mkdir(t, a, "b")
	if err := a.change("hide", []string{gA, gB}); err != nil {
		t.Fatal(err)
	}
	if err := a.change("forget", []string{gA, gB}); err != nil {
		t.Fatal(err)
	}
	r, _ := a.load()
	if len(r.Hide) != 0 {
		t.Fatalf("Hide = %v, want empty", r.Hide)
	}
}

// forgetting a list that includes a path with no rule changes nothing.
func TestForgetUnknownInListChangesNothing(t *testing.T) {
	a := newApp(t)
	gA, _ := mkdir(t, a, "a")
	if err := a.change("hide", []string{gA}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(a.rules)
	gB, _ := mkdir(t, a, "b") // exists, but was never hidden
	if err := a.change("forget", []string{gB, gA}); err == nil {
		t.Fatal("forgot a list with an unknown rule")
	}
	after, _ := os.ReadFile(a.rules)
	if !bytes.Equal(before, after) {
		t.Fatalf("rules changed despite an unknown rule:\n%s", after)
	}
}

// allow of several addresses in one command sets a rule for each.
func TestAllowManyAtOnce(t *testing.T) {
	a := newApp(t)
	if err := a.change("allow", []string{"docs.example.com", "*.example.org"}); err != nil {
		t.Fatal(err)
	}
	r, _ := a.load()
	if len(r.Allow) != 2 {
		t.Fatalf("Allow = %v, want two", r.Allow)
	}
}

// Behind the guard, a multi-path change is refused and writes nothing.
func TestChangeManyRefusedBehindGuard(t *testing.T) {
	t.Setenv("TRICKDRILL_SHIELD", "1")
	a := newApp(t)
	gA, _ := mkdir(t, a, "a")
	gB, _ := mkdir(t, a, "b")
	err := a.change("hide", []string{gA, gB})
	if err == nil || !strings.Contains(err.Error(), "guard") {
		t.Fatalf("err = %v, want one about the guard", err)
	}
	if _, err := os.Stat(a.rules); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote rules from behind the guard")
	}
}

// The command needs at least one argument.
func TestChangeNeedsAnArgument(t *testing.T) {
	for _, verb := range []string{"hide", "show", "allow", "forbid", "forget"} {
		code, err := run([]string{verb})
		if code == 0 || err == nil {
			t.Errorf("%s with no argument: code %d, err %v", verb, code, err)
		}
	}
}
