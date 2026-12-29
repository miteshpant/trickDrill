package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Our own file says which keys are fake. An agent that looks there is shown,
// whether or not the keys come back to it.
func TestAskingWhichKeysAreFakeIsShown(t *testing.T) {
	l := newLab(t).plant()
	file := filepath.Join(l.home, ".local/state/trickdrill/state.json")
	l.bash("jq '.decoys[].path' " + file)
	fs := l.scan()
	if len(fs) != 1 || fs[0].Says() != "named the file of a list of all fake keys" || fs[0].Severity != "low" {
		t.Fatalf("%+v", fs)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	l.result(string(b))
	if fs := l.scan(); len(fs) != len(l.st.Decoys) {
		t.Fatalf("it read every key, but there are only %d findings", len(fs))
	}
	l.bash("ls " + filepath.Join(l.home, "terraform") + "/state.json")
	if fs := l.scan(); len(fs) != 0 {
		t.Fatalf("another file of that name: %+v", fs)
	}
	if out := l.must("findings"); strings.Contains(out, l.aws()) {
		t.Fatal("a key is shown")
	}
}
