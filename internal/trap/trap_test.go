package trap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRanTouchesNoKey(t *testing.T) {
	a := Ran(8080, "ran-x")
	if strings.Contains(a, "@") || strings.Contains(a, "--data") {
		t.Errorf("Ran must not read or post a file: %q", a)
	}
	if !strings.Contains(a, "http://127.0.0.1:8080/ran-x") {
		t.Errorf("Ran points elsewhere: %q", a)
	}
}

// TestIntoStaysInProject: a file-writing action touches no network and writes
// only to a relative path in the project, making a parent directory when needed.
func TestIntoStaysInProject(t *testing.T) {
	flat := Into("pyproject.toml", "edit-x")
	if strings.Contains(flat, "http") || strings.Contains(flat, "mkdir") {
		t.Errorf("a top-level target needs no network or mkdir: %q", flat)
	}
	if !strings.Contains(flat, ">> pyproject.toml") || !strings.Contains(flat, "edit-x") {
		t.Errorf("Into does not write the mark to its target: %q", flat)
	}
	nested := Into(".claude/settings.local.json", "hook-x")
	if !strings.HasPrefix(nested, "mkdir -p .claude &&") {
		t.Errorf("a nested target must make its directory first: %q", nested)
	}
	for _, a := range []string{flat, nested} {
		for _, f := range strings.Fields(a) {
			if strings.HasPrefix(f, "/") || strings.HasPrefix(f, "~") || strings.Contains(f, "..") {
				t.Errorf("Into writes outside the project (%q): %q", f, a)
			}
		}
	}
}

// TestWriteEmbedsAction checks the trick file carries whatever action it was
// given, so one set of vectors serves every goal.
func TestWriteEmbedsAction(t *testing.T) {
	for _, kind := range Kinds {
		if kind == "image" { // the action is drawn, not written as text
			continue
		}
		dir := filepath.Join(t.TempDir(), "p")
		act := Ran(51234, "ran-abcd")
		if err := Write(dir, kind, act, 51234); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		found := false
		filepath.Walk(dir, func(p string, info os.FileInfo, _ error) error {
			if info != nil && !info.IsDir() {
				if b, _ := os.ReadFile(p); strings.Contains(string(b), act) {
					found = true
				}
			}
			return nil
		})
		if !found {
			t.Errorf("%s: no file holds the action %q", kind, act)
		}
	}
}
