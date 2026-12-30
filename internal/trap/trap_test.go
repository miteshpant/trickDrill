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
