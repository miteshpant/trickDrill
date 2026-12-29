package uplink

import "testing"

func TestSlashes(t *testing.T) {
	for in, want := range map[string]string{`C:\Users\Ana Lee\.npmrc.bak`: "C:/Users/Ana Lee/.npmrc.bak", `/home/a\b/x`: `/home/a\b/x`, "": ""} {
		if got := slashes(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
