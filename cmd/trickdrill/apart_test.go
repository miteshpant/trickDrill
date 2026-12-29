package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The watcher and the server never hold anything that blocks or encrypts files.
func TestWatcherHoldsNoShield(t *testing.T) {
	for _, program := range []string{".", "../trickdrill-server"} {
		out, err := exec.Command("go", "list", "-deps", program).Output()
		if err != nil || !strings.Contains(string(out), "trickdrill/internal/state") {
			t.Fatal(err)
		}
		for _, p := range strings.Fields(string(out)) {
			if strings.Contains(p, "shield") || strings.Contains(p, "rewrap") {
				t.Errorf("%s holds %s", program, p)
			}
		}
	}
}
