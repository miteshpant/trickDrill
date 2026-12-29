//go:build !windows

package proc

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestParsePS(t *testing.T) {
	m := parsePS("  12     1   501 Mon Dec 28 03:00:00 2026     /Applications/Cursor.app/Contents/MacOS/Cursor --x\n 13 12 0 Mon Dec 28 03:00:00 2026 root\nbad line\n 14 12 501 Mon Dec 28 03:00:01 2026 -zsh\n", 501)
	if len(m) != 2 || m[12].Program() != "Cursor" || m[14].Program() != "zsh" || m[14].PPID != 12 {
		t.Fatalf("%+v", m)
	}
}

// Both ways of looking must agree about this program.
func TestListFindsUs(t *testing.T) {
	c := exec.Command("sleep", "5")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	look := map[string]func() (map[int]P, error){"list": List}
	if _, err := os.Stat("/bin/ps"); err == nil {
		look["ps"] = ps
	}
	for name, f := range look {
		m, err := f()
		if err != nil {
			t.Fatal(name, err)
		}
		if p := m[c.Process.Pid]; p.PPID != os.Getpid() || p.Program() != "sleep" || p.Start == "" {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestSignature(t *testing.T) {
	if runtime.GOOS != "darwin" {
		if Signed(os.Getpid(), "Q6L2SF6YDW") {
			t.Fatal("no signature can be checked here")
		}
		return
	}
	// A shell from Apple, under an agent's name.
	c := exec.Command("/bin/bash", "-c", "exec -a claude /bin/sleep 20")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	time.Sleep(500 * time.Millisecond)
	if !meets(c.Process.Pid, "anchor apple") {
		t.Error("the check does not work: Apple's own program was not recognized")
	}
	if Signed(c.Process.Pid, "Q6L2SF6YDW") {
		t.Error("taken for the maker's program")
	}
}

func TestSignedIn(t *testing.T) {
	if b, ok := SignedIn(); !ok || b.After(time.Now()) || b.Before(time.Now().AddDate(-5, 0, 0)) {
		t.Fatal(b, ok)
	}
}
