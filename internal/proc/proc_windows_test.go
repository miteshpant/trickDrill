package proc

import (
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

func TestWindowsList(t *testing.T) {
	c := exec.Command("ping", "-n", "8", "127.0.0.1")
	c.Env = append(os.Environ(), "TRICKDRILL_TEST=a value")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	time.Sleep(300 * time.Millisecond)
	m, err := List()
	if err != nil {
		t.Fatal(err)
	}
	p := m[c.Process.Pid]
	if p.PPID != os.Getpid() || p.Program() != "PING" && p.Program() != "ping" || p.Start == "" || !slices.Equal(p.Args[1:], []string{"-n", "8", "127.0.0.1"}) {
		t.Fatalf("%+v", p)
	}
	if e := Env([]int{c.Process.Pid})[c.Process.Pid]; !slices.Contains(e, "TRICKDRILL_TEST=a value") {
		t.Fatalf("%d settings, not ours", len(e))
	}
	if at, ok := SignedIn(); !ok || at.After(time.Now()) {
		t.Fatal(at, ok)
	}
}
