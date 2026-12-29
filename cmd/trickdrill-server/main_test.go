package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("RUN_SERVER") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func command(t *testing.T, dir string, args ...string) *exec.Cmd {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	c := exec.CommandContext(ctx, os.Args[0], args...)
	c.Dir, c.Env = dir, append(os.Environ(), "RUN_SERVER=1", "TRICKDRILL_ADMIN_TOKEN=")
	return c
}

// starts runs it until it answers, and gives what it said.
func starts(t *testing.T, dir, addr string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	c := command(t, dir, append(args, "--listen", addr)...)
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	up := false
	for range 100 {
		if r, err := http.Get("http://" + addr + "/login"); err == nil {
			r.Body.Close()
			up = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	c.Process.Kill()
	c.Wait()
	if !up {
		t.Fatalf("it did not start: %s", out.String())
	}
	return out.String()
}

func TestPortInUseMakesNoToken(t *testing.T) {
	dir := t.TempDir()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	out, err := command(t, dir, "--listen", busy.Addr().String()).CombinedOutput()
	if err == nil || strings.Contains(string(out), "tdu_") {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, dataFolder)); !os.IsNotExist(err) {
		t.Fatal("a data folder was made")
	}
	m := regexp.MustCompile(`trickdrill-server --listen (127\.0\.0\.1:82\d\d)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no command to use instead: %s", out)
	}
	first := starts(t, dir, string(m[1])) // what it advises works, and now the token is shown
	if !strings.Contains(first, "tdu_") {
		t.Fatal(first)
	}
	later := starts(t, dir, string(m[1]))
	if strings.Contains(later, "tdu_") || !strings.Contains(later, "trickdrill-server --new-admin-token") || !strings.Contains(later, dataFolder) {
		t.Fatal(later)
	}
	if out, err := command(t, dir, "--new-admin-token", "--listen", busy.Addr().String()).CombinedOutput(); err != nil || !strings.HasPrefix(string(out), "tdu_") {
		t.Fatalf("a new token while the port is in use: %v %s", err, out)
	}
}

func TestBusyPortKeepsTheDataOption(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	out, _ := command(t, t.TempDir(), "--data", "my data", "--listen", busy.Addr().String()).CombinedOutput()
	if !strings.Contains(string(out), `trickdrill-server --data "my data" --listen `) {
		t.Fatalf("%s", out)
	}
}
