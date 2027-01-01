package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// standInAgent writes an executable named claude onto the PATH so LookPath and
// the plan can find it. It is never run; containerize only reads its path.
func standInAgent(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// project makes a throwaway project (not under home) with a secret file in it,
// and changes into it, the way a person runs the command from their project.
func project(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(dir, "invoicer")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".env"), []byte("S=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)
	return proj
}

func TestContainerizePrintsAFencedDockerCommand(t *testing.T) {
	var out, errw bytes.Buffer
	home := t.TempDir()
	a := &app{home: home, rules: filepath.Join(home, "rules.json"), out: &out, err: &errw}
	standInAgent(t)
	proj := project(t)

	code, err := a.containerize([]string{"--image", "node:20", "--", "claude", "-p", "fix the bug"})
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v\n%s", code, err, errw.String())
	}
	line := out.String()
	for _, must := range []string{
		"docker run", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--network none", "node:20",
		"-v " + proj + ":" + proj,
		"-v /dev/null:" + filepath.Join(proj, ".env") + ":ro", // the secret file is masked
	} {
		if !strings.Contains(line, must) {
			t.Errorf("printed command misses %q:\n%s", must, line)
		}
	}
	// the agent and its argument come last
	if !strings.Contains(line, "claude -p 'fix the bug'") {
		t.Errorf("agent command not rendered as expected:\n%s", line)
	}
}

func TestContainerizeNeedsAnImage(t *testing.T) {
	var out, errw bytes.Buffer
	home := t.TempDir()
	a := &app{home: home, rules: filepath.Join(home, "rules.json"), out: &out, err: &errw}
	standInAgent(t)
	project(t)
	if code, err := a.containerize([]string{"--", "claude"}); err == nil || code == 0 {
		t.Error("expected an error without --image")
	}
	if out.Len() != 0 {
		t.Error("nothing should be printed without an image:", out.String())
	}
}

func TestContainerizeNeedsAnAgent(t *testing.T) {
	var out, errw bytes.Buffer
	home := t.TempDir()
	a := &app{home: home, rules: filepath.Join(home, "rules.json"), out: &out, err: &errw}
	project(t)
	if code, err := a.containerize([]string{"--image", "node:20"}); err == nil || code == 0 {
		t.Error("expected an error with no agent to start")
	}
}
