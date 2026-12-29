package main

import (
	"encoding/xml"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var odd = `/a b/"q"/%h/$HOME/<x>&'\n/trickdrill`

func TestServiceFilesAreEscaped(t *testing.T) {
	env := [][2]string{{"TRICKDRILL_HOME", odd}}
	u, err := systemdUnit(odd, env)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u, `ExecStart="/a b/\"q\"/%%h/$$HOME/<x>&'\\n/trickdrill" watch`+"\n") {
		t.Error(u)
	}
	if p, err := exec.LookPath("systemd-analyze"); err == nil {
		good, _ := systemdUnit("/bin/true", env)
		f := filepath.Join(t.TempDir(), "trickdrill.service")
		os.WriteFile(f, []byte(good), 0o600)
		if out, err := exec.Command(p, "verify", "--man=no", f).CombinedOutput(); err != nil {
			t.Logf("systemd-analyze: %s", out)
		}
	}
	x, err := plist(odd, "/l<og", env)
	if err != nil {
		t.Fatal(err)
	}
	d, found := xml.NewDecoder(strings.NewReader(x)), false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if c, ok := tok.(xml.CharData); ok && string(c) == odd {
			found = true
		}
	}
	if !found {
		t.Error(x)
	}
	if _, err := systemdUnit("/x\nExecStartPre=/bin/evil", nil); err == nil {
		t.Error("line break accepted")
	}
	if _, err := plist("/x", "/l", [][2]string{{"A", "b\nc"}}); err == nil {
		t.Error("line break accepted")
	}
}

func TestSomeoneElsesServiceIsLeftAlone(t *testing.T) {
	l := newLab(t).plant()
	unit := (&app{home: l.home}).unit()
	os.MkdirAll(filepath.Dir(unit), 0o755)
	os.WriteFile(unit, []byte("mine"), 0o600)
	for _, c := range []string{"start", "stop", "uninstall"} {
		if _, err := l.run(c); err == nil {
			t.Error(c, "went ahead")
		}
	}
	if b, _ := os.ReadFile(unit); string(b) != "mine" {
		t.Error("changed")
	}
}

func TestOneWatchAndStatus(t *testing.T) {
	l := newLab(t).plant()
	if out := l.must("status"); !strings.Contains(out, "not watching") {
		t.Fatal(out)
	}
	stop := l.watching()
	for end := time.Now().Add(3 * time.Second); !strings.Contains(l.must("status"), "in a window"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(l.must("status"))
		}
	}
	if _, err := l.run("watch"); err == nil {
		t.Error("two watches")
	}
	if _, err := l.run("uninstall"); err == nil {
		t.Error("uninstalled under a running watch")
	}
	stop()
}

func TestUninstallLeavesNothing(t *testing.T) {
	l := newLab(t)
	before := tree(l.home)
	l.plant()
	l.must("watch", "--once")
	l.must("uninstall")
	if after := tree(l.home); after != before {
		t.Errorf("left behind:\n%s\nbefore:\n%s", after, before)
	}
}

func tree(dir string) string {
	var s strings.Builder
	filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() || strings.Contains(p, "trickdrill") {
			s.WriteString(p + "\n")
		}
		return nil
	})
	return s.String()
}

func TestUninstallKeepsAChangedFile(t *testing.T) {
	l := newLab(t).plant()
	p := l.st.Decoys[0].Path
	os.WriteFile(p, []byte("now mine"), 0o600)
	_, err := l.run("uninstall")
	if b, _ := os.ReadFile(p); string(b) != "now mine" {
		t.Fatal("removed a changed file", err)
	}
}

func TestTemporaryFolderIsSeenThroughALink(t *testing.T) {
	d := t.TempDir()
	os.Mkdir(d+"/real", 0o700)
	os.Symlink(d+"/real", d+"/link")
	os.WriteFile(d+"/real/x", nil, 0o600)
	t.Setenv("TMPDIR", d+"/link")
	if !temporary(d+"/real/x") || !temporary(d+"/link/x") || temporary("/usr/bin/env") {
		t.Error("wrong")
	}
}
