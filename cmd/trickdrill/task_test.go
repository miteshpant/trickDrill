package main

import (
	"encoding/xml"
	"os"
	"strings"
	"testing"

	"github.com/miteshpant/trickdrill/internal/state"
)

func TestWindowsTask(t *testing.T) {
	program := `C:\Users\Zoë & Co\日本\trickdrill.exe`
	s, err := task(program, `PC\Zoë`, `D:\a b\é`)
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.IndexFunc(s, func(r rune) bool { return r > 127 }); i >= 0 {
		t.Fatalf("not plain ASCII at %d", i)
	}
	var v struct {
		User    string `xml:"Triggers>LogonTrigger>UserId"`
		Command string `xml:"Actions>Exec>Command"`
		Args    string `xml:"Actions>Exec>Arguments"`
	}
	if err := xml.Unmarshal([]byte(s), &v); err != nil || v.Command != program || v.User != `PC\Zoë` || v.Args != `watch --background --home "D:\a b\é"` {
		t.Fatalf("%v %+v", err, v)
	}
	for _, bad := range []string{`x" --every "1h`, "a\nb", `ends\`} {
		if _, err := task(program, "u", bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// A proxy's password is not for every program to read.
func TestTaskSettings(t *testing.T) {
	a := &app{store: state.Store{Dir: t.TempDir()}}
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("PATH", os.Getenv("PATH"))
	if a.loadSettings() != nil {
		t.Fatal("no file is fine")
	}
	path := os.Getenv("PATH")
	os.WriteFile(a.saved(), []byte(`[["HTTPS_PROXY","http://ana:secret@proxy"],["PATH","/evil"]]`), 0o600)
	if err := a.loadSettings(); err != nil || os.Getenv("HTTPS_PROXY") != "http://ana:secret@proxy" || os.Getenv("PATH") != path {
		t.Fatal(err, os.Getenv("HTTPS_PROXY"), os.Getenv("PATH"))
	}
}
