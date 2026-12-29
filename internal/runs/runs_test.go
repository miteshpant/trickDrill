//go:build !windows

package runs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunFromStartToEnd(t *testing.T) {
	home, now := t.TempDir(), time.Now()
	l, err := Begin(home, "Claude Code", "1.0.0", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if rs := List(home, now); len(rs) != 1 || rs[0].Lost || !rs[0].End.IsZero() {
		t.Fatalf("while it runs: %+v", rs)
	}
	if err := l.End(now.Add(time.Second), 3, 2, true); err != nil {
		t.Fatal(err)
	}
	rs := List(home, now.Add(time.Second))
	if len(rs) != 1 || rs[0].Lost || rs[0].Blocked != 3 || rs[0].Planted != 2 || !rs[0].Cut {
		t.Fatalf("after its end: %+v", rs)
	}
	if k, _ := Begin(home, "Codex", "1.0.0", false, now.Add(time.Second)); k != nil { // killed: the system lets go of the lock
		k.lock.Close()
	}
	rs = List(home, now.Add(time.Second))
	if len(rs) != 2 || !rs[1].Lost {
		t.Fatalf("killed: %+v", rs)
	}
	if rs := List(home, now.Add(Week+time.Hour)); len(rs) != 1 || !rs[0].Lost { // the one without an end is still news
		t.Errorf("a week later: %+v", rs)
	}
	long, _ := Begin(home, "Claude Code", "1", false, now.Add(-8*24*time.Hour))
	long.End(now, 0, 0, true)
	back, _ := Begin(home, "Claude Code", "1", false, now.Add(30*time.Second)) // the clock was set back
	back.End(now, 0, 0, true)
	cuts := 0
	for _, r := range List(home, now) {
		if r.Cut {
			cuts++
		}
	}
	if cuts != 3 {
		t.Errorf("%d of 3 that were cut", cuts)
	}
}

func TestOnlySoManyStay(t *testing.T) {
	home, now := t.TempDir(), time.Now()
	long, _ := Begin(home, "A", "1", false, now)
	for range Keep + 20 {
		l, err := Begin(home, "B", "1", false, now)
		if err != nil {
			t.Fatal(err)
		}
		l.End(now, 0, 0, false)
	}
	fs, _ := files(filepath.Join(Dir(home), "runs"))
	if len(fs) > Keep+2 {
		t.Errorf("%d stay", len(fs))
	}
	if !lives(home, long.run.ID) {
		t.Error("one that still runs was dropped")
	}
}

// Whatever lies in that folder, the watcher goes on.
func TestForgedRuns(t *testing.T) {
	home, now := t.TempDir(), time.Now()
	dir := filepath.Join(Dir(home), "runs")
	os.MkdirAll(dir, 0o700)
	put := func(i int, s string) string {
		p := filepath.Join(dir, fmt.Sprintf("%032x.json", i))
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	at := now.UTC().Format(time.RFC3339Nano)
	good := func(i int, more string) string {
		return fmt.Sprintf(`{"id":"%032x","agent":"X","start":%q,"end":%q%s}`, i, at, at, more)
	}
	put(1, "{")
	put(2, good(3, "")) // another's number
	put(4, good(4, `,"blocked":-1`))
	put(5, good(5, `,"planted":99999999999`))
	put(6, good(6, `,"version":"`+strings.Repeat("9", 5000)+`"`))
	put(7, strings.Replace(good(7, ""), at, "2999-01-01T00:00:00Z", 1))
	put(8, strings.Repeat("[", 4000))
	os.Chmod(put(9, good(9, "")), 0o666)
	os.WriteFile(filepath.Join(home, "real"), []byte(good(10, "")), 0o600)
	os.Symlink(filepath.Join(home, "real"), filepath.Join(dir, fmt.Sprintf("%032x.json", 10)))
	syscall.Mkfifo(filepath.Join(dir, fmt.Sprintf("%032x.json", 11)), 0o600)
	syscall.Mkfifo(filepath.Join(dir, fmt.Sprintf("%032x.live", 12)), 0o600)
	put(12, good(12, ""))
	rs := List(home, now)
	if len(rs) != 1 || rs[0].ID != fmt.Sprintf("%032x", 12) {
		t.Errorf("believed %+v", rs)
	}
	for i := 100; i < 1000; i++ {
		put(i, good(i, `,"cut":true`))
	}
	if n := len(List(home, now)); n > Keep {
		t.Errorf("%d are read", n)
	}
	other := t.TempDir()
	os.MkdirAll(Dir(other), 0o700)
	os.Symlink(dir, filepath.Join(Dir(other), "runs"))
	if List(other, now) != nil {
		t.Error("followed a link")
	}
}
