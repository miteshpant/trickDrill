package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// stock stores n findings as if they had come one by one.
func (r *rig) stock(l *wire.JoinReply, n int) {
	r.t.Helper()
	var all []any
	for i := range n {
		rec := Record{Laptop: l.Laptop, Received: r.now, Finding: state.Finding{ID: fmt.Sprintf("%016x", len(r.st.recs)), Kind: "read", Agent: "A", Severity: "low", Owner: l.Owner, Machine: "m", Confidence: "asked", Time: r.now}}
		rec.Number = r.st.findings.head.Count + i + 1
		all = append(all, rec)
		r.st.recs = append(r.st.recs, rec)
		r.st.have[l.Laptop+"/"+rec.ID] = true
	}
	if err := r.st.findings.add(all...); err != nil {
		r.t.Fatal(err)
	}
}

// Old findings go while laptops report, without anything lost or doubled.
func TestForgetWhileLaptopsReport(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.stock(l, 60000)
	r.now = r.now.AddDate(0, 0, 40)
	r.stock(l, 1000)
	var all sync.WaitGroup
	stop, sent := make(chan bool), 0
	var longest time.Duration
	all.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			began := time.Now()
			if _, err := r.st.Report(l.Token, wire.Report{Findings: []state.Finding{{ID: fmt.Sprintf("ffff%012x", sent), Kind: "planted", Agent: "TrickDrill", Severity: "info", Confidence: "watched", Time: r.now}}}); err != nil {
				t.Error(err)
				return
			}
			longest = max(longest, time.Since(began))
			sent++
			time.Sleep(time.Millisecond)
		}
	})
	time.Sleep(5 * time.Millisecond)
	if err := r.st.Forget(30); err != nil {
		t.Error(err)
	}
	close(stop)
	all.Wait()
	have := len(r.st.recs)
	if have < 1000+min(sent, 50) || r.st.findings.base.Count != 60000 {
		t.Fatal(have, sent, r.st.findings.base)
	}
	t.Log(sent, "reports meanwhile, the longest took", longest)
	r.st.Flush()
	if out, err := CheckHistory(r.dir, nil); err != nil || !strings.Contains(out, fmt.Sprintf("%d findings, unbroken", have)) {
		t.Fatal(out, err)
	}
	r.restart()
	if _, broken := r.st.Actions(1); broken != "" || len(r.st.recs) != have {
		t.Fatal(broken, len(r.st.recs), have)
	}
	// Nothing is left behind in the folder.
	if left, _ := filepath.Glob(filepath.Join(r.dir, "state-*")); len(left) != 0 {
		t.Error(left)
	}
}

func TestForgetWritesOnceAnHour(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.stock(l, 10)
	r.now = r.now.AddDate(0, 0, 29)
	for range 3 { // nothing is due
		r.st.Forget(30)
	}
	f := r.st.findings.f
	r.now = r.now.AddDate(0, 0, 2)
	r.stock(l, 1)
	r.st.Forget(30)
	if r.st.findings.f == f || len(r.st.recs) != 1 {
		t.Fatal("not deleted:", len(r.st.recs))
	}
	f = r.st.findings.f
	r.now = r.now.Add(time.Minute)
	r.st.Forget(0)
	if r.st.findings.f != f {
		t.Error("written again within the hour")
	}
	r.now = r.now.Add(time.Hour)
	r.st.Forget(0)
	if len(r.st.recs) != 0 {
		t.Error("not after an hour")
	}
}

// Someone is erased while the copy is made: the copy still has them.
func TestForgetGivesWayToErase(t *testing.T) {
	r := newRig(t)
	a, b := r.join("ana@example.com"), r.join("bob@example.com")
	r.stock(a, 5)
	r.now = r.now.AddDate(0, 0, 40)
	r.stock(a, 5)
	r.stock(b, 5)
	c := r.st.findings
	size, _ := c.f.Seek(0, 2)
	cut, err := without(c.path, c.f, c.base, 5, size)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.st.Erase("me", "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := c.drop(cut, func(Mark) error { t.Error("saved"); return nil }); err != errReplaced {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(r.dir, "state-*")); len(left) != 0 {
		t.Error(left)
	}
	if err := r.st.Forget(30); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.path)
	if strings.Contains(string(raw), "ana@") || !strings.Contains(string(raw), "bob@") {
		t.Fatal(string(raw))
	}
}

// Files put aside after the history was changed hold names as well.
func TestErasedAlsoFromWhatWasPutAside(t *testing.T) {
	r := newRig(t)
	a, b := r.join("Ana@example.com"), r.join("bob@example.com")
	r.stock(a, 3)
	r.stock(b, 3)
	r.web.Close()
	r.st.Close()
	path := filepath.Join(r.dir, "findings.jsonl")
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), `"low"`, `"info"`, 1)+"broken line of ana@EXAMPLE.com\nother broken line\n"), 0o600)
	r.open()
	if err := r.st.AcceptHistory(); err != nil {
		t.Fatal(err)
	}
	aside := r.st.copies()
	if len(aside) != 2 {
		t.Fatal(aside)
	}
	if _, _, err := r.st.Erase("me", "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	for _, p := range aside {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(b); strings.HasPrefix(filepath.Base(p), "findings.") && (strings.Contains(strings.ToLower(s), "ana@") || strings.Contains(s, a.Laptop) || strings.Count(s, "bob@") != 3 || !strings.Contains(s, "other broken line")) {
			t.Error(s)
		}
	}
	r.now = r.now.AddDate(0, 0, 29)
	r.st.Forget(30)
	if len(r.st.copies()) != 2 {
		t.Error("deleted too early")
	}
	r.now = r.now.AddDate(0, 0, 2)
	if err := r.st.Forget(30); err != nil || len(r.st.copies()) != 0 {
		t.Error("still there:", err, r.st.copies())
	}
	r.restart()
	if _, broken := r.st.Actions(1); broken != "" {
		t.Error(broken)
	}
}

// The new file cannot take the place of the old one: nothing is lost, and
// laptops go on reporting.
func TestForgetThatFailsLosesNothing(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.stock(l, 5)
	c := r.st.findings
	gone, err := os.CreateTemp(r.dir, "state-*")
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(gone.Name())
	if err := c.take(gone); err == nil {
		t.Skip("this system renames a file that is gone")
	}
	r.stock(l, 5)
	r.st.Flush()
	if out, err := CheckHistory(r.dir, nil); err != nil || !strings.Contains(out, "10 findings, unbroken") {
		t.Fatal(out, err)
	}
}
