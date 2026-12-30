package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/report"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// peak says how much memory was in use above what was before.
func peak(do func()) uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	before, stop, top := m.HeapAlloc, make(chan bool), make(chan uint64)
	go func() {
		var most uint64
		for {
			select {
			case <-stop:
				top <- most
				return
			case <-time.After(5 * time.Millisecond):
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				most = max(most, m.HeapAlloc)
			}
		}
	}()
	do()
	stop <- true
	return max(<-top, before) - before
}

// Too much for one file is said before all of it was made.
func TestTooMuchEvidence(t *testing.T) {
	r := newRig(t)
	for i := range 190000 {
		f := fnd("connect", "s", "", "203.0.113.9:443", r.now)
		f.Severity, f.Owner, f.Machine = "medium", "ana@example.com", "m"
		r.st.recs = append(r.st.recs, Record{Laptop: "l", Received: r.now, Number: i + 1, Finding: f})
	}
	var err error
	began := time.Now()
	used := peak(func() { _, _, err = r.srv.make(report.Filter{}, "tdz", false, nil) })
	t.Log(time.Since(began), used>>20, "MB", err)
	if err == nil || !strings.Contains(err.Error(), "shorter time") || used > 450<<20 {
		t.Fatal(err, used>>20)
	}
	r.st.recs = r.st.recs[:20000]
	b, _, err := r.srv.make(report.Filter{}, "tdz", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, is, err := report.Verify(b); err != nil || len(is) != 20000 || len(m.Files) != len(report.Kinds)-1 {
		t.Fatal(m, len(is), err)
	}
}

// A small file that unpacks to very much costs no memory, and only once time.
func TestSmallFilesThatUnpackToMuch(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i := range 11 {
		w, _ := z.Create(fmt.Sprintf("f%d", i))
		zero := make([]byte, 1<<20)
		for range 60 {
			w.Write(zero)
		}
	}
	z.Close()
	var err error
	if used := peak(func() { _, _, err = report.Verify(b.Bytes()) }); err == nil || !strings.Contains(err.Error(), "too large") || used > 50<<20 {
		t.Fatal(err, used>>20)
	}

	r := newRig(t)
	dir := filepath.Join(r.dir, "imports")
	os.MkdirAll(dir, 0o700)
	path := filepath.Join(dir, "0123456789abcdef.tdz")
	os.WriteFile(path, b.Bytes(), 0o600)
	first := time.Now()
	if is := r.srv.imports(); len(is) != 1 || is[0].Bad == "" {
		t.Fatal(is)
	}
	once := time.Since(first)
	then := time.Now()
	for range 50 {
		r.srv.imports()
	}
	if again := time.Since(then); again > once {
		t.Errorf("checked each time: first %v, then 50 in %v", once, again)
	}
	// A file that was changed is checked again.
	r.tell(r.join("ana@example.com"), fnd("read", "s", "k", "", r.now))
	good, _, err := r.srv.make(report.Filter{}, "tdz", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, good, 0o600)
	if is := r.srv.imports(); is[0].Bad != "" || !is[0].Own {
		t.Fatal(is[0].Bad)
	}
	good[len(good)/2] ^= 1
	os.WriteFile(path, good, 0o600)
	os.Chtimes(path, r.now.Add(time.Hour), r.now.Add(time.Hour))
	if is := r.srv.imports(); is[0].Bad == "" {
		t.Fatal("a changed file still counts as good")
	}
}

// A laptop was without a network for a week. What it saw is in the next report.
func TestReportsHoldWhatArrivedLate(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t)
	r.now = time.Date(2026, 12, 7, 0, 5, 0, 0, time.UTC) // a Monday
	l := r.join("ana@example.com")
	r.srv.Sending = sending(t, Sending{Destinations: []*Destination{{Name: "f", Type: "folder", Address: dir}}, Reports: []*Scheduled{{Name: "weekly", Every: "week", To: "f", Format: "csv", Only: true}}})
	send := func() string {
		t.Helper()
		if err := r.srv.scheduled(t.Context(), r.srv.Sending.Reports[0]); err != nil {
			t.Fatal(err)
		}
		fs, _ := filepath.Glob(filepath.Join(dir, "reports", "*"))
		b, _ := os.ReadFile(fs[len(fs)-1])
		return string(b)
	}
	send()
	r.now = r.now.AddDate(0, 0, 3)
	late := fnd("send", "s", "fake AWS key", "evil.example", r.now.AddDate(0, 0, -8))
	if code, b := r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{late}}); code != 200 {
		t.Fatal(code, string(b))
	}
	r.now = r.now.AddDate(0, 0, 4)
	if s := send(); !strings.Contains(s, "evil.example") {
		t.Fatal("a theft that arrived late is in no report:", s)
	}
	r.now = r.now.AddDate(0, 0, 7)
	if s := send(); strings.Contains(s, "evil.example") {
		t.Fatal("it is in two reports")
	}
}
