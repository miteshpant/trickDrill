package report

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
)

var t0 = time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)

func sample(n int) Report {
	kinds := []string{"read", "sent", "connect", "touched", "used", "open", "after", "silent", "send"}
	r := Report{Made: t0, By: "https://trickdrill.example.com", Version: "0.0.1", Chosen: "all findings"}
	for i := range n {
		k := kinds[i%len(kinds)]
		f := state.Finding{ID: fmt.Sprintf("%016x", i), Time: t0.Add(-time.Duration(i) * time.Minute), Agent: "Claude Code", Owner: "ana@example.com", Machine: "Ana's Mac",
			Kind: k, Severity: state.Severity[k], Confidence: "log", Tool: "Bash"}
		if k != "connect" && k != "open" && k != "silent" {
			f.Decoy, f.Path = "fake AWS key", "~/.aws/credentials.bak"
		}
		if k == "send" {
			f.Destination = "evil.example"
		} else if k != "read" && k != "touched" {
			f.Destination = "203.0.113.7:443"
		}
		r.Items = append(r.Items, From(i+1, t0, f))
	}
	return r
}

func key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)) }

func write(t *testing.T, r Report, format string) string {
	t.Helper()
	var b bytes.Buffer
	if err := r.Write(&b, format); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestEveryFormatHoldsEverything(t *testing.T) {
	const n = 1000
	r := sample(n)
	for _, f := range []string{"jsonl", "ocsf", "cef"} {
		if got := strings.Count(write(t, r, f), "\n"); got != n {
			t.Error(f, got)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(write(t, r, "csv"), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != n+1 {
		t.Error(len(rows), err)
	}
	if got := strings.Count(write(t, r, "html"), `<tr><td class="`); got != n {
		t.Error("html", got)
	}
	back, err := Read(strings.NewReader(write(t, r, "jsonl")), n)
	if err != nil || len(back) != n || back[7] != r.Items[7] {
		t.Error(err, len(back))
	}
	// Set to keep the files for other programs to check.
	if dir := os.Getenv("REPORT_OUT"); dir != "" {
		for _, k := range Kinds {
			var b bytes.Buffer
			if k.Name == "tdz" {
				err = r.Seal(&b, key(), nil)
			} else {
				err = r.Write(&b, k.Name)
			}
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(dir, k.File), b.Bytes(), 0o600)
		}
	}
}

func TestHostileValuesStayValues(t *testing.T) {
	bad := `=cmd|' /C calc'!A0`
	r := sample(1)
	i := &r.Items[0]
	i.Agent, i.Owner, i.Tool, i.What = "<script>alert(1)</script>", bad, "a|b=c\\d\nCEF:0|x", "x) Tj ET (\\"
	if s := write(t, r, "html"); strings.Contains(s, "<script>") {
		t.Error("html runs it")
	}
	if s := write(t, r, "csv"); !strings.Contains(s, `'=cmd|`) {
		t.Error("a spreadsheet runs it")
	}
	s := write(t, r, "cef")
	if strings.Count(s, "\n") != 1 || !strings.Contains(s, `sproc=a|b\=c\\d CEF:0|x`) {
		t.Error(s)
	}
	if got := escape(i.What); got != `x\) Tj ET \(\\` {
		t.Error(got)
	}
	write(t, r, "pdf")
	i.Owner = strings.Repeat("x", 5000)
	write(t, r, "pdf")
}

func TestNamesCanBeLeftOut(t *testing.T) {
	r := sample(9)
	r.Chosen = "owner ana@example.com"
	r.Items[0].Path, r.Items[0].Agent, r.Items[0].Session = "/Users/ana/.aws/credentials.bak", "Possible AI agent (python3 ana.py)", "s"
	r.Items[1].Owner = "bob@example.com"
	u := r.Unnamed()
	for _, k := range Kinds {
		var b bytes.Buffer
		if k.Name == "tdz" {
			u.Seal(&b, key(), nil)
			_, is, err := Verify(b.Bytes())
			if err != nil || is[0].Owner != "Person 1" || is[1].Owner != "Person 2" || is[2].Owner != "Person 1" {
				t.Fatal(err, is)
			}
			continue
		}
		u.Write(&b, k.Name)
		if s := strings.ToLower(b.String()); strings.Contains(s, "ana@") || strings.Contains(s, "ana's") || strings.Contains(s, "ana.py") || strings.Contains(s, "/ana") || strings.Contains(s, "bob") || strings.Contains(s, "trickdrill.example.com") {
			t.Error(k.Name, "holds a name")
		}
	}
	if r.Items[0].Owner != "ana@example.com" {
		t.Error("the original was changed")
	}
}

func TestFilter(t *testing.T) {
	r := sample(18)
	count := func(f Filter) (n int) {
		for _, i := range r.Items {
			if f.Takes(i) {
				n++
			}
		}
		return
	}
	for want, f := range map[int]Filter{18: {Network: true}, 16: {}, 6: {Severity: "high"}, 0: {Owner: "bob"}, 5: {From: t0.Add(-5*time.Minute - 1), Agent: "claude code"}} {
		if got := count(f); got != want {
			t.Error(f, got, want)
		}
	}
}

func rezip(t *testing.T, b []byte, change func(name string, c []byte) (string, []byte), add map[string]string) []byte {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range z.File {
		r, _ := f.Open()
		c, _ := io.ReadAll(r)
		name, c := change(f.Name, c)
		if name != "" {
			o, _ := w.Create(name)
			o.Write(c)
		}
	}
	for n, c := range add {
		o, _ := w.Create(n)
		o.Write([]byte(c))
	}
	w.Close()
	return out.Bytes()
}

func TestEvidenceShowsAnyChange(t *testing.T) {
	r := sample(20)
	var buf bytes.Buffer
	if err := r.Seal(&buf, key(), []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	good := buf.Bytes()
	m, is, err := Verify(good)
	if err != nil || len(is) != 20 || m.By != r.By || len(m.Files) != 6 {
		t.Fatal(err, m)
	}
	same := func(n string, c []byte) (string, []byte) { return n, c }
	if _, _, err := Verify(rezip(t, good, same, nil)); err != nil {
		t.Fatal("the test itself is wrong:", err)
	}
	for file := range m.Files {
		b := rezip(t, good, func(n string, c []byte) (string, []byte) {
			if n == file {
				c[len(c)/2] ^= 1
			}
			return n, c
		}, nil)
		if _, _, err := Verify(b); err == nil {
			t.Error("one byte changed in", file, "was not noticed")
		}
		b = rezip(t, good, func(n string, c []byte) (string, []byte) {
			if n == file {
				n = ""
			}
			return n, c
		}, nil)
		if _, _, err := Verify(b); err == nil {
			t.Error(file, "was removed unnoticed")
		}
	}
	for name, b := range map[string][]byte{
		"empty": {}, "text": []byte("hello"), "cut": good[:len(good)/2],
		"list changed": rezip(t, good, func(n string, c []byte) (string, []byte) {
			if n == "manifest.json" {
				c = bytes.Replace(c, []byte(`"findings": 20`), []byte(`"findings": 19`), 1)
			}
			return n, c
		}, nil),
		"added":   rezip(t, good, same, map[string]string{"evil.txt": "x"}),
		"outside": rezip(t, good, same, map[string]string{"../../evil": "x"}),
		"twice":   rezip(t, good, same, map[string]string{"findings.jsonl": "x"}),
	} {
		if _, _, err := Verify(b); err == nil {
			t.Error(name, "was accepted")
		}
	}
	// A small file that grows without end.
	bomb := rezip(t, good, func(n string, c []byte) (string, []byte) {
		if n == "findings.pdf" {
			c = make([]byte, maxFile+5)
		}
		return n, c
	}, nil)
	if _, _, err := Verify(bomb); err == nil || len(bomb) > 1<<20 {
		t.Error("a zip bomb was accepted", len(bomb))
	}
}

func FuzzVerify(f *testing.F) {
	r := sample(3)
	var b bytes.Buffer
	r.Seal(&b, key(), nil)
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) { Verify(b) })
}
