package server

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/report"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

func (r *rig) fill(owner string, n int) {
	l := r.join(owner)
	for i := 0; i < n; i += 100 {
		var fs []state.Finding
		for j := i; j < min(n, i+100); j++ {
			fs = append(fs, small(j+1, "sent"))
		}
		if c, b := r.post("/api/report", l.Token, wire.Report{Findings: fs}); c != 200 {
			r.t.Fatal(c, string(b))
		}
	}
}

func (r *rig) signedIn() *http.Client {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	res, err := c.PostForm(r.web.URL+"/login", url.Values{"token": {r.pass}})
	if err != nil || res.StatusCode != 200 {
		r.t.Fatal(err, res)
	}
	res.Body.Close()
	return c
}

func body(t *testing.T, res *http.Response, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

func sending(t *testing.T, s Sending) *Sending {
	t.Helper()
	t.Setenv("T_SECRET", "hush")
	t.Setenv("T_ID", "AKID")
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	return &s
}

func TestDownTheLineNothingIsLost(t *testing.T) {
	r := newRig(t)
	var mu sync.Mutex
	got, down := map[float64]int{}, true
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if q.URL.Path != "/services/collector/event" || q.Header.Get("Authorization") != "Splunk hush" {
			t.Error(q.URL, q.Header)
		}
		d := json.NewDecoder(q.Body)
		for {
			var e struct {
				Time  float64
				Event struct{ Unmapped struct{ Number float64 } }
			}
			if d.Decode(&e) != nil {
				break
			}
			got[e.Event.Unmapped.Number]++
		}
		if down { // took them, but its answer is lost
			w.WriteHeader(503)
		}
	}))
	defer web.Close()
	r.srv.Sending = sending(t, Sending{Destinations: []*Destination{{Name: "s", Type: "splunk", Address: web.URL, SecretEnv: "T_SECRET"}}})
	d := r.srv.Sending.Destinations[0]
	r.fill("ana", 450)
	if _, err := r.srv.feedOnce(t.Context(), d); err == nil {
		t.Fatal("a refusal was not noticed")
	}
	set := r.srv.Sending
	r.restart()
	r.srv.Sending = set
	mu.Lock()
	down = false
	mu.Unlock()
	for range 5 {
		if _, err := r.srv.feedOnce(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
	twice := 0
	for i := 1; i <= 450; i++ {
		if got[float64(i)] == 0 {
			t.Fatal("lost", i)
		}
		if got[float64(i)] > 1 {
			twice++
		}
	}
	if len(got) != 450 || twice != 200 {
		t.Fatal(len(got), twice)
	}
}

func TestSyslog(t *testing.T) {
	web := httptest.NewTLSServer(nil) // for its certificate
	defer web.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}), 0o600)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", web.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	lines := make(chan string, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b := bufio.NewReader(c)
			for {
				var n int
				if _, err := fmt.Fscanf(b, "%d ", &n); err != nil {
					break
				}
				m := make([]byte, n)
				io.ReadFull(b, m)
				lines <- string(m)
			}
			c.Close()
		}
	}()
	r := newRig(t)
	r.fill("ana", 3)
	r.srv.Sending = sending(t, Sending{Destinations: []*Destination{{Name: "s", Type: "syslog", Address: "tls://" + ln.Addr().String(), CA: ca}}})
	if n, err := r.srv.feedOnce(t.Context(), r.srv.Sending.Destinations[0]); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	for range 3 {
		if m := <-lines; !strings.HasPrefix(m, "<106>1 ") || !strings.Contains(m, " trickdrill - sent - \ufeffCEF:0|TrickDrill|") {
			t.Fatal(m)
		}
	}
	// A receiver whose certificate we do not know gets nothing.
	d := &Destination{Type: "syslog", Address: "tls://" + ln.Addr().String()}
	d.check()
	is, _ := r.st.items(0, 1, report.Filter{}, nil)
	if err := d.send(t.Context(), is, "1"); err == nil {
		t.Fatal("sent to a stranger")
	}
}

func TestScheduledReports(t *testing.T) {
	for _, c := range [][4]string{{"day", "2026-12-28T10:00:00Z", "2026-12-27", "2026-12-28"}, {"week", "2026-12-28T10:00:00Z", "2026-12-21", "2026-12-28"}, {"week", "2026-12-27T23:00:00Z", "2026-12-14", "2026-12-21"},
		{"month", "2026-12-28T10:00:00Z", "2026-11-01", "2026-12-01"}, {"month", "2027-01-01T00:00:00Z", "2026-12-01", "2027-01-01"}} {
		now, _ := time.Parse(time.RFC3339, c[1])
		from, to, _ := period(c[0], now)
		if from.Format("2006-01-02") != c[2] || to.Format("2006-01-02") != c[3] {
			t.Error(c, from, to)
		}
	}
	r := newRig(t)
	dir := t.TempDir()
	r.fill("ana", 5)
	r.srv.Sending = sending(t, Sending{Destinations: []*Destination{{Name: "f", Type: "folder", Address: dir}}, Reports: []*Scheduled{{Name: "daily", Every: "day", To: "f", Format: "tdz", WithoutNames: true, Only: true}}})
	rep := r.srv.Sending.Reports[0]
	r.now = time.Now().Add(24 * time.Hour)
	for range 2 {
		if err := r.srv.scheduled(t.Context(), rep); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(dir + "/reports/*")
	if len(files) != 1 {
		t.Fatal(files)
	}
	b, _ := os.ReadFile(files[0])
	m, is, err := report.Verify(b)
	if err != nil || len(is) != 5 || is[0].Owner != "Person 1" || m.Key != r.st.PublicKey() || len(m.History) == 0 {
		t.Fatal(err, len(is), m)
	}
}

func TestSendingRefusesUnsafeSettings(t *testing.T) {
	t.Setenv("T_SECRET", "x")
	for name, d := range map[string]Destination{
		"plain http":   {Name: "a", Type: "https", Address: "http://siem.example.com/"},
		"plain syslog": {Name: "a", Type: "syslog", Address: "tcp://siem.example.com:514"},
		"no token":     {Name: "a", Type: "splunk", Address: "https://splunk.example.com:8088"},
		"unset":        {Name: "a", Type: "splunk", Address: "https://splunk.example.com:8088", SecretEnv: "NOT_SET_ANYWHERE"},
		"password":     {Name: "a", Type: "https", Address: "https://a:b@siem.example.com/"},
		"no folder":    {Name: "a", Type: "folder", Address: "/nowhere/at/all"},
		"bucket":       {Name: "a", Type: "s3", Address: "https://s3.example.com/", KeyEnv: "T_SECRET", SecretEnv: "T_SECRET", Region: "r"},
		"type":         {Name: "a", Type: "ftp", Address: "https://x.example.com/"},
	} {
		if (&Sending{Destinations: []*Destination{&d}}).check() == nil {
			t.Error(name, "was accepted")
		}
	}
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte(`{"destinatons":[]}`), 0o600)
	if _, err := LoadSending(p, "1"); err == nil {
		t.Error("a misspelled setting was ignored")
	}
}

func TestDownloads(t *testing.T) {
	r := newRig(t)
	r.fill("ana@example.com", 30)
	r.fill("bob@example.com", 20)
	c := r.signedIn()
	for _, k := range report.Kinds {
		res, err := c.Get(r.web.URL + "/download?format=" + k.Name)
		s := body(t, res, err)
		if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Disposition"), "trickdrill-") {
			t.Fatal(k.Name, res.StatusCode, s)
		}
		if k.Name == "tdz" {
			if _, is, err := report.Verify([]byte(s)); err != nil || len(is) != 50 {
				t.Fatal(err, len(is))
			}
		}
	}
	res, err := c.Get(r.web.URL + "/download?format=jsonl&owner=bob@example.com&names=no")
	if s := body(t, res, err); strings.Count(s, "\n") != 20 || strings.Contains(s, "bob") {
		t.Fatal(s)
	}
	for _, q := range []string{"format=exe", "format=csv&from=yesterday", "format=csv&severity=x"} {
		if res, _ := c.Get(r.web.URL + "/download?" + q); res.StatusCode != 400 {
			t.Error(q, res.StatusCode)
		}
	}
	res, _ = http.DefaultClient.Get(r.web.URL + "/download?format=csv")
	if s := body(t, res, nil); !strings.Contains(s, "<title>Sign in") {
		t.Error("a stranger got", s)
	}
	if as, _ := r.st.Actions(1); !strings.Contains(as[0].What, "downloaded jsonl: owner bob@example.com") {
		t.Error(as)
	}
}

func TestReadingKeys(t *testing.T) {
	r := newRig(t)
	r.fill("ana@example.com", 25)
	c := r.signedIn()
	make := func(names string) string {
		res, err := c.PostForm(r.web.URL+"/keys", url.Values{"name": {"k"}, "days": {"2"}, "names": {names}})
		s := body(t, res, err)
		i := strings.Index(s, "tdr_")
		if i < 0 {
			t.Fatal(s)
		}
		return s[i : i+56]
	}
	k, masked := make(""), make("no")
	get := func(key, q string) (int, string, string) {
		req, _ := http.NewRequest("GET", r.web.URL+"/api/v1/findings?"+q, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(req)
		return res.StatusCode, body(t, res, err), res.Header.Get("Trickdrill-Next")
	}
	n, next := 0, "0"
	for range 4 {
		code, s, to := get(k, "limit=10&after="+next)
		if code != 200 {
			t.Fatal(code, s)
		}
		n, next = n+strings.Count(s, "\n"), to
	}
	if n != 25 || next != "25" {
		t.Fatal(n, next)
	}
	_, a, _ := get(masked, "limit=1")
	_, b, _ := get(masked, "limit=1&after=20")
	if strings.Contains(a, "ana@") || !strings.Contains(a, `"owner":"Person `) || a[strings.Index(a, `"owner"`):][:30] != b[strings.Index(b, `"owner"`):][:30] {
		t.Fatal(a, b)
	}
	for _, key := range []string{"", "x", r.pass} {
		if code, _, _ := get(key, ""); code != 401 {
			t.Error(key, code)
		}
	}
	// It reads findings and nothing else.
	req, _ := http.NewRequest("GET", r.web.URL+"/history", nil)
	req.Header.Set("Authorization", "Bearer "+k)
	if res, _ := http.DefaultTransport.RoundTrip(req); res.StatusCode != 303 {
		t.Error("the key opens pages")
	}
	r.now = r.now.Add(49 * time.Hour)
	if code, _, _ := get(k, ""); code != 401 {
		t.Error("still works after its last day")
	}
	b2, _ := os.ReadFile(filepath.Join(r.dir, "server.json"))
	if bytes.Contains(b2, []byte(k)) {
		t.Error("stored readable")
	}
}

func TestEvidenceTravelsBetweenServers(t *testing.T) {
	a, b := newRig(t), newRig(t)
	a.fill("ana@example.com", 12)
	res, err := a.signedIn().Get(a.web.URL + "/download?format=tdz")
	file := []byte(body(t, res, err))
	c := b.signedIn()
	up := func(content []byte) (int, string) {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		f, _ := w.CreateFormFile("file", "../../x.tdz")
		f.Write(content)
		w.Close()
		res, err := c.Post(b.web.URL+"/imports", w.FormDataContentType(), &buf)
		return res.StatusCode, body(t, res, err)
	}
	if code, s := up(file); code != 200 || !strings.Contains(s, "This server did not see any of this itself") || strings.Count(s, "ana@example.com<") != 12 {
		t.Fatal(code, s)
	}
	if b.kinds() != "" {
		t.Fatal("mixed with its own findings")
	}
	bad := bytes.Clone(file)
	bad[len(bad)/3] ^= 1
	if code, s := up(bad); code != 400 || !strings.Contains(s, "Not imported") {
		t.Fatal(code)
	}
	if es, _ := os.ReadDir(filepath.Join(b.dir, "imports")); len(es) != 1 {
		t.Fatal(es)
	}
	if res, _ := c.Get(b.web.URL + "/imports/..%2f..%2fserver"); res.StatusCode != 404 {
		t.Error(res.StatusCode)
	}
}
