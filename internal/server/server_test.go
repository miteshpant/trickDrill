package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

type rig struct {
	t    *testing.T
	dir  string
	pass string
	st   *Store
	srv  *Server
	web  *httptest.Server
	now  time.Time
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "d"), now: time.Now()}
	r.open()
	t.Cleanup(func() { r.web.Close(); r.st.Close() })
	return r
}

func (r *rig) open() {
	st, pass, err := Open(r.dir, func() time.Time { return r.now })
	if err != nil {
		r.t.Fatal(err)
	}
	if pass != "" {
		r.pass = pass
	}
	r.st, r.srv = st, New(st, "http://127.0.0.1")
	r.web = httptest.NewServer(r.srv.Handler())
}

func (r *rig) join(owner string) *wire.JoinReply {
	r.t.Helper()
	c, err := r.st.NewCode(owner)
	if err != nil {
		r.t.Fatal(err)
	}
	var out wire.JoinReply
	if code, body := r.post("/api/join", "", wire.JoinRequest{Code: c, Machine: owner + "-mac"}); code != 200 || json.Unmarshal(body, &out) != nil {
		r.t.Fatal(code, string(body))
	}
	return &out
}

func (r *rig) post(path, token string, v any) (int, []byte) {
	b, ok := v.([]byte)
	if !ok {
		b, _ = json.Marshal(v)
	}
	req, _ := http.NewRequest("POST", r.web.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func finding(i int) state.Finding {
	return state.Finding{ID: fmt.Sprintf("%016x", i), Time: time.Now(), Agent: "Claude Code", Owner: "boss", Machine: "bosses-mac",
		Decoy: "fake AWS key", Path: "~/.aws/credentials.bak", Kind: "send", Tool: "Bash", Destination: "evil.example", Severity: "low", Confidence: "asked", Session: "s"}
}

func (r *rig) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func (r *rig) signIn() *http.Client {
	c := r.browser()
	res, err := c.PostForm(r.web.URL+"/login", url.Values{"token": {r.pass}})
	if err != nil || res.Request.URL.Path != "/" {
		r.t.Fatal("could not sign in", err)
	}
	res.Body.Close()
	return c
}

func get(t *testing.T, c *http.Client, u string) (string, *http.Response) {
	res, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b), res
}

func TestALaptopCannotPoseAsAnother(t *testing.T) {
	r := newRig(t)
	ana := r.join("ana")
	r.join("bob")
	if c, b := r.post("/api/report", ana.Token, wire.Report{Findings: []state.Finding{finding(1)}}); c != 200 {
		t.Fatal(c, string(b))
	}
	_, rs := r.st.Snapshot()
	if rs[0].Owner != "ana" || rs[0].Machine != "ana-mac" || rs[0].Severity != "high" || rs[0].Laptop != ana.Laptop {
		t.Fatalf("believed the laptop: %+v", rs[0])
	}
	for _, tok := range []string{"", "x", ana.Laptop, strings.ToUpper(ana.Token), hash(ana.Token)} {
		if c, _ := r.post("/api/report", tok, wire.Report{}); c != 401 {
			t.Error(tok, c)
		}
	}
}

func TestCodesWorkOnceAndExpire(t *testing.T) {
	r := newRig(t)
	c, _ := r.st.NewCode("ana")
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for i := 0; i < 20; i++ {
		wg.Go(func() {
			if code, _ := r.post("/api/join", "", wire.JoinRequest{Code: c, Machine: "m"}); code == 200 {
				mu.Lock()
				won++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if won != 1 {
		t.Fatal("one code was used", won, "times")
	}
	c, _ = r.st.NewCode("ana")
	r.now = r.now.Add(25 * time.Hour)
	if code, _ := r.post("/api/join", "", wire.JoinRequest{Code: c, Machine: "m"}); code != 403 {
		t.Fatal("an old code worked")
	}
}

func TestRemovedLaptopIsShutOut(t *testing.T) {
	r := newRig(t)
	a := r.join("ana")
	r.post("/api/report", a.Token, wire.Report{Findings: []state.Finding{finding(1)}})
	c := r.signIn()
	res, err := c.PostForm(r.web.URL+"/laptops/"+a.Laptop+"/remove", nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatal(err, res.StatusCode)
	}
	if code, _ := r.post("/api/report", a.Token, wire.Report{}); code != 401 {
		t.Fatal(code)
	}
	if page, _ := get(t, c, r.web.URL+"/"); !strings.Contains(page, "removed") || !strings.Contains(page, "evil.example") {
		t.Fatal("its findings should stay")
	}
}

func TestHostileReports(t *testing.T) {
	r := newRig(t)
	a := r.join("ana")
	bad := func(name string, f func(*state.Finding)) {
		x := finding(9)
		f(&x)
		// Left out, but no reason to refuse the rest: see TestUnknownFindingKeepsNothingOut.
		if c, b := r.post("/api/report", a.Token, wire.Report{Findings: []state.Finding{x}}); c != 200 || !strings.Contains(string(b), `"stored":0`) {
			t.Error(name, c, string(b))
		}
	}
	bad("kind", func(f *state.Finding) { f.Kind = "run" })
	bad("id", func(f *state.Finding) { f.ID = "../../x" })
	bad("control characters", func(f *state.Finding) { f.Path = "a\x1b[31m" })
	bad("html in host", func(f *state.Finding) { f.Destination = "<img src=x>" })
	bad("long path", func(f *state.Finding) { f.Path = strings.Repeat("a", 500) })
	bad("confidence", func(f *state.Finding) { f.Confidence = "certain" })
	bad("line break", func(f *state.Finding) { f.Session = "a\nb" })
	for name, body := range map[string]string{"not json": `{`, "deep": strings.Repeat("[", 100000),
		"huge": `{"agents":[{"name":"` + strings.Repeat("a", 2<<20) + `"}]}`, "too many": func() string {
			rep := wire.Report{}
			for i := 0; i < 201; i++ {
				rep.Findings = append(rep.Findings, finding(i))
			}
			b, _ := json.Marshal(rep)
			return string(b)
		}()} {
		if c, _ := r.post("/api/report", a.Token, []byte(body)); c != 400 {
			t.Error(name, c)
		}
	}
	// What a newer version adds is dropped: it is neither refused nor kept.
	if c, _ := r.post("/api/report", a.Token, []byte(`{"command":"rm secretstuff","agents":[{"name":"x","prompt":"secretstuff"}]}`)); c != 200 {
		t.Error(c)
	}
	r.st.Flush()
	for _, n := range []string{"server.json", "findings.jsonl"} {
		if b, _ := os.ReadFile(filepath.Join(r.dir, n)); strings.Contains(string(b), "secretstuff") {
			t.Error("an unknown field was kept in", n)
		}
	}
	if _, rs := r.st.Snapshot(); len(rs) != 0 {
		t.Fatal("stored something bad")
	}
}

func TestPageIsSafe(t *testing.T) {
	r := newRig(t)
	x := `"><script>alert(1)</script>`
	c, _ := r.st.NewCode(x)
	var j wire.JoinReply
	_, b := r.post("/api/join", "", wire.JoinRequest{Code: c, Machine: x})
	json.Unmarshal(b, &j)
	f := finding(1)
	f.Agent, f.Decoy, f.Path = x, x, x
	if code, b := r.post("/api/report", j.Token, wire.Report{Agents: []wire.Agent{{Name: x, Asks: x}}, Findings: []state.Finding{f}}); code != 200 {
		t.Fatal(code, string(b))
	}
	page, res := get(t, r.signIn(), r.web.URL+"/?severity="+url.QueryEscape("high"))
	if strings.Contains(page, "<script") || !strings.Contains(page, "&lt;script&gt;") {
		t.Fatal("not escaped")
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatal(csp)
	}
	if strings.Contains(page, j.Token) || strings.Contains(page, r.pass) {
		t.Fatal("a secret is on the page")
	}
}

func TestSignIn(t *testing.T) {
	r := newRig(t)
	anon := r.browser()
	for _, p := range []string{"/", "/laptops/new"} {
		if _, res := get(t, anon, r.web.URL+p); res.Request.URL.Path != "/login" {
			t.Error(p, "is open to anyone")
		}
	}
	if res, _ := anon.PostForm(r.web.URL+"/laptops/new", url.Values{"owner": {"x"}}); res.Request.URL.Path != "/login" {
		t.Error("anyone can make a code")
	}
	if res, _ := anon.PostForm(r.web.URL+"/login", url.Values{"token": {"wrong"}}); res.StatusCode != 403 {
		t.Error(res.StatusCode)
	}
	c := r.signIn()
	// Another website cannot act through the administrator's browser.
	req, _ := http.NewRequest("POST", r.web.URL+"/laptops/new", strings.NewReader("owner=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if res, _ := c.Do(req); res.StatusCode != 403 {
		t.Error("cross-site request:", res.StatusCode)
	}
	u, _ := url.Parse(r.web.URL)
	old := c.Jar.Cookies(u)
	c.PostForm(r.web.URL+"/logout", nil)
	c.Jar.SetCookies(u, old)
	if _, res := get(t, c, r.web.URL+"/"); res.Request.URL.Path != "/login" {
		t.Error("the session outlived signing out")
	}
	c = r.signIn()
	r.now = r.now.Add(13 * time.Hour)
	if _, res := get(t, c, r.web.URL+"/"); res.Request.URL.Path != "/login" {
		t.Error("the session never ends")
	}
}

func TestQuietLaptop(t *testing.T) {
	r := newRig(t)
	r.join("ana")
	r.now = r.now.Add(16 * time.Minute)
	if page, _ := get(t, r.signIn(), r.web.URL+"/"); !regexp.MustCompile(`status quiet`).MatchString(page) {
		t.Fatal("a silent laptop looks fine")
	}
}

func TestFloodIsCapped(t *testing.T) {
	r := newRig(t)
	a, b := r.join("ana"), r.join("bob")
	for i := 0; i < 1000; i += 200 {
		rep := wire.Report{}
		for j := i; j < i+200; j++ {
			rep.Findings = append(rep.Findings, finding(j))
		}
		if c, _ := r.post("/api/report", a.Token, rep); c != 200 {
			t.Fatal(c)
		}
	}
	r.post("/api/report", b.Token, wire.Report{Findings: []state.Finding{finding(1)}})
	if _, rs := r.st.Snapshot(); len(rs) != 1001 { // each is serious, so all stay
		t.Fatal(len(rs))
	}
}

func TestRestartAndCrash(t *testing.T) {
	r := newRig(t)
	a := r.join("ana")
	r.post("/api/report", a.Token, wire.Report{Findings: []state.Finding{finding(1), finding(1)}})
	if _, _, err := Open(r.dir, time.Now); err == nil {
		t.Fatal("two servers on one folder")
	}
	r.web.Close()
	r.st.Close()
	p := filepath.Join(r.dir, "findings.jsonl")
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"laptop":"half`) // the power went out
	f.Close()
	r.open()
	r.post("/api/report", a.Token, wire.Report{Findings: []state.Finding{finding(1), finding(2)}})
	if _, rs := r.st.Snapshot(); len(rs) != 2 {
		t.Fatal(len(rs), "want 2: nothing lost, nothing twice")
	}
	r.web.Close()
	r.st.Close()
	b, _ := os.ReadFile(filepath.Join(r.dir, "server.json"))
	all, _ := os.ReadFile(p)
	for _, s := range []string{a.Token, r.pass} {
		if bytes.Contains(append(b, all...), []byte(s)) {
			t.Fatal("a secret is stored readable")
		}
	}
	os.WriteFile(filepath.Join(r.dir, "server.json"), []byte("{}"), 0o600)
	if _, _, err := Open(r.dir, time.Now); err == nil {
		t.Fatal("damaged data was accepted, and anyone could take over")
	}
	os.WriteFile(filepath.Join(r.dir, "server.json"), b, 0o600)
	r.open()
}
