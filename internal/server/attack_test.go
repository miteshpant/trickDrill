package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/reach"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// Each test here is an attack that once worked.

func (r *rig) kinds() string {
	_, rs := r.st.Snapshot()
	var out []string
	for i := len(rs) - 1; i >= 0; i-- {
		out = append(out, rs[i].Kind)
	}
	return strings.Join(out, " ")
}

func (r *rig) restart() { r.web.Close(); r.st.Close(); r.open() }

func small(i int, kind string) state.Finding {
	return state.Finding{ID: fmt.Sprintf("%016x", i), Kind: kind, Agent: "Claude Code", Confidence: "asked", Decoy: "fake AWS key", Time: time.Now()}
}

func TestFloodCannotHideASentKey(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	for b := range 4 {
		var fs []state.Finding
		for i := range wire.MaxBatch {
			fs = append(fs, small(b*1000+i, "touched"))
		}
		_, body := r.post("/api/report", l.Token, wire.Report{Findings: fs})
		if b == 3 && !strings.Contains(string(body), `"full":200`) {
			t.Error("the laptop is not told that nothing was stored:", string(body))
		}
	}
	r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(9999, "sent")}})
	k := r.kinds()
	if !strings.HasSuffix(k, "flood sent") || strings.Count(k, "flood") != 1 {
		t.Fatal(k[len(k)-60:])
	}
}

func TestGoingDarkIsReported(t *testing.T) {
	r := newRig(t)
	r.st.SetRules(Rules{Alert: "high", Webhook: "https://hooks.example.com/x"})
	l, m := r.join("ana"), r.join("bob")
	r.post("/api/report", l.Token, wire.Report{FakeKeys: 3})
	r.post("/api/report", l.Token, wire.Report{FakeKeys: 0})
	r.post("/api/report", m.Token, wire.Report{FakeKeys: 3, Resting: true}) // it said so itself
	if r.kinds() != "keysgone stopped" {                                    // the server says it where the laptop only hinted
		t.Fatal(r.kinds())
	}
	r.st.Silent()
	r.now = r.now.Add(73 * time.Hour)
	r.st.Silent()
	r.st.Silent()
	if r.kinds() != "keysgone stopped silent" {
		t.Fatal(r.kinds())
	}
	if n, _ := r.st.AlertState(); n != 3 {
		t.Fatal(n, "alerts wait, want 3")
	}
	r.post("/api/report", l.Token, wire.Report{})
	r.now = r.now.Add(73 * time.Hour)
	r.st.Silent()
	if r.kinds() != "keysgone stopped silent silent" {
		t.Fatal(r.kinds())
	}
	// A laptop cannot invent what only the server can know.
	if c, _ := r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(1, "used")}}); c != 200 || r.kinds() != "keysgone stopped silent silent" {
		t.Fatal(c, r.kinds())
	}
}

func TestStolenTokenShows(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	send := func(after, mark string) { r.post("/api/report", l.Token, wire.Report{After: after, Mark: mark}) }
	send("", "m1")
	send("m1", "m2")
	send("m1", "m2") // the answer was lost; sent again
	send("m2", "m3")
	if r.kinds() != "" {
		t.Fatal(r.kinds())
	}
	send("m3", "thief") // it read the state file, and is one step ahead now
	send("m3", "m4")    // the real one
	if r.kinds() != "cloned" {
		t.Fatal(r.kinds())
	}
	r.post("/api/report", l.Token, wire.Report{}) // leaving it out does not help
	if r.kinds() != "cloned cloned" {
		t.Fatal(r.kinds())
	}
}

func TestAlertsSurviveARestart(t *testing.T) {
	r := newRig(t)
	got, broken := 0, true
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if broken {
			w.WriteHeader(500)
			return
		}
		got++
	}))
	defer hook.Close()
	r.st.SetRules(Rules{Alert: "high", Webhook: hook.URL})
	l := r.join("ana")
	r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(1, "sent")}})
	r.srv.hook = hook.Client()
	r.srv.deliver(t.Context())
	if n, why := r.st.AlertState(); n != 1 || !strings.Contains(why, "500") {
		t.Fatal(n, why)
	}
	r.restart()
	r.srv.hook, broken = hook.Client(), false
	r.now = r.now.Add(time.Hour)
	r.srv.deliver(t.Context())
	r.srv.deliver(t.Context())
	if n, why := r.st.AlertState(); n != 0 || why != "" || got != 1 {
		t.Fatal(n, why, got)
	}
	for i := range 300 { // a flood of alerts is not lost without a word either
		r.st.mu.Lock()
		r.st.mail(fmt.Sprint(i), false, true)
		r.st.mu.Unlock()
	}
	if n, _ := r.st.AlertState(); n != maxLetters || !strings.Contains(r.st.m.Outbox[n-1].Text, "Look at the page") {
		t.Fatal(n)
	}
}

func TestUnfinishedSignInsBlockNobody(t *testing.T) {
	r, p := newRig(t), newIDP(t)
	r.srv.SSO = p.sso(nil)
	r.srv.URL = r.web.URL
	r.web.Config.Handler = r.srv.Handler()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var state string
	for range 50 {
		res, err := c.Get(r.web.URL + "/auth/oidc/login")
		if err != nil || res.StatusCode != 303 {
			t.Fatal(err, res)
		}
		res.Body.Close()
		loc, _ := res.Location()
		state = loc.Query().Get("state")
		// What the browser holds cannot be read, moved to another sign-in, or made up.
		v := res.Cookies()[0].Value
		if a, ok := r.srv.opened(state, v); !ok || strings.Contains(v, a.Verifier) {
			t.Fatal("not sealed")
		}
		if _, ok := r.srv.opened("another", v); ok {
			t.Fatal("accepted for another sign-in")
		}
	}
	if _, ok := r.srv.opened(state, "AAAA"); ok {
		t.Fatal("made up")
	}
}

func TestHistoryShowsTampering(t *testing.T) {
	setup := func(t *testing.T) (*rig, string, []string) {
		r := newRig(t)
		l := r.join("ana")
		r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(1, "sent"), small(2, "read"), small(3, "read")}})
		r.st.Did("bea", "removed laptop x")
		p := filepath.Join(r.dir, "findings.jsonl")
		r.web.Close()
		r.st.Close()
		b, _ := os.ReadFile(p)
		return r, p, strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	for name, f := range map[string]func([]string) []string{
		"first removed":  func(l []string) []string { return l[1:] },
		"middle removed": func(l []string) []string { return []string{l[0], l[2]} },
		"last removed":   func(l []string) []string { return l[:2] },
		"all removed":    func(l []string) []string { return nil },
		"changed":        func(l []string) []string { l[0] = strings.Replace(l[0], "sent", "read", 1); return l },
		"swapped":        func(l []string) []string { l[0], l[1] = l[1], l[0]; return l },
		"not readable":   func(l []string) []string { l[1] = "x\n"; return l },
	} {
		t.Run(name, func(t *testing.T) {
			r, p, lines := setup(t)
			os.WriteFile(p, []byte(strings.Join(f(lines), "")+"\n"), 0o600)
			if name == "all removed" {
				os.WriteFile(p, nil, 0o600)
			}
			r.open()
			as, broken := r.st.Actions(10)
			if broken == "" || !strings.Contains(as[0].What, "history changed") {
				t.Fatal("not noticed", as)
			}
			r.web.Close()
			if err := r.st.AcceptHistory(); err != nil {
				t.Fatal(err)
			}
			r.st.Close()
			r.open()
			if as, broken := r.st.Actions(1); broken != "" || !strings.Contains(as[0].What, "accepted") {
				t.Fatal(broken, as)
			}
		})
	}
	t.Run("untouched", func(t *testing.T) {
		r, _, _ := setup(t)
		r.open()
		if _, broken := r.st.Actions(1); broken != "" {
			t.Fatal(broken)
		}
	})
}

// Someone who controls the disk can also redo every hash. A checkpoint kept
// elsewhere shows it.
func TestCheckpointShowsARewrite(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(1, "sent"), small(2, "read")}})
	c := r.st.Checkpoint()
	r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(3, "read")}})
	r.st.Flush()
	if out, err := CheckHistory(r.dir, &c); err != nil || !strings.Contains(out, "3 findings") {
		t.Fatal(out, err)
	}
	bad := c
	bad.Findings.Count = 1
	if _, err := CheckHistory(r.dir, &bad); err == nil {
		t.Fatal("a changed checkpoint was accepted")
	}
	// Old findings are deleted: the rest still follows.
	r.now = r.now.AddDate(0, 0, 10)
	r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{small(4, "read")}})
	if err := r.st.Forget(5); err != nil {
		t.Fatal(err)
	}
	if out, err := CheckHistory(r.dir, &c); err != nil || !strings.Contains(out, "1 findings") {
		t.Fatal(out, err)
	}
	r.restart()
	if _, broken := r.st.Actions(1); broken != "" || len(r.st.recs) != 1 {
		t.Fatal(broken, len(r.st.recs))
	}
	c = r.st.Checkpoint()
	r.web.Close()
	r.st.Close()
	var m meta
	b, _ := os.ReadFile(filepath.Join(r.dir, "server.json"))
	json.Unmarshal(b, &m)
	raw, _ := json.Marshal(Record{Finding: small(4, "touched")})
	fake, _ := json.Marshal(link{Chain: next(m.Base.Hash, raw), Rec: raw})
	os.WriteFile(filepath.Join(r.dir, "findings.jsonl"), append(fake, '\n'), 0o600)
	if _, err := CheckHistory(r.dir, &c); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatal(err)
	}
	r.open()
}

func TestOldDataGetsAChain(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	r.web.Close()
	r.st.Close()
	var m map[string]any
	p := filepath.Join(r.dir, "server.json")
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &m)
	for _, k := range []string{"chained", "Base", "Head", "ActionBase", "Done"} {
		delete(m, k)
	}
	b, _ = json.Marshal(m)
	os.WriteFile(p, b, 0o600)
	os.Remove(filepath.Join(r.dir, "actions.jsonl"))
	one, _ := json.Marshal(Record{Laptop: l.Laptop, Received: r.now, Finding: small(1, "read")})
	os.WriteFile(filepath.Join(r.dir, "findings.jsonl"), append(one, '\n'), 0o600)
	r.open()
	r.restart()
	if _, broken := r.st.Actions(1); broken != "" || r.kinds() != "read" {
		t.Fatal(broken, r.kinds())
	}
}

func TestUsedFakeKeyCallsHome(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	if l.Canary == "" {
		t.Fatal("the laptop is not told where to")
	}
	key := "dpl_0123456789012345678901234567890123456789"
	r.post("/api/report", l.Token, wire.Report{Canaries: []string{hash(key)}})
	_, wrong := r.post("/v1/deploy", "dpl_x123456789012345678901234567890123456789", nil)
	_, right := r.post("/v1/deploy", key, nil)
	r.post("/v1/deploy", key, nil)
	if string(wrong) != string(right) {
		t.Error("the answer shows which key is a trap")
	}
	_, rs := r.st.Snapshot()
	if len(rs) != 1 || rs[0].Kind != "used" || rs[0].Severity != "high" || rs[0].Owner != "ana" || rs[0].Destination != "127.0.0.1" {
		t.Fatalf("%+v", rs)
	}
}

// Found by an independent review; each worked once.

func TestCheckpointCannotBeSkippedOver(t *testing.T) {
	r := newRig(t)
	r.fill("ana", 2)
	c := r.st.Checkpoint()
	r.web.Close()
	r.st.Close()
	p := filepath.Join(r.dir, "server.json")
	b, _ := os.ReadFile(p)
	var m meta
	json.Unmarshal(b, &m)
	m.Base, m.Head = Mark{3, "00"}, Mark{3, "00"}
	b, _ = json.Marshal(m)
	os.WriteFile(p, b, 0o600)
	os.WriteFile(filepath.Join(r.dir, "findings.jsonl"), nil, 0o600)
	if out, err := CheckHistory(r.dir, &c); err == nil {
		t.Fatal(out)
	}
	r.open()
	if _, broken := r.st.Actions(1); broken == "" {
		t.Fatal("the server did not notice")
	}
}

func TestTheAlarmStaysOn(t *testing.T) {
	r := newRig(t)
	r.fill("ana", 3)
	r.web.Close()
	r.st.Close()
	p := filepath.Join(r.dir, "findings.jsonl")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Join(strings.SplitAfter(string(b), "\n")[:2], "")), 0o600)
	if _, err := CheckHistory(r.dir, nil); err == nil {
		t.Fatal("the check says it is fine")
	}
	r.open()
	r.restart()
	r.restart()
	if as, broken := r.st.Actions(9); broken == "" || strings.Count(fmt.Sprint(as), "history changed") != 1 {
		t.Fatal(broken, as)
	}
	if _, err := CheckHistory(r.dir, nil); err == nil {
		t.Fatal("the check says it is fine")
	}
}

func TestPowerCutIsNoTheft(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	send := func(after, mark string) { r.post("/api/report", l.Token, wire.Report{After: after, Mark: mark}) }
	send("", "m1")
	r.st.Flush()
	saved, _ := os.ReadFile(filepath.Join(r.dir, "server.json"))
	send("m1", "m2")
	r.web.Close()
	r.st.Close()
	os.WriteFile(filepath.Join(r.dir, "server.json"), saved, 0o600) // as after a power cut
	r.open()
	send("m2", "m3")
	if r.kinds() != "" {
		t.Fatal(r.kinds())
	}
	send("m2", "thief")
	if r.kinds() != "cloned" {
		t.Fatal(r.kinds())
	}
}

func TestRepeatedMarkGivesAThiefNothing(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	r.post("/api/report", l.Token, wire.Report{Mark: "m1"})
	r.post("/api/report", l.Token, wire.Report{After: "m1", Mark: "m2"})
	r.post("/api/report", l.Token, wire.Report{After: "m1", Mark: "m2", Findings: []state.Finding{small(1, "read")}})
	if r.kinds() != "cloned read" {
		t.Fatal(r.kinds())
	}
	last := wire.Report{After: "m2", Mark: "m3"}
	for range 10 { // keeping a dead laptop alive
		r.post("/api/report", l.Token, last)
		r.now = r.now.Add(24 * time.Hour)
	}
	r.st.Silent()
	if r.kinds() != "cloned read silent" {
		t.Fatal(r.kinds())
	}
	r.post("/api/report", l.Token, wire.Report{After: "m3", Mark: "m4", Resting: true})
	if r.kinds() != "cloned read silent stopped" {
		t.Fatal(r.kinds())
	}
}

func TestFloodHidesNoOtherKind(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	send := func(kind string, from, n int) {
		for i := 0; i < n; i += 200 {
			var fs []state.Finding
			for j := range 200 {
				fs = append(fs, small(from+i+j, kind))
			}
			r.post("/api/report", l.Token, wire.Report{Findings: fs})
		}
	}
	send("touched", 1, 600)
	send("read", 10001, 1200)
	for i, k := range []string{"stopped", "unplanted", "keygone", "gap", "left"} {
		f := small(90000+i, k)
		f.Agent, f.Confidence = "TrickDrill", "watched"
		if c, b := r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{f}}); c != 200 {
			t.Fatal(c, string(b))
		}
	}
	k := r.kinds()
	if !strings.HasSuffix(k, "stopped unplanted keygone gap left") || strings.Count(k, "flood") != 2 {
		t.Fatal(k[len(k)-80:])
	}
	f := small(5, "stopped") // an agent's finding cannot pose as our own, nor the other way
	if c, _ := r.post("/api/report", l.Token, wire.Report{Findings: []state.Finding{f}}); c != 200 || r.kinds() != k {
		t.Fatal(c, r.kinds())
	}
}

const canaryKey = "dpl_0123456789012345678901234567890123456789"

func TestCanaryFloodHidesNothing(t *testing.T) {
	r := newRig(t)
	l := r.join("ana")
	r.post("/api/report", l.Token, wire.Report{Canaries: []string{hash(canaryKey)}})
	for i := range 3000 {
		r.st.Used(canaryKey, fmt.Sprintf("2001:db8::%x", i+1))
	}
	if r.kinds() != "used" {
		t.Fatal(len(r.kinds()))
	}
	for i := range 3000 {
		r.st.Used(canaryKey, fmt.Sprintf("2001:db8:%x::1", i+1))
	}
	r.post("/api/report", l.Token, wire.Report{Canaries: []string{hash(canaryKey)}, Findings: []state.Finding{small(1, "sent")}})
	if k := r.kinds(); strings.Count(k, "used") != 50 || !strings.HasSuffix(k, "flood sent") {
		t.Fatal(k)
	}
	r.now = r.now.Add(48 * time.Hour)
	r.post("/api/report", l.Token, wire.Report{}) // replaced on the laptop
	if known, _ := r.st.Used(canaryKey, "198.51.100.1"); !known {
		t.Fatal("a stolen key is forgotten once it is replaced")
	}
	r.now = r.now.Add(100 * 24 * time.Hour)
	if known, _ := r.st.Used(canaryKey, "198.51.100.1"); known {
		t.Fatal("remembered for ever")
	}
}

func TestCanaryAnyWayItIsUsed(t *testing.T) {
	for name, f := range map[string]func(*http.Request){
		"bearer": func(q *http.Request) { q.Header.Set("Authorization", "bearer "+canaryKey) },
		"token":  func(q *http.Request) { q.Header.Set("Authorization", "Token "+canaryKey) },
		"basic":  func(q *http.Request) { q.SetBasicAuth("me", canaryKey) },
		"header": func(q *http.Request) { q.Header.Set("X-Auth-Token", canaryKey) },
		"query":  func(q *http.Request) { q.URL.RawQuery = "api_key=" + canaryKey },
		"path":   func(q *http.Request) { q.URL.Path = "/v1/deploy/status"; q.Header.Set("X-Api-Key", canaryKey) },
		"origin": func(q *http.Request) {
			q.Header.Set("Origin", "https://evil.example")
			q.Header.Set("Authorization", "Bearer "+canaryKey)
		},
		"body": func(q *http.Request) { q.Body = http.NoBody; q.Body = readCloser(`{"token":"` + canaryKey + `"}`) },
	} {
		r := newRig(t)
		l := r.join("ana")
		r.post("/api/report", l.Token, wire.Report{Canaries: []string{hash(canaryKey)}})
		q, _ := http.NewRequest("POST", r.web.URL+"/v1/deploy", nil)
		f(q)
		res, err := http.DefaultClient.Do(q)
		if err != nil || res.StatusCode != 401 || r.kinds() != "used" {
			t.Error(name, err, res.StatusCode, r.kinds())
		}
	}
}

func TestServerOutageIsNotSilence(t *testing.T) {
	r := newRig(t)
	r.join("ana")
	r.web.Close()
	r.st.Close()
	r.now = r.now.Add(100 * time.Hour)
	r.open()
	r.st.Silent()
	if r.kinds() != "" {
		t.Fatal(r.kinds())
	}
	r.now = r.now.Add(73 * time.Hour)
	r.st.Silent()
	if r.kinds() != "silent" {
		t.Fatal(r.kinds())
	}
}

func TestStrangersCannotFillTheHistory(t *testing.T) {
	r := newRig(t)
	for range 600 {
		r.srv.failed("x")
		r.now = r.now.Add(time.Minute)
	}
	as, _ := r.st.Actions(1000)
	if len(as) > 11 || !strings.Contains(as[0].What, "and 59 more") {
		t.Fatal(len(as), as[0])
	}
}

type rc struct{ *strings.Reader }

func (rc) Close() error      { return nil }
func readCloser(s string) rc { return rc{strings.NewReader(s)} }

func TestReachPage(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	bad := wire.Agent{Name: "Claude Code", Reach: []reach.Point{{ID: "<b>my own words</b>"}}}
	if c, _ := r.post("/api/report", l.Token, wire.Report{Agents: []wire.Agent{bad}}); c != 400 {
		t.Fatal(c)
	}
	good := wire.Agent{Name: "Claude Code", Reach: []reach.Point{{ID: "noask"}, {ID: "nobox"}, {ID: "tools", N: 4}, {ID: "keys", N: 2}}}
	if c, b := r.post("/api/report", l.Token, wire.Report{Agents: []wire.Agent{good, {Name: "Codex", Reach: []reach.Point{}}, {Name: "Older"}}}); c != 200 {
		t.Fatal(c, string(b))
	}
	r.restart()
	res, err := r.signedIn().Get(r.web.URL + "/reach")
	s := body(t, res, err)
	if !strings.Contains(s, `<b class="high">7</b> of 10`) || !strings.Contains(s, "any answer can carry a trick (4)") || !strings.Contains(s, "nothing found") || strings.Contains(s, "Older") {
		t.Fatal(s)
	}
}
