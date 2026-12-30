package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

var idN int

func fnd(kind, session, decoy, dest string, at time.Time) state.Finding {
	idN++
	f := state.Finding{ID: fmt.Sprintf("%016x", idN), Time: at, Agent: "Claude Code", Kind: kind, Session: session, Decoy: decoy, Destination: dest, Confidence: "log"}
	if state.Own[kind] {
		f.Agent, f.Confidence = "TrickDrill", "watched"
	}
	return f
}

func (r *rig) tell(l *wire.JoinReply, fs ...state.Finding) wire.ReportReply {
	r.t.Helper()
	k := r.st
	k.mu.Lock()
	after := k.m.Laptops[l.Laptop].Mark
	k.mu.Unlock()
	idN++
	var last wire.ReportReply
	if code, b := r.post("/api/report", l.Token, wire.Report{Mark: fmt.Sprint("m", idN), After: after, FakeKeys: 5, Findings: fs}); code != 200 {
		r.t.Fatalf("report: %d %s", code, b)
	} else if err := json.Unmarshal(b, &last); err != nil {
		r.t.Fatal(err)
	}
	return last
}

func (r *rig) open1(want int) []Incident {
	r.t.Helper()
	var out []Incident
	for _, x := range r.st.Incidents(nil) {
		if !x.Closed {
			out = append(out, x)
		}
	}
	if len(out) != want {
		r.t.Fatalf("%d open incidents, want %d: %+v", len(out), want, out)
	}
	return out
}

// Something this server does not know must not keep out a real theft.
func TestUnknownFindingKeepsNothingOut(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	odd := fnd("fromthefuture", "", "", "", r.now)
	odd2 := fnd("read", "", "", "", r.now)
	odd2.Path = "\x1b[2J"
	got := r.tell(l, odd, fnd("send", "s1", "k", "evil.example", r.now), odd2)
	if got.Stored != 1 || len(got.Kinds) == 0 {
		t.Errorf("%+v", got)
	}
	r.open1(1)
	ls, _ := r.st.Snapshot()
	if ls[0].Refused != 2 {
		t.Errorf("%d refused", ls[0].Refused)
	}
}

func TestIncidentsOfThreeLaptops(t *testing.T) {
	r := newRig(t)
	for _, who := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		l := r.join(who)
		r.tell(l, fnd("read", "s", "k", "", r.now), fnd("connect", "", "", "192.0.2.1:443", r.now), fnd("drillsent", "", "k", "", r.now), fnd("touched", "s", "k", "", r.now))
		r.now = r.now.Add(time.Minute)
		r.tell(l, fnd("send", "s", "k", "evil.example", r.now))
	}
	for _, x := range r.open1(3) {
		if x.N != 2 || x.Severity != "high" || x.Steps[0] != opens["send"] {
			t.Errorf("%+v", x)
		}
	}
	say := func() string { b, _ := json.Marshal(r.st.Incidents(nil)); return string(b) }
	before := say()
	r.restart()
	if after := say(); after != before {
		t.Errorf("after a restart:\n%s\nbefore:\n%s", after, before)
	}
}

func TestIncidentsDoNotTrustTheLaptop(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.tell(l, fnd("read", "", "k", "", r.now))
	r.now = r.now.Add(5 * time.Minute)
	r.tell(l, fnd("send", "", "k", "x", r.now.AddDate(0, -3, 0))) // says it was long ago
	if x := r.open1(1); x[0].N != 2 {
		t.Errorf("a false date split it: %+v", x)
	}
	r.tell(l, fnd("read", "other", "k", "", r.now)) // no session to compare with
	r.now = r.now.Add(2 * time.Hour)
	r.tell(l, fnd("read", "third", "k", "", r.now))
	r.open1(2)
	r.now = r.now.Add(10 * 24 * time.Hour)
	r.tell(l)
	r.now = r.now.Add(time.Minute)
	r.tell(l, fnd("cloned", "", "", "", r.now)) // only the server says that
	r.open1(2)
}

func TestClosedIncidentAndLateUse(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.tell(l, fnd("read", "s", "k", "", r.now))
	x := r.open1(1)[0]
	if err := r.st.CloseIncident(x.ID, "nonsense", "me", 1); err == nil {
		t.Error("any reason will do")
	}
	if err := r.st.CloseIncident(x.ID, "no", "me", 1); err != nil {
		t.Fatal(err)
	}
	if err := r.st.CloseIncident(x.ID, "real", "you", 1); err == nil {
		t.Error("closed twice")
	}
	r.open1(0)
	r.now = r.now.Add(time.Minute)
	r.tell(l, fnd("send", "s", "k", "evil.example", r.now))
	y := r.open1(1)[0]
	if y.Follows != x.ID || y.ID == x.ID {
		t.Errorf("%+v", y)
	}
	r.now = r.now.Add(40 * 24 * time.Hour)
	r.st.mu.Lock()
	r.st.keep(r.st.m.Laptops[l.Laptop], []state.Finding{{ID: secretID(), Time: r.now, Agent: "Someone", Kind: "used", Severity: "high", Decoy: "k", Destination: "192.0.2.9", Confidence: "received"}}, nil)
	r.st.mu.Unlock()
	if z := r.open1(1)[0]; z.ID != y.ID || z.Steps[0] != opens["used"] || z.Agent != "Claude Code" {
		t.Errorf("a later use belongs to it: %+v", z)
	}
	r.restart()
	r.open1(1)
	if n := len(r.st.Incidents(nil)); n != 2 {
		t.Errorf("%d after a restart", n)
	}
}

func TestLaptopCannotFloodIncidentsOrAlerts(t *testing.T) {
	r := newRig(t)
	bad, good := r.join("bad@example.com"), r.join("good@example.com")
	r.st.SetRules(Rules{Alert: "high", Webhook: "https://hooks.example.com/x"})
	for i := range 300 {
		r.tell(bad, fnd("send", fmt.Sprint("s", i), fmt.Sprint("k", i), "x", r.now))
	}
	if n := len(r.open1(mostADay)); n != mostADay {
		t.Error(n)
	}
	r.tell(good, fnd("send", "s", "k", "evil.example", r.now))
	r.tell(bad, fnd("tampered", "", "", "", r.now))
	all := r.letters()
	text := strings.Join(all, "")
	if len(all) != 33 || !strings.Contains(text, "good@example.com") || !strings.Contains(text, "caused more than") || !strings.Contains(all[len(all)-1], "damaged") {
		t.Errorf("%d alerts, the last: %q", len(all), all[len(all)-1])
	}
	if !strings.Contains(all[0], "http://127.0.0.1/incidents/") {
		t.Error("no link: " + all[0])
	}
	// The same step again is no news.
	r.tell(good, fnd("send", "s", "k", "evil.example", r.now))
	if n, _ := r.st.AlertState(); n != len(all) {
		t.Error("told the same twice")
	}
}

func TestEraseAndKeepingTimeCoverIncidents(t *testing.T) {
	r := newRig(t)
	a, b := r.join("a@example.com"), r.join("b@example.com")
	r.tell(a, fnd("send", "s", "k", "x", r.now))
	r.tell(b, fnd("send", "s", "k", "x", r.now))
	for _, x := range r.open1(2) {
		if x.Laptop.Owner == "a@example.com" {
			r.st.CloseIncident(x.ID, "real", "me", 1)
		}
	}
	if _, _, err := r.st.Erase("me", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := len(r.st.Incidents(nil)); n != 1 {
		t.Errorf("%d incidents after erasing one of two people", n)
	}
	r.restart()
	r.open1(1)
	r.now = r.now.Add(100 * 24 * time.Hour)
	if err := r.st.Forget(30); err != nil {
		t.Fatal(err)
	}
	if n := len(r.st.Incidents(nil)); n != 0 {
		t.Errorf("%d incidents without findings", n)
	}
}

func TestIncidentPages(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	other := r.join("bob@example.com")
	r.tell(l, fnd("read", "s", "k", "", r.now.Add(-3*time.Hour)), fnd("send", "s", "k", "evil.example", r.now), fnd("planted", "", "", "", r.now))
	r.tell(other, fnd("read", "s", "k", "", r.now))
	c := r.signIn()
	see := func(path string) (int, string) {
		b, res := get(t, c, r.web.URL+path)
		return res.StatusCode, b
	}
	x := r.open1(2)
	id := x[0].ID
	if x[0].Laptop.Owner != "ana@example.com" {
		id = x[1].ID
	}
	_, home := see("/")
	for _, want := range []string{"Needs attention", "/incidents/" + id, "Look at it"} {
		if !strings.Contains(home, want) {
			t.Errorf("first page lacks %q", want)
		}
	}
	code, page := see("/incidents/" + id)
	for _, want := range []string{"evil.example", "delivered late", "What else that laptop", "changed files that can start", "What to do", "Ask the owner"} {
		if code != 200 || !strings.Contains(page, want) {
			t.Errorf("incident page (%d) lacks %q", code, want)
		}
	}
	_, csv := see("/download?format=csv&incident=" + id)
	if n := strings.Count(csv, "ana@example.com-mac"); n != 2 || strings.Contains(csv, "bob@example.com") {
		t.Errorf("%d lines in the file: %s", n, csv)
	}
	if code, _ := see("/incidents/nothing"); code != http.StatusNotFound {
		t.Error(code)
	}
	if code, _ := r.do(c, "/incidents/"+id+"/close", url.Values{"why": {"real"}, "n": {"2"}}); code != http.StatusSeeOther && code != 200 {
		t.Error(code)
	}
	r.open1(1)
	if code, _ := r.do(r.as("audrey", auditor), "/incidents/"+x[0].ID+"/close", url.Values{"why": {"no"}}); code != http.StatusForbidden {
		t.Error("an auditor may close:", code)
	}
	if _, p := see("/incidents?closed=1"); !strings.Contains(p, id) {
		t.Error("not among the closed")
	}
	if _, p := see("/history"); !strings.Contains(p, "closed incident "+id) {
		t.Error("not in the history")
	}
}

func first(text string, _ bool, _ func()) string { return text }

func (r *rig) letters() (out []string) {
	r.st.mu.Lock()
	defer r.st.mu.Unlock()
	for _, x := range r.st.m.Outbox {
		out = append(out, x.Text)
	}
	return out
}

func (r *rig) alerts(level string) {
	r.st.SetRules(Rules{Alert: level, Webhook: "https://hooks.example.com/x"})
}

// Whatever else a laptop reports that day, a theft is told.
func TestHarmlessNewsKeepsNoTheftBack(t *testing.T) {
	r := newRig(t)
	r.alerts("medium")
	l := r.join("ana@example.com")
	for i := range 40 {
		o := fnd("open", "", "", fmt.Sprintf("0.0.0.0:%d", 3000+i), r.now)
		r.tell(l, o)
		r.tell(l, fnd("gap", "", "", "", r.now))
	}
	n := len(r.letters())
	r.tell(l, fnd("send", "s", "k", "evil.example", r.now), fnd("gap", "", "", "", r.now), fnd("stopped", "", "", "", r.now))
	a := r.letters()
	if len(a) != n+1 || !strings.Contains(a[n], "evil.example") || !strings.Contains(a[n], "stopped") {
		t.Fatalf("%d then %d: %q", n, len(a), a[len(a)-1])
	}
	// What was held back today is still news tomorrow.
	for i := range 35 {
		r.tell(l, fnd("send", "s", "k", fmt.Sprint("h", i, ".example"), r.now))
	}
	n = len(r.letters())
	r.now = r.now.Add(20 * time.Hour)
	r.now = time.Date(r.now.Year(), r.now.Month(), r.now.Day()+1, 1, 0, 0, 0, time.UTC)
	r.tell(l, fnd("send", "s", "k", "h34.example", r.now))
	if a = r.letters(); len(a) != n+1 || !strings.Contains(a[n], "h34.example") {
		t.Errorf("never told: %q", a[len(a)-1])
	}
}

// A full disk or a crash loses neither a theft nor its alert.
func TestFailedWriteLosesNoAlert(t *testing.T) {
	r := newRig(t)
	r.alerts("high")
	l := r.join("ana@example.com")
	rep := wire.Report{Mark: "m1", Findings: []state.Finding{fnd("send", "s", "k", "evil.example", r.now)}}
	f := r.st.findings.f
	broken, _ := os.Open(os.DevNull) // cannot be written
	r.st.findings.f = broken
	for range 40 {
		if code, _ := r.post("/api/report", l.Token, rep); code == 200 {
			t.Fatal("stored nowhere")
		}
	}
	r.st.findings.f = f
	if code, b := r.post("/api/report", l.Token, rep); code != 200 || !strings.Contains(string(b), `"stored":1`) {
		t.Fatal(code, string(b))
	}
	if a := r.letters(); len(a) != 1 || !strings.Contains(a[0], "evil.example") {
		t.Fatalf("%q", a)
	}
	r.open1(1)
}

func TestCrashBetweenAlertAndFinding(t *testing.T) {
	r := newRig(t)
	r.alerts("high")
	l := r.join("ana@example.com")
	rep := wire.Report{Mark: "m1", FakeKeys: 5, Findings: []state.Finding{fnd("send", "s", "k", "evil.example", r.now)}}
	path := filepath.Join(r.dir, "findings.jsonl")
	before, _ := os.ReadFile(path)
	broken, _ := os.Open(os.DevNull)
	f := r.st.findings.f
	r.st.findings.f = broken
	r.post("/api/report", l.Token, rep)
	meta, _ := os.ReadFile(filepath.Join(r.dir, "server.json")) // as it was between the two writes
	r.st.findings.f = f
	r.web.Close()
	r.st.Close()
	os.WriteFile(filepath.Join(r.dir, "server.json"), meta, 0o600)
	os.WriteFile(path, before, 0o600)
	r.open()
	if code, b := r.post("/api/report", l.Token, rep); code != 200 || strings.Contains(string(b), "repeat") {
		t.Fatal(code, string(b))
	}
	x := r.open1(1)[0]
	if a := r.letters(); len(a) == 0 || !strings.Contains(a[0], x.ID) {
		t.Errorf("the link leads nowhere: %q, incident %s", a, x.ID)
	}
}

func TestFloodBuriesNoStepAndNoOtherLaptop(t *testing.T) {
	r := newRig(t)
	bad, good := r.join("bad@example.com"), r.join("good@example.com")
	r.tell(good, fnd("send", "s", "k", "evil.example", r.now))
	good2 := r.join("quiet@example.com")
	stop := fnd("stopped", "", "", "", r.now)
	r.post("/api/report", good2.Token, wire.Report{Mark: "x", FakeKeys: 5, Resting: true, Findings: []state.Finding{stop}})
	for d := range 12 {
		for i := range 20 {
			r.now = r.now.Add(time.Minute)
			r.tell(bad, fnd("send", fmt.Sprint("d", d, "s", i), "k", "x", r.now))
		}
		r.now = r.now.Add(24 * time.Hour)
		r.tell(good)
	}
	c := r.signIn()
	page, _ := get(t, c, r.web.URL+"/")
	if !strings.Contains(page, "good@example.com, ") || !strings.Contains(page, "TrickDrill was stopped") || !strings.Contains(page, "And 239 more there") {
		t.Error("one laptop hides the others on the first page")
	}
	second, _ := get(t, c, r.web.URL+"/incidents?page=99")
	if !strings.Contains(second, "good@example.com") || !strings.Contains(second, "Previous") {
		t.Error("no way to the older ones")
	}
	// Within one incident.
	l := r.join("eve@example.com")
	r.tell(l, fnd("send", "s", "k", "evil.example", r.now))
	for range 4 {
		var fs []state.Finding
		for range 150 {
			fs = append(fs, fnd("read", "s", "k", "", r.now))
		}
		r.tell(l, fs...)
	}
	id := r.st.Incidents(func(o string) bool { return o == "eve@example.com" })[0].ID
	one, _ := get(t, c, r.web.URL+"/incidents/"+id)
	if !strings.Contains(one, "evil.example") || !strings.Contains(one, "Ask the owner what") || !strings.Contains(one, "of 601") {
		t.Error("the step that matters is buried")
	}
}

func TestSessionsStayTogether(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.tell(l, fnd("read", "A", "k", "", r.now))
	r.now = r.now.Add(40 * time.Minute)
	r.tell(l, fnd("tampered", "", "", "", r.now))
	r.now = r.now.Add(time.Minute)
	r.tell(l, fnd("send", "A", "k", "evil.example", r.now))
	for _, x := range r.open1(2) {
		if x.Kinds[0] == "send" && (len(x.Kinds) != 2 || x.Kinds[1] != "read") {
			t.Errorf("%+v", x.Kinds)
		}
	}
	// Twenty closed today: the next one does not go into one from long ago.
	r.now = r.now.Add(100 * 24 * time.Hour)
	r.tell(l)
	for i := range mostADay {
		r.tell(l, fnd("read", fmt.Sprint("n", i), "k", "", r.now))
	}
	for _, x := range r.st.Incidents(nil) {
		if x.Opened.Equal(r.now) {
			r.st.CloseIncident(x.ID, "test", "me", x.N)
		}
	}
	r.tell(l, fnd("send", "new", "k", "evil.example", r.now))
	if x := r.open1(3)[0]; !x.Opened.Equal(r.now) {
		t.Errorf("%+v", x)
	}
}

func TestCloseOnlyWhatWasSeen(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	r.tell(l, fnd("read", "A", "k", "", r.now))
	x := r.open1(1)[0]
	r.tell(l, fnd("send", "A", "k", "evil.example", r.now))
	if err := r.st.CloseIncident(x.ID, "no", "me", x.N); err == nil {
		t.Error("closed a step that nobody saw")
	}
	r.open1(1)
}

// One agent does not answer for another, nor for a key it never touched.
func TestIncidentNamesTheRightAgent(t *testing.T) {
	r := newRig(t)
	l := r.join("ana@example.com")
	a, b := fnd("read", "", "k1", "", r.now), fnd("send", "", "k2", "x", r.now)
	a.Agent, b.Agent = "Codex", "Gemini CLI"
	r.tell(l, a, b)
	for _, x := range r.open1(2) {
		if len(x.Kinds) != 1 || (x.Agent == "Codex") != (x.Kinds[0] == "read") {
			t.Errorf("%s: %v", x.Agent, x.Kinds)
		}
	}
	r.st.mu.Lock()
	r.st.keep(r.st.m.Laptops[l.Laptop], []state.Finding{{ID: secretID(), Time: r.now, Agent: "Someone", Kind: "used", Severity: "high", Decoy: "k3", Destination: "192.0.2.9", Confidence: "received"}}, nil)
	r.st.mu.Unlock()
	r.open1(3)
}

// Also after twenty in a day, a theft by another agent is told, and nobody else
// is named for it.
func TestTheftAfterTheDaysLast(t *testing.T) {
	r := newRig(t)
	r.alerts("high")
	l := r.join("ana@example.com")
	by := func(agent, kind, session string) state.Finding {
		f := fnd(kind, session, "k", "evil.example", r.now)
		f.Agent = agent
		return f
	}
	for i := range mostADay {
		r.tell(l, by(fmt.Sprint("Junk", i), "read", fmt.Sprint(i)))
	}
	r.tell(l, by("Junk0", "send", "x"))
	n := len(r.letters())
	r.tell(l, by("Claude Code", "send", "y"))
	if a := r.letters(); len(a) != n+1 || !strings.Contains(a[n], "Claude Code") {
		t.Fatalf("not told: %q", a)
	}
	for _, x := range r.open1(mostADay) {
		if x.Agent != several && x.Agent != "Junk0" && slices.Contains(x.Kinds, "send") {
			t.Errorf("%s is named: %v", x.Agent, x.Kinds)
		}
	}
}
