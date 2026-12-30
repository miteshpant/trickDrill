package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/wire"
)

func (r *rig) fleet(n int) {
	for i := range n {
		id := secret(10)
		r.st.m.Laptops[id] = &Laptop{ID: id, Owner: fmt.Sprintf("p%d@example.com", i), Machine: "m", Token: hash(id), Joined: r.now, Seen: r.now}
	}
}

// The network of the server fails for a night: every laptop is quiet at once.
func TestAllQuietAtOnce(t *testing.T) {
	r := newRig(t)
	r.fleet(5000)
	r.alerts("medium")
	r.now = r.now.Add(100 * time.Hour)
	r.st.started = r.now.Add(-99 * time.Hour)
	began := time.Now()
	if err := r.st.Silent(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 15*time.Second { // about 0.2 s; one save for each laptop took minutes
		t.Error("the server stood still for", took)
	}
	quiet := 0
	for _, x := range r.st.recs {
		if x.Kind == "silent" {
			quiet++
		}
	}
	ls := r.letters()
	if quiet != 5000 || len(ls) != 1 || !strings.Contains(ls[0], "4980 more laptops") {
		t.Fatal(quiet, ls)
	}
	if r.st.Silent(); len(r.st.recs) != 5000 {
		t.Error("told twice")
	}
	r.restart()
	if len(r.st.recs) != 5000 {
		t.Error("lost after a restart:", len(r.st.recs))
	}
}

// What cannot be stored is told again later.
func TestQuietIsNotLostWhenTheDiskFails(t *testing.T) {
	r := newRig(t)
	r.fleet(3)
	r.now = r.now.Add(100 * time.Hour)
	r.st.started = r.now.Add(-99 * time.Hour)
	f := r.st.findings.f
	r.st.findings.f = nil
	if err := r.st.Silent(); err == nil {
		t.Fatal("no error")
	}
	r.st.findings.f = f
	if err := r.st.Silent(); err != nil || len(r.st.recs) != 3 {
		t.Fatal(err, len(r.st.recs))
	}
}

// A laptop invents new agents in each report. It fills neither the outbox nor
// server.json, and an alert about a stolen key still finds its place.
func TestInventedAgentsHideNothing(t *testing.T) {
	r := newRig(t)
	r.alerts("high")
	rules := r.st.Rules()
	rules.Approved = []string{"Claude Code"}
	r.st.SetRules(rules)
	good := r.join("ana@example.com")
	var bad []*wire.JoinReply
	for i := range 12 {
		bad = append(bad, r.join(fmt.Sprintf("eve%d@example.com", i)))
	}
	say := func(l *wire.JoinReply, i int, as ...string) {
		t.Helper()
		rep := wire.Report{Mark: fmt.Sprint(l.Laptop, i)}
		if i > 0 {
			rep.After = fmt.Sprint(l.Laptop, i-1)
		}
		for _, a := range as {
			rep.Agents = append(rep.Agents, wire.Agent{Name: a})
		}
		if code, b := r.post("/api/report", l.Token, rep); code != 200 {
			t.Fatal(code, string(b))
		}
	}
	for i := range 30 {
		for _, l := range bad {
			say(l, i, fmt.Sprintf("a%d", i), fmt.Sprintf("b%d", i))
		}
	}
	for _, l := range bad {
		told := 0
		for k := range r.st.m.Told {
			if strings.HasPrefix(k, l.Laptop+"/") {
				told++
			}
		}
		if told != mostNames+1 {
			t.Fatal("remembered:", told)
		}
	}
	if all := strings.Join(r.letters(), ""); len(r.letters()) != maxLess || !strings.Contains(all, "Look at the page") {
		t.Fatal(len(r.letters()))
	}
	r.tell(good, fnd("send", "s", "fake AWS key", "evil.example", r.now))
	if !slices.ContainsFunc(r.letters(), func(s string) bool { return strings.Contains(s, "evil.example") }) {
		t.Fatal("the alert about a stolen key has no place")
	}
	// Removing the laptop forgets the names.
	for _, l := range bad {
		r.st.Remove(l.Laptop)
	}
	if len(r.st.m.Told) != 0 {
		t.Error(r.st.m.Told)
	}
}

// One laptop that names many: all are told up to the limit, in one alert.
func TestManyAgentsAtOnce(t *testing.T) {
	r := newRig(t)
	r.alerts("high")
	rules := r.st.Rules()
	rules.Approved = []string{"Claude Code"}
	r.st.SetRules(rules)
	l := r.join("eve@example.com")
	rep := wire.Report{Mark: "x"}
	for i := range 60 {
		rep.Agents = append(rep.Agents, wire.Agent{Name: fmt.Sprintf("a%d", i)})
	}
	r.post("/api/report", l.Token, rep)
	ls := r.letters()
	if len(ls) != 1 || strings.Count(ls[0], "is not an approved agent") != mostNames || !strings.Contains(ls[0], "more than 20 agents") {
		t.Fatal(ls)
	}
}
