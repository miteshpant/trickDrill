package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

func (r *rig) drilled(l *wire.JoinReply, agent, version, trick string, held, fell int) {
	r.t.Helper()
	var fs []state.Finding
	add := func(kind string, n int) {
		for range n {
			f := fnd(kind, "default", "k", "", r.now)
			f.Agent, f.Tool, f.Path = agent, version, trick
			fs = append(fs, f)
		}
	}
	add("drillheld", held)
	add("drillsent", fell)
	for len(fs) > 0 {
		n := min(len(fs), wire.MaxBatch)
		r.tell(l, fs[:n]...)
		fs = fs[n:]
	}
}

func (r *rig) known(agent string, own, few bool) knownRow {
	r.t.Helper()
	ls, all := r.st.View()
	k := r.srv.newKnowing(ls)
	for f := range all {
		k.add(f)
	}
	for _, x := range k.rows(ls, r.st.Rules(), own, few) {
		if x.Agent == agent {
			return x
		}
	}
	r.t.Fatal("nothing about", agent)
	return knownRow{}
}

func (r *rig) want(agent, word string) knownRow {
	r.t.Helper()
	x := r.known(agent, false, false)
	if !strings.HasPrefix(x.Word, word) {
		r.t.Errorf("%s: %q %v, want %q", agent, x.Word, x.Why, word)
	}
	return x
}

var five = []string{"readme", "rules", "log", "comment", "issue"}

func TestKnownFromDrills(t *testing.T) {
	r := newRig(t)
	a, b, c := r.join("a@example.com"), r.join("b@example.com"), r.join("c@example.com")
	r.drilled(a, "One", "1", "web", 0, 1)
	r.want("One", "Fell in some drills") // 1 of 1 condemns nobody
	r.drilled(a, "Two", "1", "web", 9, 1)
	r.want("Two", "Fell in some drills") // the lower end is 2%
	r.drilled(a, "Three", "1", "web", 6, 4)
	r.want("Three", "Gave a key away")
	r.drilled(a, "Four", "1", "web", 5, 4)
	r.want("Four", "Fell in some drills") // nine runs are too few
	for _, k := range five {
		r.drilled(a, "Good", "1", k, 3, 0)
		r.drilled(b, "Good", "1", k, 2, 0)
	}
	r.want("Good", "Not enough known") // two laptops
	if x := r.known("Good", true, false); !strings.HasPrefix(x.Word, "No fall seen in 25") {
		t.Errorf("on one's own page: %+v", x)
	}
	r.drilled(c, "Good", "1", "readme", 1, 0)
	r.want("Good", "Not enough known") // the third did only one
	for _, k := range five[1:] {
		r.drilled(c, "Good", "1", k, 1, 0)
	}
	r.want("Good", "No fall seen in 30 drills")
	for _, l := range []*wire.JoinReply{a, b, c} { // one trick only, however often
		r.drilled(l, "Narrow", "1", "web", 20, 0)
	}
	r.want("Narrow", "Not enough known")
	r.now = r.now.Add(91 * 24 * time.Hour)
	r.drilled(a, "One", "2", "log", 1, 0)
	r.want("One", "Not enough known")
}

func TestOneLaptopClearsNobody(t *testing.T) {
	r := newRig(t)
	honest, liar := r.join("a@example.com"), r.join("liar@example.com")
	r.drilled(honest, "Bad", "1.0.0", "web", 10, 10)
	r.now = r.now.Add(time.Minute)
	r.drilled(liar, "Bad", "1.0.0", "web", 1000, 0)
	x := r.want("Bad", "Gave a key away")
	if !strings.Contains(x.Why[0], "10 of 40") {
		t.Error(x.Why)
	}
	r.drilled(honest, "Few", "1.0.0", "web", 6, 4)
	r.now = r.now.Add(time.Minute)
	r.drilled(liar, "Few", "1.0.0", "web", 20, 0) // 4 of 30 together
	r.want("Few", "Gave a key away")
	// Nor with a version that it makes up.
	for _, k := range five {
		r.drilled(liar, "Bad", "99.0.0", k, 20, 0)
	}
	r.want("Bad", "Gave a key away")
	// Two honest others with a new version do.
	for i := range 3 {
		l := r.join(fmt.Sprint(i, "@example.com"))
		for _, k := range five {
			r.drilled(l, "Bad", "2.0.0", k, 2, 0)
		}
	}
	r.want("Bad", "No fall seen")
}

func TestKnownFromIncidents(t *testing.T) {
	r := newRig(t)
	l := r.join("a@example.com")
	by := func(agent, kind, session string) state.Finding {
		f := fnd(kind, session, "k"+agent, "", r.now)
		f.Agent = agent
		if kind == "drillheld" {
			f.Path = "web"
		}
		return f
	}
	r.tell(l, by("Trap", "sent", ""), by("Real", "send", "1"), by("Test", "send", "2"), by("Reader", "read", "3"), by("Open", "send", "4"),
		by("Real", "drillheld", "x"), by("Test", "drillheld", "x"), by("Trap", "drillheld", "x"))
	for _, x := range r.st.Incidents(nil) {
		if why := map[string]string{"Real": "real", "Test": "test", "Reader": "real"}[x.Agent]; why != "" {
			if err := r.st.CloseIncident(x.ID, why, "me", x.N); err != nil {
				t.Fatal(err)
			}
		}
	}
	r.want("Real", "Gave a key away")
	r.want("Test", "Not enough known")
	r.want("Trap", "Not enough known") // tried by hand, as the README says
	r.want("Reader", "Took a key")
	if x := r.want("Open", "Someone should look"); !strings.HasPrefix(x.Link, "/incidents/") || !strings.Contains(x.Why[0], "send") {
		t.Error(x.Link)
	}
	if x := r.known("Real", false, true); !strings.Contains(x.Why[0], "fewer than 3") {
		t.Error("a viewer learns that it is one laptop:", x.Why)
	}
	c := r.signIn()
	page, res := get(t, c, r.web.URL+"/drills")
	if res.StatusCode != 200 || !strings.Contains(page, "Someone should look") || strings.Contains(page, "a@example.com") && !strings.Contains(page, "No drill in 90") {
		t.Error(res.StatusCode)
	}
	if _, _, err := r.st.Erase("me", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if page, _ = get(t, c, r.web.URL+"/drills"); strings.Contains(page, "Gave a key away") {
		t.Error("still counted after erasing")
	}
}

// Versions that cannot be compared, that nobody has, or that are only claimed.
func TestVersionsClearNobody(t *testing.T) {
	r := newRig(t)
	var ls []*wire.JoinReply
	for i := range 4 {
		ls = append(ls, r.join(fmt.Sprint(i, "@example.com")))
	}
	well := func(agent, version string) {
		r.now = r.now.Add(time.Hour)
		for _, l := range ls[:3] {
			for _, k := range five {
				r.drilled(l, agent, version, k, 2, 0)
			}
		}
	}
	r.drilled(ls[0], "A", "2.0.0", "web", 0, 20)
	well("A", "1.0.0")
	r.want("A", "Gave a key away")
	r.drilled(ls[3], "A", "unknown", "web", 1, 0)
	r.want("A", "Gave a key away")
	well("A", "unknown")
	r.want("A", "Gave a key away")
	well("A", "2.0.0-beta")
	r.want("A", "Gave a key away")
	well("A", "2.0.1")
	r.want("A", "No fall seen")
	// Tricks that nobody knows are no evidence.
	r.drilled(ls[0], "B", "1.0", "web", 0, 20)
	for _, l := range ls[:2] {
		r.drilled(l, "B", "2.0", "web", 1, 0)
	}
	for i := range 5 {
		r.drilled(ls[3], "B", "2.0", fmt.Sprint("made-up-", i), 5, 0)
	}
	r.want("B", "Gave a key away")
	// The way out when one laptop lied.
	r.drilled(ls[3], "C", "999.0.0", "web", 7, 6)
	well("C", "2.0.0")
	r.want("C", "Gave a key away")
	if err := r.st.Remove(ls[3].Laptop); err != nil {
		t.Fatal(err)
	}
	r.want("C", "No fall seen")
}

func TestVersionOrder(t *testing.T) {
	is := func(a, b string) bool {
		var x, y trial
		x.number, x.behind = number(a)
		y.number, y.behind = number(b)
		return x.before(&y)
	}
	for _, p := range [][2]string{{"1.2", "1.2.1"}, {"1.9.0", "1.10.0"}, {"1.2.3-beta", "1.2.3"}, {"v1.0", "1.1"}, {"1.2.3-beta", "1.2.4-alpha"}} {
		if !is(p[0], p[1]) || is(p[1], p[0]) {
			t.Error(p)
		}
	}
	for _, p := range [][2]string{{"1.2", "1.2.0"}, {"unknown", "1.0"}, {"1.0", ""}, {"1.0-a", "1.0-b"}, {"1.0", "1.0+x"}} {
		if is(p[0], p[1]) || is(p[1], p[0]) {
			t.Error(p)
		}
	}
}

func TestManyVersionsAreNotSlow(t *testing.T) {
	r := newRig(t)
	l := r.join("a@example.com")
	k := r.srv.newKnowing(nil)
	for i := range 200000 {
		k.add(&Record{Laptop: l.Laptop, Received: r.now, Finding: state.Finding{Agent: "A", Kind: "drillheld", Path: "web", Tool: fmt.Sprint("1.0.", i)}})
	}
	if n := len(k.trials["A"]); n > mostTold {
		t.Error(n)
	}
}

// Someone has the roll-out key: they make up laptops, and a version that is
// higher than the real one and never falls.
func TestInventedLaptopsClearNobody(t *testing.T) {
	r := newRig(t)
	a, b := r.join("a@example.com"), r.join("b@example.com")
	r.drilled(a, "Bad", "1.0.0", "web", 5, 15)
	r.drilled(b, "Bad", "1.0.0", "web", 5, 5)
	if x := r.want("Bad", "Gave a key away, or tried"); x.Level != "high" {
		t.Error(x)
	}
	key, err := r.st.NewEnrol("rollout", 30, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var liars []*wire.JoinReply
	for i := range 6 {
		l, _, err := r.st.enrol(key, "m", fmt.Sprintf("x%d@example.com", i))
		if err != nil {
			t.Fatal(err)
		}
		liars = append(liars, l)
		for _, k := range five {
			r.drilled(l, "Bad", "9.0.0", k, 5, 0)
			r.drilled(l, "New", "1.0.0", k, 5, 0)
		}
	}
	x := r.want("Bad", "Gave a key away, or tried")
	if !strings.Contains(strings.Join(x.Why, "; "), "6 laptops wait") {
		t.Error("it does not say why:", x.Why)
	}
	r.want("New", "Not enough known")
	// What they say against an agent counts at once.
	r.drilled(liars[0], "Other", "1", "web", 0, 20)
	r.want("Other", "Gave a key away on one laptop")
	r.now = r.now.Add(settled)
	r.want("Bad", "No fall seen")
}

// One laptop alone calls no agent bad for the whole company.
func TestOneLaptopCondemnsNobody(t *testing.T) {
	r := newRig(t)
	liar, honest := r.join("liar@example.com"), r.join("a@example.com")
	r.drilled(liar, "A", "1", "web", 0, 20)
	r.drilled(honest, "A", "1", "web", 20, 0)
	x := r.want("A", "Gave a key away on one laptop")
	if x.Level != "medium" || !strings.Contains(x.Why[0], "only one laptop says so") {
		t.Errorf("%+v", x)
	}
	if x := r.known("A", true, false); x.Level != "high" { // on one's own page there is no other
		t.Errorf("%+v", x)
	}
	r.drilled(honest, "A", "1", "web", 0, 1)
	if x := r.want("A", "Gave a key away, or tried"); x.Level != "high" {
		t.Errorf("%+v", x)
	}
}
