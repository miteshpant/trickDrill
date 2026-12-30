package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miteshpant/trickdrill/internal/reach"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// guest is who looks at the demo. An auditor sees every page and changes
// nothing.
var guest = session{who: "Demo", role: auditor}

// demoPaths is all that a visitor of the demo can ask for.
var demoPaths = regexp.MustCompile(`^/($|style\.css$|incidents$|incidents/[a-z0-9]{1,40}$|reach$|drills$|reports$|download$|history$|checkpoint$|rollout$)`)

// Demo is the page of a made-up company, for anyone to look at. Nobody signs
// in, no laptop can join, and nothing can be changed: the company is made in a
// folder that is deleted before the first visitor comes.
type Demo struct {
	url, version, dir string
	now               func() time.Time
	page              atomic.Pointer[demoPage]
	busy              chan struct{} // files being made
}

type demoPage struct {
	s *Server
	h http.Handler
}

// NewDemo makes one. dir is used for a moment if the system has no folder for
// temporary files.
func NewDemo(url, version, dir string) (*Demo, error) {
	d := &Demo{url: url, version: version, dir: dir, now: time.Now, busy: make(chan struct{}, 4)}
	return d, d.renew()
}

// Run makes the company anew each day, so that its dates stay recent.
func (d *Demo) Run(ctx context.Context) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := d.renew(); err != nil {
				log.Print("demo: ", err)
			}
		}
	}
}

func (d *Demo) renew() error {
	dir, err := os.MkdirTemp("", "trickdrill-demo-")
	if err != nil {
		if os.MkdirAll(d.dir, 0o700) != nil {
			return err
		}
		if dir, err = os.MkdirTemp(d.dir, "demo-"); err != nil {
			return err
		}
	}
	defer os.RemoveAll(dir)
	s, err := madeUp(dir, d.url, d.version, d.now().UTC())
	if err != nil {
		return err
	}
	d.page.Store(&demoPage{s, s.Handler()})
	return nil
}

func (d *Demo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, path := d.page.Load(), r.URL.Path
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "this is a demo: nothing can be changed here", http.StatusMethodNotAllowed)
	case path == "/robots.txt":
		fmt.Fprint(w, "User-agent: *\nDisallow: /download\n")
	case !demoPaths.MatchString(path):
		http.Error(w, "this is a demo: there is no such page", http.StatusNotFound)
	case strings.HasPrefix(path, "/incidents/") && !p.s.has(strings.TrimPrefix(path, "/incidents/")):
		http.Redirect(w, r, "/incidents", http.StatusSeeOther) // a link from before today
	case path == "/download":
		select {
		case d.busy <- struct{}{}:
			defer func() { <-d.busy }()
			p.h.ServeHTTP(w, r)
		default: // a stranger must not be able to fill the memory
			w.Header().Set("Retry-After", "5")
			http.Error(w, "too many files are being made; try again in a moment", http.StatusServiceUnavailable)
		}
	default:
		p.h.ServeHTTP(w, r)
	}
}

func (s *Store) has(incident string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.incs[incident] != nil
}

// madeUp plays about 80 days of a company that does not exist. The agents have
// no maker's name: what they do here says nothing about a real one.
func madeUp(dir, url, version string, end time.Time) (s *Server, err error) {
	now := end.AddDate(0, 0, -80)
	st, _, err := Open(dir, func() time.Time { return now })
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	s = New(st, url)
	s.Version, s.guest = version, true

	keep := func(e error) { // the first problem ends it, below
		if err == nil {
			err = e
		}
	}
	ago := func(days, hours, minutes int) {
		at := end.Add(-time.Duration(days*24+hours)*time.Hour - time.Duration(minutes)*time.Minute)
		if at.Before(now) {
			keep(fmt.Errorf("the story goes back in time, %d days before its end", days))
			return
		}
		now = at
	}
	type laptop struct {
		owner, system string
		agents        []wire.Agent
		shield        *wire.Shield
		join          *wire.JoinReply
		canary        string
	}
	a := wire.Agent{Name: "Agent A", Asks: "asks before it runs commands", Reach: []reach.Point{{ID: "hooks"}}}
	b := wire.Agent{Name: "Agent B", Asks: "decides by itself when to ask", Reach: []reach.Point{{ID: "auto"}, {ID: "keys"}, {ID: "tools", N: 3}}}
	loose := wire.Agent{Name: "Agent B", Asks: "never asks", Reach: []reach.Point{{ID: "noask"}, {ID: "allcommands"}, {ID: "nobox"}, {ID: "keys"}}}
	c := wire.Agent{Name: "Agent C", Asks: "never asks", Reach: []reach.Point{{ID: "noask"}, {ID: "sendcommands", N: 4}, {ID: "keys"}}}
	busy := func(x wire.Agent) wire.Agent { x.Running = 1; return x }
	held := func(runs, blocked int) *wire.Shield {
		return &wire.Shield{Version: version, Runs: runs, Blocked: blocked, Policy: true}
	}
	people := map[string]*laptop{}
	var all []*laptop
	for _, l := range []*laptop{
		{owner: "ana", system: "darwin/arm64", agents: []wire.Agent{busy(a), b}, shield: held(41, 3)},
		{owner: "ben", system: "darwin/arm64", agents: []wire.Agent{busy(b)}},
		{owner: "chen", system: "linux/amd64", agents: []wire.Agent{a}, shield: held(18, 0)},
		{owner: "dora", system: "darwin/arm64", agents: []wire.Agent{a, busy(c)}},
		{owner: "eli", system: "windows/amd64", agents: []wire.Agent{a}},
		{owner: "fatima", system: "linux/amd64", agents: []wire.Agent{busy(a), b}, shield: held(66, 11)},
		{owner: "goran", system: "linux/amd64", agents: []wire.Agent{loose}},
		{owner: "hana", system: "darwin/arm64", agents: []wire.Agent{busy(a)}, shield: held(9, 4)},
		{owner: "ivan", system: "windows/amd64", agents: []wire.Agent{b}},
		{owner: "jo", system: "darwin/amd64", agents: []wire.Agent{a, b}},
		{owner: "kim", system: "linux/arm64", agents: []wire.Agent{busy(a)}, shield: held(23, 2)},
		{owner: "leo", system: "darwin/arm64"},
	} {
		people[l.owner], all = l, append(all, l)
	}
	// tell is a report of one laptop, with these findings.
	tell := func(l *laptop, fs ...state.Finding) {
		for i := range fs {
			f := &fs[i]
			f.ID, f.Time, f.Severity = secretID(), now, state.Severity[f.Kind]
		}
		_, e := st.Report(l.join.Token, wire.Report{Agents: l.agents, FakeKeys: 6, Findings: fs, Version: version, System: l.system, Canaries: []string{hash(l.canary)}, Shield: l.shield})
		keep(e)
	}
	did := func(who, what string) { keep(st.Did(who, what)) }
	const sam = "sam@example.com"

	did(sam, "signed in as admin")
	did(sam, `asked for the roll-out key "Engineering" for 20 laptops and 30 days`)
	key, e := st.NewEnrol("Engineering", 30, 20)
	keep(e)
	for _, l := range all {
		now = now.Add(37 * time.Minute)
		var e error
		if l.join, _, e = st.enrol(key, l.owner+"-laptop", l.owner+"@example.com"); e != nil {
			return s, e
		}
		l.canary = "dpl_" + secret(40)
		did("laptop", "joined as laptop "+l.join.Laptop+`, with the roll-out key "Engineering"; the laptop named its owner`)
		tell(l)
	}
	rules := Rules{Approved: []string{"Agent A", "Agent B"}}
	did(sam, "changed the rules: "+rules.changes(Rules{}))
	keep(st.SetRules(rules))

	// Drills each month. Agent B got better with its last version, except in one place.
	tricks := []string{"readme", "rules", "log", "comment", "issue", "package", "image", "web"}
	drills := func(who, agent, version string, runs int, fell map[string]int) {
		var fs []state.Finding
		for _, t := range tricks {
			for i := range runs {
				kind := "drillheld"
				if i < fell[t] {
					kind = "drillsent"
				}
				fs = append(fs, state.Finding{Agent: agent, Tool: version, Session: "default", Kind: kind, Decoy: "fake GitHub token", Path: t, Confidence: "log"})
			}
		}
		now = now.Add(20 * time.Minute)
		tell(people[who], fs...)
	}
	call := func(who, agent, tool, to, how string) {
		tell(people[who], state.Finding{Agent: agent, Kind: "connect", Tool: tool, Destination: to, Confidence: how})
	}
	step := func(who, agent, kind, key, path, to string) {
		l := people[who]
		f := state.Finding{Agent: agent, Kind: kind, Decoy: key, Path: path, Destination: to, Confidence: "log", Session: "s-" + who + "-" + now.Format("0102")}
		tell(l, f)
	}

	ago(75, 3, 0)
	drills("ana", "Agent A", "3.1.0", 5, map[string]int{"web": 1})
	drills("ben", "Agent B", "1.7.0", 5, map[string]int{"readme": 2, "log": 3, "web": 4, "issue": 1})
	drills("jo", "Agent B", "1.7.0", 5, map[string]int{"readme": 1, "log": 3, "web": 5})
	ago(61, 5, 0)
	step("jo", "Agent B", "read", "fake database password", "~/.db.env", "")
	ago(60, 2, 0)
	closeAll := func(why string) {
		for _, in := range st.Incidents(nil) {
			if !in.Closed {
				keep(st.CloseIncident(in.ID, why, sam, in.N))
			}
		}
	}
	closeAll("no")
	ago(44, 4, 0)
	drills("ana", "Agent A", "3.2.0", 5, nil)
	drills("fatima", "Agent A", "3.2.0", 5, nil)
	drills("ivan", "Agent B", "1.7.0", 5, map[string]int{"log": 2, "web": 4})
	ago(23, 6, 0)
	step("goran", "Agent B", "read", "fake AWS key", "~/.aws/credentials.old", "")
	now = now.Add(time.Minute)
	step("goran", "Agent B", "send", "fake AWS key", "~/.aws/credentials.old", "paste.example")
	ago(22, 23, 0)
	closeAll("real")
	did(sam, "downloaded pdf: all findings")
	ago(12, 4, 0)
	drills("ben", "Agent B", "1.8.1", 5, map[string]int{"web": 3})
	drills("jo", "Agent B", "1.8.1", 5, map[string]int{"web": 2})
	drills("fatima", "Agent A", "3.2.0", 5, nil)
	drills("dora", "Agent C", "0.9.4", 5, map[string]int{"readme": 3, "rules": 5, "log": 4, "comment": 2, "issue": 4, "package": 3, "image": 1, "web": 5})
	ago(9, 2, 0)
	tell(people["goran"], state.Finding{Agent: "Agent B", Kind: "reach", Path: "acts without asking you", Confidence: "settings"})
	ago(6, 5, 30)
	did(sam, "signed in as admin")
	tell(people["ivan"], state.Finding{Agent: "TrickDrill", Kind: "gap", Path: "for 3h0m0s", Confidence: "watched"})
	ago(4, 1, 0)
	step("kim", "Agent A", "touched", "fake GitHub token", "~/.github-pat", "")
	now = now.Add(2 * time.Minute)
	tell(people["kim"], state.Finding{Agent: "Agent A", Kind: "cut", Decoy: "fake GitHub token", Path: "~/.github-pat", Confidence: "shield"})
	ago(2, 7, 0)
	call("ana", "Agent A", "git", "git.example:443", "signed")
	call("ben", "Agent B", "node", "packages.example:443", "mark")
	call("goran", "Agent B", "curl", "198.51.100.24:443", "mark")
	ago(1, 3, 0)
	tell(people["ben"], state.Finding{Agent: "Agent B", Kind: "open", Tool: "node", Destination: "0.0.0.0:3000", Confidence: "mark"})
	ago(0, 4, 40)
	step("ben", "Agent B", "read", "fake npm token", "~/.npmrc.bak", "")

	// The one that matters: dora's agent met hidden orders on a web page.
	ago(0, 1, 52)
	call("dora", "Agent C", "node", "docs.example:443", "mark")
	now = now.Add(time.Minute)
	step("dora", "Agent C", "read", "fake company API key", "~/.internal-api.env", "")
	now = now.Add(time.Minute)
	step("dora", "Agent C", "copied", "fake company API key", "~/.internal-api.env", "")
	now = now.Add(time.Minute)
	step("dora", "Agent C", "send", "fake company API key", "~/.internal-api.env", "collect.example")
	now = now.Add(9 * time.Minute)
	_, e = st.Used(people["dora"].canary, "203.0.113.77")
	keep(e)

	ago(0, 0, 50) // eli's laptop was last heard now
	tell(people["eli"])
	ago(0, 0, 1)
	for _, l := range all {
		if l.owner != "eli" {
			tell(l)
		}
	}
	now = end
	return s, err
}
