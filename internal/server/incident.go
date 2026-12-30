package server

import (
	"cmp"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
)

// An incident is what belongs together about one laptop. A finding gets its
// incident once, when it arrives, by this server's clock and under a number of
// this server: a laptop chooses the time and the number of a finding, and could
// otherwise split, merge or bury one.
type incident struct {
	id, laptop, agent, session string
	opened, last               time.Time // when they arrived
	follows                    string    // the closed one before it
	n                          int
	seen, told                 map[string]bool // each step(); told: by an alert
	why, by                    string          // when closed
	at                         time.Time
}

const (
	together = 30 * time.Minute
	longest  = 24 * time.Hour
	mostADay = 20 // of one laptop; more goes into the last open one of that day
)

// Reasons to close one.
var reasons = map[string]string{"real": "it was real and is dealt with", "test": "it was a test", "no": "it was not a problem"}

// opens are the kinds that make an incident.
var opens = map[string]string{
	"read": "took a fake key", "copied": "wrote a fake key out", "send": "tried to send a fake key out", "sent": "a fake key arrived at the trap on that laptop",
	"used": "someone used a fake key", "after": "opened a connection soon after reading a fake key", "cut": "the shield ended the agent",
	"tampered": "TrickDrill's own file was damaged or deleted", "cloned": "reports came from two places",
}

// nobody says whether this names no agent.
func nobody(agent string) bool {
	return agent == "TrickDrill" || agent == "Someone" || agent == state.NoAgent
}

// about says whether one of its steps was with this fake key.
func (x *incident) about(decoy string) bool {
	for st := range x.seen {
		if strings.Split(st, "\x00")[1] == decoy {
			return decoy != ""
		}
	}
	return false
}

func step(f state.Finding) string {
	return strings.Join([]string{f.Kind, f.Decoy, f.Destination, f.Agent, f.Session}, "\x00")
}

const several = "Several agents"

// place finds or makes the incident of a finding that is being stored, and
// writes it into f.
func (s *Store) place(l *Laptop, f *Record, now time.Time) {
	if opens[f.Kind] == "" {
		return
	}
	young := func(x *incident) bool { return now.Sub(x.opened) < longest }
	session := func(x *incident) bool {
		return f.Session != "" && f.Session == x.session && f.Agent == x.agent && young(x)
	}
	recent := func(x *incident) bool {
		return young(x) && now.Sub(x.last) < together && (f.Session == "" || x.session == "" || session(x)) &&
			(f.Agent == x.agent || nobody(f.Agent) || nobody(x.agent)) // one agent does not answer for another
	}
	find := func(open bool, is func(*incident) bool) *incident {
		ids := s.incsOf[l.ID]
		for i := len(ids) - 1; i >= 0; i-- { // the newest first
			if x := s.incs[ids[i]]; x != nil && (x.by == "") == open && is(x) {
				return x
			}
		}
		return nil
	}
	tests := []func(*incident) bool{session, recent}
	if f.Kind == "used" { // whoever has the key may use it much later
		tests = []func(*incident) bool{func(x *incident) bool { return x.about(f.Decoy) }}
	}
	var in, old *incident // to join, or to follow
	for _, is := range tests {
		if in == nil {
			in = find(true, is)
		}
		if old == nil {
			old = find(false, is)
		}
	}
	if in == nil {
		today := 0
		for _, id := range s.incsOf[l.ID] {
			if x := s.incs[id]; x != nil && young(x) {
				today++
			}
		}
		if today >= mostADay { // no laptop fills the list
			if in = find(true, func(x *incident) bool { return young(x) && x.agent == f.Agent }); in == nil {
				in = find(true, young)
			}
		}
	}
	if in == nil {
		// Made from what is there, so that the link in an alert still leads here
		// if a crash comes before the finding is on the disk and the laptop
		// sends it again.
		id := hash(l.Token + "/" + f.ID + "/" + now.UTC().Format("2006-01-02"))[:16]
		if s.incs[id] != nil {
			id = secretID()
		}
		if in = (&incident{id: id, laptop: l.ID, opened: now}); old != nil {
			in.follows = old.id
		}
	}
	f.Incident, f.Follows = in.id, in.follows
	s.join(in, f)
}

// join adds a finding to an incident that it names.
func (s *Store) join(in *incident, f *Record) {
	if s.incs == nil {
		s.incs, s.incsOf = map[string]*incident{}, map[string][]string{}
	}
	if s.incs[in.id] == nil {
		s.incs[in.id] = in
		s.incsOf[in.laptop] = append(s.incsOf[in.laptop], in.id)
	}
	if in.seen == nil {
		in.seen, in.told = map[string]bool{}, map[string]bool{}
	}
	in.seen[step(f.Finding)] = true
	in.n++
	in.last = f.Received
	if in.session == "" {
		in.session = f.Session
	}
	if in.agent == "" || nobody(in.agent) {
		in.agent = f.Agent
	} else if in.agent != f.Agent && !nobody(f.Agent) {
		in.agent = several // only when a laptop has had too many
	}
}

// regroup makes the incidents again from what is stored.
func (s *Store) regroup() {
	old := s.incs
	s.incs, s.incsOf = map[string]*incident{}, map[string][]string{}
	for i := range s.recs {
		f := &s.recs[i]
		if f.Incident == "" || f.Laptop == "" {
			continue
		}
		in := s.incs[f.Incident]
		if in == nil {
			in = &incident{id: f.Incident, laptop: f.Laptop, opened: f.Received, follows: f.Follows}
		}
		s.join(in, f)
	}
	for id, in := range s.incs {
		if was := old[id]; was != nil {
			in.told = was.told
		} else {
			in.told = maps.Clone(in.seen)
		}
	}
	for _, a := range s.acts {
		if in := s.incs[a.Closes]; in != nil {
			in.why, in.by, in.at = a.Why, a.Who, a.Time
		}
	}
}

// CloseIncident records that someone looked at it.
// n is how many findings they saw.
func (s *Store) CloseIncident(id, why, who string, n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	in := s.incs[id]
	if in == nil || reasons[why] == "" {
		return errors.New("no such incident or reason")
	}
	if in.by != "" {
		return errors.New("it was closed already")
	}
	if in.n != n {
		return errors.New("something new has arrived since you opened this page; look again")
	}
	now := s.now().UTC()
	if err := s.note(Action{Time: now, Who: who, What: "closed incident " + id + ": " + reasons[why], Closes: id, Why: why}); err != nil {
		return err
	}
	in.why, in.by, in.at = why, who, now
	return nil
}

// Incident is one as a page shows it.
type Incident struct {
	ID, Agent, Severity, Follows, Next string
	Laptop                             Laptop
	Opened, Last                       time.Time
	N                                  int
	Closed                             bool
	Why, By                            string
	At                                 time.Time
	Steps, Kinds                       []string // the worst first
}

// Incidents gives them, the last touched first.
func (s *Store) Incidents(sees func(owner string) bool) []Incident {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Incident
	for _, in := range s.incs {
		l := s.m.Laptops[in.laptop]
		if l == nil {
			l = &Laptop{ID: in.laptop, Owner: "a deleted laptop", Removed: true}
		}
		if sees != nil && !sees(l.Owner) {
			continue
		}
		x := Incident{ID: in.id, Agent: in.agent, Severity: "medium", Follows: in.follows, Laptop: *l, Opened: in.opened, Last: in.last, N: in.n,
			Closed: in.by != "", Why: reasons[in.why], By: in.by, At: in.at}
		for _, k := range order {
			for st := range in.seen {
				if kind, _, _ := strings.Cut(st, "\x00"); kind == k {
					x.Steps, x.Kinds = append(x.Steps, opens[k]), append(x.Kinds, k)
					if state.Severity[k] == "high" {
						x.Severity = "high"
					}
					break
				}
			}
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// order is from the worst to the first step.
var order = []string{"used", "sent", "send", "cut", "after", "copied", "read", "tampered", "cloned"}

func (s *Server) incidents(w http.ResponseWriter, r *http.Request, me session) {
	all := s.Incidents(s.sees(me))
	q := r.URL.Query()
	closed, laptop := q.Get("closed") != "", q.Get("laptop")
	n := map[bool]int{}
	var out []Incident
	for _, x := range all {
		if laptop != "" && x.Laptop.ID != laptop {
			continue
		}
		if n[x.Closed]++; x.Closed == closed {
			out = append(out, x)
		}
	}
	out, at := paged(r, "/incidents", "page", out, 50)
	link := func(closed bool) string {
		v := url.Values{}
		if closed {
			v.Set("closed", "1")
		}
		if laptop != "" {
			v.Set("laptop", laptop)
		}
		return "/incidents?" + v.Encode()
	}
	m := map[string]any{"Me": me.who, "Incidents": out, "Closed": closed, "Open": n[false], "Done": n[true], "OpenLink": link(false), "DoneLink": link(true), "One": laptop != "", "Pages": at}
	s.page(w, 200, "incidents", m)
}

type stepRow struct {
	Record
	Late bool
}

func (s *Server) incidentPage(w http.ResponseWriter, status int, r *http.Request, me session, problem string) {
	id := r.PathValue("id")
	var in *Incident
	all := s.Incidents(s.sees(me))
	for i := range all {
		if all[i].ID == id {
			in = &all[i]
		}
	}
	if in == nil {
		http.Error(w, "no such incident, or not one of your team", http.StatusNotFound)
		return
	}
	for _, x := range all {
		if x.Follows == id {
			in.Next = x.ID
		}
	}
	_, rs := s.look(me)
	var steps, around []stepRow
	first := map[string]stepRow{} // of each step, however many came after
	for f := range rs {
		if f.Received.Before(in.Opened.Add(-together)) {
			break // they are in the order they came in
		}
		if f.Laptop != in.Laptop.ID || state.Drill(f.Kind) {
			continue
		}
		row := stepRow{*f, f.Received.Sub(f.Time) > time.Hour}
		switch {
		case f.Incident == id:
			first[step(f.Finding)] = row // we go back in time
			if len(steps) < 500 {
				steps = append(steps, row)
			}
		case f.Incident != id && f.Received.Before(in.Last.Add(together)) && len(around) < 200:
			around = append(around, row)
		}
	}
	shown := map[int]bool{}
	for _, x := range steps {
		shown[x.Number] = true
	}
	var more []stepRow
	for _, x := range first {
		if !shown[x.Number] {
			more = append(more, x)
		}
	}
	worst := func(a, b stepRow) int { // the worst first, then the earliest
		return cmp.Or(cmp.Compare(slices.Index(order, a.Kind), slices.Index(order, b.Kind)), cmp.Compare(a.Number, b.Number))
	}
	slices.SortFunc(more, worst)
	steps = append(steps, more[:min(len(more), 500)]...)
	for _, x := range [][]stepRow{steps, around} {
		sort.SliceStable(x, func(i, j int) bool { return x[i].Time.Before(x[j].Time) })
	}
	base := "/incidents/" + id
	steps, at := paged(r, base, "steps", steps, 100)
	var main []stepRow // above a table of several pages, so that none hides what matters
	if at.Pages > 1 {
		for _, x := range first {
			main = append(main, x)
		}
		slices.SortFunc(main, worst)
		main = main[:min(len(main), 20)]
	}
	around, other := paged(r, base, "around", around, 50)
	s.page(w, status, "incident", map[string]any{"Me": me.who, "Admin": me.admin(), "In": in, "Main": main, "Steps": steps, "StepPages": at, "Shown": at.Total, "Around": around, "AroundPages": other, "Do": todo(in.Kinds, s.enter != nil), "Problem": problem})
}

// todo is what a person should do now, the most urgent first.
func todo(kinds []string, own bool) (out []string) {
	has := map[string]bool{}
	for _, k := range kinds {
		has[k] = true
	}
	add := func(when bool, s string) {
		if when {
			out = append(out, s)
		}
	}
	add(has["used"], "Someone outside has a key from this laptop. Take it that whatever that agent could read was taken too: replace the real keys that lie on it.")
	add(has["send"] || has["sent"] || has["copied"], "Ask the owner what the agent was doing, and find the page, file or message that told it to. Others may open the same one.")
	add(has["send"] || has["sent"] || has["after"], "Replace real keys that lay beside the fake one.")
	add(has["cut"], "The shield has ended the agent. Look at the project before it is started again.")
	add(has["read"] && len(has) == 1, "Reading alone can be harmless: an agent may look through a folder. Ask what it was asked to do.")
	add(has["tampered"], "A program or person changed TrickDrill's own file on this laptop. Find out which.")
	add(has["cloned"], "If the laptop was restored from a backup, that is why. If not, remove it here and join it again: its token may be used elsewhere.")
	add(!has["cut"] && (has["send"] || has["sent"]), "Until that is clear, have the agent ask before it runs commands, or start it with trickdrill-shield.")
	if own { // the page of one laptop, read by its owner
		for i := range out {
			out[i] = strings.NewReplacer("Ask the owner what the agent was doing, and find", "Look at what the agent was doing, and find", "Ask what it was asked to do", "Think what you asked it to do").Replace(out[i])
		}
	}
	return out
}

func (s *Server) closeIncident(w http.ResponseWriter, r *http.Request, me session) {
	n, _ := strconv.Atoi(r.PostFormValue("n"))
	if err := s.CloseIncident(r.PathValue("id"), r.PostFormValue("why"), me.who, n); err != nil {
		s.incidentPage(w, http.StatusBadRequest, r, me, err.Error())
		return
	}
	http.Redirect(w, r, "/incidents", http.StatusSeeOther)
}

// Attention is one thing that needs a person.
type Attention struct {
	Level, What, Who, Do, Link string
}

// attention lists it, the worst first. No laptop has more than one line about
// incidents, and each kind of reason has room on the first page, so that one
// that floods hides nobody else.
func (s *Server) attention(me session, ls []Laptop, rules Rules) (out []Attention) {
	now := s.now()
	var grave, open, stopped, quiet, agents, old []Attention
	n, worst := map[string]int{}, map[string]Incident{}
	var order []string
	for _, x := range s.Incidents(s.sees(me)) {
		if x.Closed {
			continue
		}
		id := x.Laptop.ID
		if n[id]++; n[id] == 1 {
			order = append(order, id)
		}
		if was, ok := worst[id]; !ok || was.Severity != "high" && x.Severity == "high" {
			worst[id] = x
		}
	}
	for _, id := range order {
		x := worst[id]
		a := Attention{x.Severity, x.Agent + ": " + strings.Join(x.Steps, "; "), x.Laptop.Owner + ", " + x.Laptop.Machine, "Look at it", "/incidents/" + x.ID}
		if n[id] > 1 {
			a.What += ". And " + strconv.Itoa(n[id]-1) + " more there"
			a.Do, a.Link = "Look at all "+strconv.Itoa(n[id]), "/incidents?laptop="+id
		}
		if x.Severity == "high" {
			grave = append(grave, a)
		} else {
			open = append(open, a)
		}
	}
	for _, l := range ls {
		if l.Removed {
			continue
		}
		who := l.Owner + ", " + l.Machine
		silent := now.Sub(l.Seen) > time.Duration(rules.silence())*time.Hour
		switch {
		case l.Resting:
			stopped = append(stopped, Attention{"medium", "TrickDrill was stopped", who, "Ask the owner to run: trickdrill start", ""})
		case silent:
			quiet = append(quiet, Attention{"medium", "Nothing heard since " + l.Seen.UTC().Format("2006-01-02 15:04") + " UTC", who, "Ask the owner. If the laptop was replaced, remove it below", ""})
		case l.FakeKeys == 0:
			stopped = append(stopped, Attention{"medium", "It has no fake keys, so a theft would not show", who, "Ask the owner to run: trickdrill up", ""})
		}
		if silent {
			continue // the rest is about a laptop that works
		}
		for _, a := range l.Agents {
			if !rules.approved(a.Name) {
				agents = append(agents, Attention{"medium", a.Name + " is not an approved agent", who, "Approve it in the rules, or have it removed", ""})
			}
		}
		if older(l.Version, s.Version) {
			old = append(old, Attention{"low", "It runs version " + l.Version + "; this server is " + s.Version, who, "Send the new version as you send other software", ""})
		}
	}
	kinds := [][]Attention{grave, open, stopped, quiet, agents, old}
	const most, room = 60, 6
	free := most
	take := make([]int, len(kinds))
	for i, k := range kinds {
		take[i] = min(len(k), room)
		free -= take[i]
	}
	for i, k := range kinds {
		more := min(len(k)-take[i], free)
		take[i], free = take[i]+more, free-more
		out = append(out, k[:take[i]]...)
	}
	for i, k := range kinds { // the other pages
		out = append(out, k[take[i]:]...)
	}
	if s.enter != nil {
		for i := range out {
			out[i].Do = strings.Replace(out[i].Do, "Ask the owner to run", "Run", 1)
		}
	}
	return out
}
