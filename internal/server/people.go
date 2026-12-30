package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/report"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// Roles. An auditor looks at everything, also at who did what, and changes
// nothing. A manager sees the people of their own team.
const (
	admin   = "admin"
	viewer  = "viewer"
	auditor = "auditor"
	manager = "manager"
)

// roles from least to most, for someone who has several.
var roles = []string{"", manager, viewer, auditor, admin}

// Person is someone who owns a laptop or signs in.
type Person struct {
	Name     string `json:"name"` // the email address as it is shown
	Team     string `json:"team,omitempty"`
	Blocked  bool   `json:"blocked,omitempty"`
	Barred   bool   `json:"barred,omitempty"` // a person shut them out here; the directory cannot undo that
	ID       string `json:"id,omitempty"`     // for the company's directory
	UserName string `json:"user_name,omitempty"`
	External string `json:"external,omitempty"`
}

func same(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// person must be called with the lock held.
func (s *Store) person(name string) Person {
	if p := s.m.People[same(name)]; p != nil {
		return *p
	}
	return Person{Name: name}
}

func (s *Store) setPerson(p Person) error {
	k := same(p.Name)
	old := s.m.People[k]
	if s.m.People == nil {
		s.m.People = map[string]*Person{}
	}
	if s.m.People[k] = &p; p.Team == "" && !p.Blocked && p.ID == "" {
		delete(s.m.People, k)
	}
	err := s.save()
	if err != nil {
		if delete(s.m.People, k); old != nil {
			s.m.People[k] = old
		}
	}
	return err
}

// sees says which owners someone may look at; nil means all.
func (s *Server) sees(me session) func(owner string) bool {
	if me.role != manager {
		return nil
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	team := s.person(me.who).Team
	in := map[string]bool{}
	for k, p := range s.m.People {
		if team != "" && strings.EqualFold(p.Team, team) {
			in[k] = true
		}
	}
	return func(owner string) bool { return in[same(owner)] }
}

// look is what someone may see.
func (s *Server) look(me session) ([]Laptop, iter.Seq[*Record]) {
	ls, all := s.View()
	if ok := s.sees(me); ok != nil {
		ls = slices.DeleteFunc(ls, func(l Laptop) bool { return !ok(l.Owner) })
		return ls, func(yield func(*Record) bool) {
			for r := range all {
				if ok(r.Owner) && !yield(r) {
					return
				}
			}
		}
	}
	return ls, all
}

// endSessions signs a person out everywhere.
func (s *Server) endSessions(who string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.sessions {
		if same(v.who) == same(who) {
			delete(s.sessions, k)
			n++
		}
	}
	return n
}

type personRow struct {
	Person
	Laptops, Findings int
}

func (s *Server) people(w http.ResponseWriter, r *http.Request, me session) {
	s.peoplePage(w, r, 200, me, "", "")
}

func (s *Server) peoplePage(w http.ResponseWriter, r *http.Request, status int, me session, problem, token string) {
	rows := map[string]*personRow{}
	row := func(name string) *personRow {
		k := same(name)
		if rows[k] == nil {
			rows[k] = &personRow{Person: Person{Name: name}}
		}
		return rows[k]
	}
	ls, rs := s.View()
	for _, l := range ls {
		if x := row(l.Owner); !l.Removed {
			x.Laptops++
		}
	}
	count := map[string]int{}
	for f := range rs {
		count[f.Owner]++
	}
	for name, n := range count {
		row(name).Findings += n
	}
	s.Store.mu.Lock()
	for _, p := range s.m.People {
		row(p.Name).Person = *p
	}
	directory := s.m.Directory != ""
	s.Store.mu.Unlock()
	var out []*personRow
	teams := map[string]bool{}
	for _, x := range rows {
		out = append(out, x)
		if x.Team != "" {
			teams[x.Team] = true
		}
	}
	sort.Slice(out, func(i, j int) bool { return same(out[i].Name) < same(out[j].Name) })
	type open struct {
		Who, Role string
		Until     time.Time
	}
	var in []open
	s.mu.Lock()
	for _, v := range s.sessions {
		if s.now().Before(v.expires) {
			in = append(in, open{v.who, v.role, v.expires})
		}
	}
	s.mu.Unlock()
	sort.Slice(in, func(i, j int) bool { return in[i].Who+in[i].Until.String() < in[j].Who+in[j].Until.String() })
	shown, at := paged(r, "/people", "people", out, 100)
	in, now := paged(r, "/people", "sessions", in, 50)
	s.page(w, status, "people", map[string]any{"Me": me.who, "People": shown, "Pages": at, "SessionPages": now, "Teams": sorted(teams), "Problem": problem,
		"Sessions": in, "Directory": directory, "NewToken": token, "URL": s.URL})
}

func sorted(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) setTeam(w http.ResponseWriter, r *http.Request, me session) {
	name, team := strings.TrimSpace(r.PostFormValue("name")), strings.TrimSpace(r.PostFormValue("team"))
	if name == "" || !text(name, 120) || !text(team, 60) {
		s.peoplePage(w, r, http.StatusBadRequest, me, "A person and a team of at most 60 characters.", "")
		return
	}
	if !s.act(w, me.who, fmt.Sprintf("put %s in the team %q", name, team)) {
		return
	}
	s.Store.mu.Lock()
	p := s.person(name)
	p.Team = team
	err := s.setPerson(p)
	s.Store.mu.Unlock()
	s.done(w, r, err, back(r, "/people", "people"))
}

func (s *Server) done(w http.ResponseWriter, r *http.Request, err error, to string) {
	if err != nil {
		http.Error(w, "could not store: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// block keeps someone out, or lets them in again.
func (s *Server) block(w http.ResponseWriter, r *http.Request, me session) {
	name, on := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("on") == "1"
	if name == "" || !text(name, 120) {
		s.peoplePage(w, r, http.StatusBadRequest, me, "Say who.", "")
		return
	}
	if same(name) == same(me.who) {
		s.peoplePage(w, r, http.StatusBadRequest, me, "You cannot shut yourself out.", "")
		return
	}
	what := "let " + name + " sign in again"
	if on {
		what = "shut " + name + " out and ended their sessions"
	}
	if !s.act(w, me.who, what) {
		return
	}
	s.Store.mu.Lock()
	p := s.person(name)
	p.Blocked, p.Barred = on, on
	err := s.setPerson(p)
	s.Store.mu.Unlock()
	if on {
		s.endSessions(name)
	}
	s.done(w, r, err, back(r, "/people", "people"))
}

// exported is all there is about one person.
type exported struct {
	Person   Person        `json:"person"`
	Made     time.Time     `json:"made"`
	Server   string        `json:"server"`
	Laptops  []ownLaptop   `json:"laptops"`
	Findings []report.Item `json:"findings"`
	Actions  []Action      `json:"actions_that_name_them"`
	Note     string        `json:"note"`
}

type ownLaptop struct {
	Machine string       `json:"machine"`
	Joined  time.Time    `json:"joined"`
	Seen    time.Time    `json:"seen"`
	Removed bool         `json:"removed"`
	Version string       `json:"version,omitempty"`
	System  string       `json:"system,omitempty"`
	Agents  []wire.Agent `json:"agents"`
}

func (s *Server) exportPerson(w http.ResponseWriter, r *http.Request, me session) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || !text(name, 120) {
		s.peoplePage(w, r, http.StatusBadRequest, me, "Say who.", "")
		return
	}
	if !s.act(w, me.who, "exported everything about "+name) {
		return
	}
	s.Store.mu.Lock()
	e := exported{Person: s.person(name), Made: s.now().UTC(), Server: s.URL, Laptops: []ownLaptop{}, Findings: []report.Item{}, Actions: []Action{},
		Note: "TrickDrill never collects prompts, commands, code or keys. Copies that were sent to other systems, downloaded reports, imported evidence and backups are not in here."}
	for _, l := range s.m.Laptops {
		if same(l.Owner) == same(name) {
			e.Laptops = append(e.Laptops, ownLaptop{l.Machine, l.Joined, l.Seen, l.Removed, l.Version, l.System, l.Agents})
		}
	}
	for _, x := range s.recs {
		if x.Laptop != "" && same(x.Owner) == same(name) {
			e.Findings = append(e.Findings, x.item())
		}
	}
	for _, a := range s.acts {
		if names(a, name) {
			a.Erased = nil
			e.Actions = append(e.Actions, a)
		}
	}
	s.Store.mu.Unlock()
	w.Header().Set("Content-Disposition", `attachment; filename="trickdrill-person.json"`)
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	enc.Encode(e)
}

func names(a Action, name string) bool {
	return same(a.Who) == same(name) || strings.Contains(strings.ToLower(a.What), same(name))
}

func (s *Server) erasePage(w http.ResponseWriter, r *http.Request, me session) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || !text(name, 120) {
		s.peoplePage(w, r, http.StatusBadRequest, me, "Say who.", "")
		return
	}
	s.page(w, 200, "erase", map[string]any{"Me": me.who, "Name": name})
}

func (s *Server) erase(w http.ResponseWriter, r *http.Request, me session) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || !text(name, 120) || same(r.PostFormValue("again")) != same(name) {
		s.page(w, http.StatusBadRequest, "erase", map[string]any{"Me": me.who, "Name": name, "Problem": "Type the name exactly to go on."})
		return
	}
	n, laptops, err := s.Erase(me.who, name)
	if err != nil {
		http.Error(w, "not erased: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.endSessions(name)
	s.page(w, 200, "erase", map[string]any{"Me": me.who, "Name": name, "Done": true, "Findings": n, "Laptops": laptops})
}

// Erase deletes one person's findings and laptops. The lines keep their place
// and hash, so the history can still be checked, and the action says which
// lines are empty now and why.
func (s *Store) Erase(who, name string) (findings, laptops int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m.Broken != "" {
		return 0, 0, errors.New("the history was changed from outside; settle that first")
	}
	chosen := map[int]bool{}
	for _, r := range s.recs {
		if r.Laptop != "" && same(r.Owner) == same(name) {
			chosen[r.Number] = true
		}
	}
	marks, err := s.findings.marks(chosen)
	if err != nil {
		return 0, 0, err
	}
	var ids, machines []string
	for id, l := range s.m.Laptops {
		if same(l.Owner) == same(name) {
			ids = append(ids, id)
			machines = append(machines, l.Machine)
		}
	}
	if err := s.note(Action{Time: s.now().UTC(), Who: who, What: fmt.Sprintf("erased the %d findings and %d laptops of one person", len(marks), len(ids)), Erased: marks}); err != nil {
		return 0, 0, err
	}
	for _, id := range ids { // first, so that nothing new arrives
		delete(s.m.Laptops, id)
		s.untell(id)
	}
	for h, c := range s.m.Codes {
		if same(c.Owner) == same(name) {
			delete(s.m.Codes, h)
		}
	}
	delete(s.m.People, same(name))
	s.m.Outbox = slices.Clone(s.m.Outbox)
	for _, m := range append(machines, name) { // in alerts still to be sent
		if m = strings.TrimSpace(m); m != "" {
			is := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(m))
			for i := range s.m.Outbox {
				s.m.Outbox[i].Text = is.ReplaceAllString(s.m.Outbox[i].Text, "[erased]")
			}
		}
	}
	if err := s.save(); err != nil {
		return 0, 0, err
	}
	if err := s.findings.empty(marks); err != nil {
		return 0, 0, err
	}
	if err := s.eraseCopies(name, ids); err != nil {
		return 0, 0, err
	}
	s.recs = slices.Clone(s.recs) // a page may be reading the old list
	for i, r := range s.recs {
		if chosen[r.Number] {
			delete(s.have, r.Laptop+"/"+r.ID)
			s.recs[i] = Record{Number: r.Number, Received: r.Received}
		}
	}
	s.regroup()
	return len(marks), len(ids), nil
}

func (s *Server) newDirectory(w http.ResponseWriter, r *http.Request, me session) {
	if !s.act(w, me.who, "made a new directory token") {
		return
	}
	t := "tds_" + secret(32)
	s.Store.mu.Lock()
	s.m.Directory = hash(t)
	err := s.save()
	s.Store.mu.Unlock()
	if err != nil {
		http.Error(w, "could not store", http.StatusInternalServerError)
		return
	}
	s.peoplePage(w, r, 200, me, "", t)
}

func (s *Server) dropDirectory(w http.ResponseWriter, r *http.Request, me session) {
	if !s.act(w, me.who, "withdrew the directory token") {
		return
	}
	s.Store.mu.Lock()
	s.m.Directory = ""
	err := s.save()
	s.Store.mu.Unlock()
	s.done(w, r, err, "/people")
}

func escape(s string) string { return url.QueryEscape(s) }
