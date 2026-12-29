package server

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/wire"
)

// Enrol lets many laptops join, for software that sets up a whole company's
// laptops.
type Enrol struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Hash    string    `json:"hash"`
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	Most    int       `json:"most"`
	Used    int       `json:"used"`
}

// NewEnrol makes such a key.
func (s *Store) NewEnrol(name string, days, most int) (string, error) {
	if name == "" || !text(name, 60) || days < 1 || days > 365 || most < 1 || most > 100000 {
		return "", errors.New("give the key a name, 1 to 365 days, and 1 to 100,000 laptops")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m.Enrol) >= 50 {
		return "", errors.New("there are 50 keys already; withdraw some")
	}
	k := "tde_" + secret(32)
	s.m.Enrol = append(s.m.Enrol, Enrol{ID: secret(5), Name: name, Hash: hash(k), Made: s.now(), Expires: s.now().AddDate(0, 0, days), Most: most})
	return k, s.save()
}

// enrol joins a laptop with such a key. The owner is what the laptop says.
func (s *Store) enrol(key, machine, owner string) (*wire.JoinReply, string, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || !text(owner, 120) {
		return nil, "", errors.New("say who the laptop belongs to")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := hash(strings.ToLower(strings.TrimSpace(key)))
	i := slices.IndexFunc(s.m.Enrol, func(e Enrol) bool { return e.Hash == h })
	if i < 0 || !s.now().Before(s.m.Enrol[i].Expires) || s.m.Enrol[i].Used >= s.m.Enrol[i].Most {
		return nil, "", errors.New("no such key")
	}
	e := &s.m.Enrol[i]
	token := secret(32)
	l := &Laptop{ID: secret(10), Owner: owner, Machine: machine, Token: hash(token), Joined: s.now(), Seen: s.now(), By: e.Name}
	s.m.Laptops[l.ID] = l
	e.Used++
	if err := s.save(); err != nil {
		e.Used--
		delete(s.m.Laptops, l.ID)
		return nil, "", err
	}
	return &wire.JoinReply{Laptop: l.ID, Token: token, Owner: owner}, e.Name, nil
}

// older compares versions such as 0.4.0.
func older(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	if len(pa) != 3 || len(pb) != 3 {
		return false
	}
	for i := range pa {
		x, e1 := strconv.Atoi(pa[i])
		y, e2 := strconv.Atoi(pb[i])
		if e1 != nil || e2 != nil {
			return false
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func (s *Server) rollout(w http.ResponseWriter, r *http.Request, me session) {
	s.rolloutPage(w, r, 200, me, "", "")
}

func (s *Server) rolloutPage(w http.ResponseWriter, r *http.Request, status int, me session, problem, key string) {
	type row struct {
		Version, System string
		N               int
		Old             bool
	}
	ls, _ := s.View()
	by := map[[2]string]*row{}
	var late []Laptop
	for _, l := range ls {
		if l.Removed {
			continue
		}
		v := l.Version
		if v == "" {
			v = "not told"
		}
		k := [2]string{v, l.System}
		if by[k] == nil {
			by[k] = &row{Version: v, System: l.System, Old: older(l.Version, s.Version)}
		}
		by[k].N++
		if by[k].Old {
			late = append(late, l)
		}
	}
	var rows []*row
	for _, x := range by {
		rows = append(rows, x)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		return a.Version != b.Version && older(b.Version, a.Version) || a.Version == b.Version && a.System < b.System || a.Version != b.Version && !older(a.Version, b.Version) && a.Version < b.Version
	})
	s.Store.mu.Lock()
	keys := slices.Clone(s.m.Enrol)
	s.Store.mu.Unlock()
	late, at := paged(r, "/rollout", "late", late, 50)
	s.page(w, status, "rollout", map[string]any{"Me": me.who, "Admin": me.admin(), "Rows": rows, "Late": late, "Pages": at, "Mine": s.Version, "Keys": keys, "Now": s.now(), "Problem": problem, "NewKey": key, "URL": s.URL})
}

func (s *Server) newEnrol(w http.ResponseWriter, r *http.Request, me session) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	days, _ := strconv.Atoi(r.PostFormValue("days"))
	most, _ := strconv.Atoi(r.PostFormValue("most"))
	if !text(name, 60) {
		name = ""
	}
	if !s.act(w, me.who, "asked for the roll-out key "+strconv.Quote(name)+" for "+strconv.Itoa(most)+" laptops and "+strconv.Itoa(days)+" days") {
		return
	}
	k, err := s.NewEnrol(name, days, most)
	if err != nil {
		s.rolloutPage(w, r, http.StatusBadRequest, me, err.Error(), "")
		return
	}
	s.rolloutPage(w, r, 200, me, "", k)
}

func (s *Server) dropEnrol(w http.ResponseWriter, r *http.Request, me session) {
	id := r.PathValue("id")
	if !s.act(w, me.who, "withdrew the roll-out key "+strconv.Quote(id[:min(len(id), 20)])) {
		return
	}
	s.Store.mu.Lock()
	s.m.Enrol = slices.DeleteFunc(s.m.Enrol, func(e Enrol) bool { return e.ID == id })
	err := s.save()
	s.Store.mu.Unlock()
	s.done(w, r, err, "/rollout")
}
