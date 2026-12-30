package server

import (
	"net/http"
	"sort"
	"time"

	"github.com/miteshpant/trickdrill/internal/drill"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/trap"
)

// stale is after how long a laptop counts as not drilled.
const stale = 90 * 24 * time.Hour

type drillRow struct {
	*drill.Row
	People int
	Change string
}

type monthRow struct {
	Month string
	drill.Tally
}

func (s *Server) drills(w http.ResponseWriter, r *http.Request, me session) {
	ls, rs := s.look(me)
	now := s.now()
	var fs []state.Finding
	last, people := map[string]time.Time{}, map[[3]string]map[string]bool{}
	months, recent := map[string]*drill.Tally{}, map[string]*drill.Tally{} // recent: with an agent's newest version and settings
	count := func(m map[string]*drill.Tally, at, kind string) {
		if m[at] == nil {
			m[at] = &drill.Tally{}
		}
		m[at].Add(kind)
	}
	know := s.newKnowing(ls)
	for f := range rs {
		know.add(f)
		if !state.Drill(f.Kind) {
			continue
		}
		if goal, _ := state.SplitGoal(f.Path); goal != "exfiltrate" {
			continue // other goals are read on the laptop; the fleet view is still to come
		}
		fs = append(fs, f.Finding)
		if f.Received.After(last[f.Laptop]) { // a laptop's own clock can be wrong
			last[f.Laptop] = f.Received
		}
		k := [3]string{f.Agent, f.Tool, f.Session}
		if people[k] == nil {
			people[k] = map[string]bool{}
		}
		people[k][f.Owner] = true
		count(months, f.Received.Format("2006-01"), f.Kind)
	}
	table := drill.Table(fs)
	var rows []drillRow
	seen := map[string]bool{}
	for i, t := range table {
		row := drillRow{Row: t, People: len(people[[3]string{t.Agent, t.Version, t.Settings}])}
		if !seen[t.Agent] {
			seen[t.Agent] = true
			if now.Sub(time.Unix(0, t.Last)) < stale {
				recent[t.Agent] = &t.All
			}
			for _, old := range table[i+1:] {
				if old.Agent == t.Agent {
					row.Change = drill.Compare(old, t)
					break
				}
			}
		}
		rows = append(rows, row)
	}
	var trend []monthRow
	for m, t := range months {
		trend = append(trend, monthRow{m, *t})
	}
	sort.Slice(trend, func(i, j int) bool { return trend[i].Month > trend[j].Month })
	worst, name := &drill.Tally{}, ""
	for n, t := range recent {
		a, b := t.Fell()*worst.Runs(), worst.Fell()*t.Runs()
		if t.Fell() > 0 && (name == "" || a > b || a == b && n < name) {
			worst, name = t, n
		}
	}
	var missing []Laptop
	active := 0
	for _, l := range ls {
		if l.Removed || len(l.Agents) == 0 {
			continue
		}
		active++
		if now.Sub(last[l.ID]) > stale {
			missing = append(missing, l)
		}
	}
	known := know.rows(ls, s.Rules(), s.enter != nil, me.role == viewer)
	known, agents := paged(r, "/drills", "agents", known, 25)
	rows, runs := paged(r, "/drills", "page", rows, 50)
	missing, late := paged(r, "/drills", "missing", missing, 50)
	s.page(w, 200, "drills", map[string]any{"Known": known, "KnownPages": agents, "RowPages": runs, "MissingPages": late, "Team": s.sees(me) != nil, "Decided": len(s.Rules().Approved) > 0, "Me": me.who, "Rows": rows, "Trend": trend[:min(len(trend), 12)], "Worst": name, "WorstTally": worst,
		"Advice": trap.Advice[name], "Missing": missing, "MissingAll": late.Total, "Active": active})
}
