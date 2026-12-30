package server

import (
	"net/http"
	"sort"

	"github.com/miteshpant/trickdrill/internal/reach"
)

func (s *Server) reach(w http.ResponseWriter, r *http.Request, me session) {
	type row struct {
		Agent, Owner, Machine, Level string
		Score                        int
		Why                          []string
	}
	type fix struct {
		Agent, Says, Fix string
		N, sum           int
	}
	ls, _ := s.look(me)
	var rows []row
	common := map[string]*fix{}
	for _, l := range ls {
		for _, a := range l.Agents {
			if l.Removed || a.Reach == nil {
				continue
			}
			x := row{Agent: a.Name, Owner: l.Owner, Machine: l.Machine, Score: reach.Score(a.Reach)}
			switch {
			case x.Score >= 7:
				x.Level = "high"
			case x.Score >= 4:
				x.Level = "medium"
			}
			for _, p := range a.Reach {
				x.Why = append(x.Why, p.Says())
				if weight := reach.Points[p.ID].Weight; weight > 0 {
					k := a.Name + "/" + p.ID
					if common[k] == nil {
						common[k] = &fix{Agent: a.Name, Says: reach.Point{ID: p.ID}.Says(), Fix: reach.Fix(a.Name, p.ID)}
					}
					common[k].N++
					common[k].sum += weight
				}
			}
			rows = append(rows, x)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Score > rows[j].Score })
	var fixes []*fix
	for _, f := range common {
		fixes = append(fixes, f)
	}
	sort.Slice(fixes, func(i, j int) bool {
		a, b := fixes[i], fixes[j]
		return a.sum > b.sum || a.sum == b.sum && a.Agent+a.Says < b.Agent+b.Says
	})
	rows, at := paged(r, "/reach", "page", rows, 50)
	s.page(w, 200, "reach", map[string]any{"Me": me.who, "Rows": rows, "Pages": at, "Common": fixes[:min(len(fixes), 10)]})
}
