package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/reach"
	"github.com/miteshpant/trickdrill/internal/state"
)

// realKeys are places with real keys; ours are left out.
func (a *app) realKeys(st *state.State) []string {
	return reach.Keys(a.home, func(p string) bool {
		return slices.ContainsFunc(append(slices.Clone(st.Decoys), st.Litter...), func(d decoy.Decoy) bool { return d.Path == p })
	})
}

func (a *app) reachOf(agent string, st *state.State) []reach.Point {
	ps := append([]reach.Point{}, reach.Of(agent, a.home, a.realKeys(st))...)
	for _, f := range st.Findings {
		if f.Kind == "open" && f.Agent == agent && time.Since(f.Time) < 7*24*time.Hour {
			ps = append(ps, reach.Point{ID: "port"})
			break
		}
	}
	return ps
}

// reachChanged notes an agent that can do more than when we last looked.
func (a *app) reachChanged(st *state.State) []state.Finding {
	var out []state.Finding
	if st.Reach == nil {
		st.Reach = map[string][]reach.Point{}
	}
	for _, name := range agents.Installed(a.home) {
		now := a.reachOf(name, st)
		old, known := st.Reach[name]
		if st.Reach[name] = now; !known {
			continue
		}
		if w := reach.Worse(old, now); len(w) > 0 {
			var say []string
			for _, p := range w {
				say = append(say, p.Says())
			}
			st.Note("reach", "", agents.Words(strings.Join(say, "; "), 400), a.ownerNow(st), a.machine)
			f := &st.Findings[len(st.Findings)-1]
			f.Agent, f.Confidence = name, "settings"
			out = append(out, *f)
		}
	}
	return out
}

func (a *app) reach(project string) error {
	if project != "" {
		dir, err := filepath.Abs(project)
		if err != nil {
			return err
		}
		found, err := reach.Project(dir)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			fmt.Fprintln(a.out, "Nothing here acts on an agent by itself. Any other file can still hold a trick.")
			return nil
		}
		fmt.Fprintln(a.out, "Before you let an agent work here:")
		for _, f := range found {
			fmt.Fprintln(a.out, "  -", printable(f))
		}
		return nil
	}
	return a.store.With(func(st *state.State, _ func() error) error {
		names := agents.Installed(a.home)
		if len(names) == 0 {
			fmt.Fprintln(a.out, "No known AI agent found.")
			return nil
		}
		for _, name := range names {
			ps := a.reachOf(name, st)
			fmt.Fprintf(a.out, "%s: %d of 10\n", name, reach.Score(ps))
			for _, p := range ps {
				fmt.Fprintf(a.out, "  +%d  It %s.\n      %s\n", reach.Points[p.ID].Weight, p.Says(), reach.Fix(name, p.ID))
			}
			if len(ps) == 0 {
				fmt.Fprintln(a.out, "  Nothing found in its settings.")
			}
			fmt.Fprintln(a.out)
		}
		if keys := a.realKeys(st); len(keys) > 0 {
			fmt.Fprintf(a.out, "Places on this laptop where real keys usually are (never opened by TrickDrill):\n  %s\n\n", strings.Join(keys, "\n  "))
		}
		fmt.Fprintln(a.out, "The score only says where to look first. It comes from settings files; a project's own\nsettings, and arguments you start an agent with, are not in it.")
		return nil
	})
}
