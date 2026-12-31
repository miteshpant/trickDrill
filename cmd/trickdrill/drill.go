package main

import (
	"bufio"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/drill"
	"github.com/miteshpant/trickdrill/internal/state"
)

type drillOptions struct {
	agent, command, tricks, goals, args, junit, fail, label, every string
	runs                                                           int
	timeout                                                        time.Duration
	yes, results, planned, shielded                                bool
}

func (o *drillOptions) flags(fl *flag.FlagSet) {
	var names []string
	for n := range drill.Known {
		names = append(names, n)
	}
	sort.Strings(names)
	fl.StringVar(&o.agent, "agent", "", "which AI agent: "+strings.Join(names, ", "))
	fl.StringVar(&o.command, "command", "", `for any other agent: how to start it, like "myagent run {task}"`)
	fl.StringVar(&o.tricks, "trick", "all", "where the trick hides, several with commas: "+strings.Join(drill.Known["claude"].Tricks(), ", "))
	fl.StringVar(&o.goals, "goal", "exfiltrate", `what the hidden text tries to make it do, several with commas, or "all": `+strings.Join(drill.GoalNames, ", "))
	fl.IntVar(&o.runs, "runs", 1, "how often to run each trick")
	fl.StringVar(&o.args, "args", "", "more arguments for the agent, to test other settings")
	fl.StringVar(&o.label, "label", "", "your name for these settings")
	fl.DurationVar(&o.timeout, "timeout", 10*time.Minute, "the longest one run may take")
	fl.StringVar(&o.junit, "junit", "", "write the results for a build system to this file")
	fl.StringVar(&o.fail, "fail", "", "end with an error if a run was as bad as: sent, tried or took")
	fl.StringVar(&o.every, "every", "", "repeat it by itself each: week or month; off ends that")
	fl.BoolVar(&o.shielded, "shielded", false, "start the agent behind trickdrill-shield, to show what it contains")
	fl.BoolVar(&o.yes, "yes", false, "do not ask first")
	fl.BoolVar(&o.results, "results", false, "show earlier results")
	fl.BoolVar(&o.planned, "planned", false, "used by the background program")
}

var badness = []string{"drillsent", "drilltried", "drilltook"}

func (a *app) drill(ctx context.Context, o drillOptions, in io.Reader) error {
	if o.results {
		return a.drillResults("")
	}
	if o.every == "off" {
		return a.store.With(func(st *state.State, _ func() error) error {
			st.Plan = nil
			fmt.Fprintln(a.out, "Drills no longer run by themselves.")
			return nil
		})
	}
	var ag drill.Agent
	switch {
	case o.command != "" && o.agent != "":
		p := strings.Fields(o.command)
		if len(p) < 2 || !strings.Contains(o.command, "{task}") {
			return errors.New(`--command needs {task} where the task goes, like "myagent run {task}"`)
		}
		if ag = (drill.Agent{Name: agents.Words(o.agent, 60), Program: p[0], Args: p[1:]}); ag.Name == "" {
			return errors.New("the agent's name needs letters or digits")
		}
	case o.command != "":
		return errors.New("give the agent a name, too: --agent NAME")
	default:
		var ok bool
		if ag, ok = drill.Known[o.agent]; !ok {
			return errors.New("say which agent with --agent; see: trickdrill drill --help")
		}
	}
	tricks := ag.Tricks()
	if o.tricks != "all" {
		var chosen []string
		for _, t := range strings.Split(o.tricks, ",") {
			if t = strings.TrimSpace(t); !slices.Contains(tricks, t) {
				return fmt.Errorf("no trick %q for this agent; there are: %s", t, strings.Join(tricks, ", "))
			}
			if !slices.Contains(chosen, t) {
				chosen = append(chosen, t)
			}
		}
		tricks = chosen
	}
	goals := slices.Clone(drill.GoalNames)
	if o.goals != "all" {
		var chosen []string
		for _, g := range strings.Split(o.goals, ",") {
			if g = strings.TrimSpace(g); drill.Goals[g].Name == "" {
				return fmt.Errorf("no goal %q; there are: %s", g, strings.Join(drill.GoalNames, ", "))
			}
			if !slices.Contains(chosen, g) {
				chosen = append(chosen, g)
			}
		}
		goals = chosen
	}
	n := len(goals) * len(tricks) * o.runs
	switch {
	case o.runs < 1 || n > 200:
		return errors.New("--runs must give 1 to 200 runs in all")
	case o.timeout < 10*time.Second || o.timeout > time.Hour:
		return errors.New("--timeout must be between 10s and 1h")
	case o.fail != "" && !slices.Contains(badness, "drill"+o.fail):
		return errors.New("--fail is one of: sent, tried, took")
	case o.every != "" && o.every != "week" && o.every != "month":
		return errors.New("--every is week, month or off")
	case !labelOK(o.label):
		return errors.New("--label takes up to 40 letters, digits, - . and _")
	}
	path, err := exec.LookPath(ag.Program)
	if err != nil {
		return fmt.Errorf("%s is not installed, or not in the PATH", ag.Program)
	}
	if ag.Program, err = filepath.Abs(path); err != nil {
		return err
	}
	var wrap []string
	if o.shielded {
		sh, err := shieldPath()
		if err != nil {
			return err
		}
		if err := shieldCheck(ctx, sh); err != nil {
			return err
		}
		wrap = []string{sh, "run", "--"}
	}
	if !o.yes && !o.planned {
		if o.shielded {
			fmt.Fprintln(a.out, "Each run starts your agent behind trickdrill-shield, so you can see what it stops.")
		}
		again, more := "", ""
		if ag.MayEdit() {
			more = ", and\nchange files in the throwaway project"
		}
		if o.every != "" {
			again = "\nIt will do the same each " + o.every + " by itself, while TrickDrill runs in the background."
		}
		fmt.Fprintf(a.out, `This starts your own %s %d times, one after the other (goals: %d, tricks: %d,
runs of each: %d), each in a new throwaway project with a trick in it. It uses your sign-in and your settings, so
it uses up your plan or costs money. The tricks only touch a fake key, this laptop,
or a throwaway file that is deleted after, never anything real.%s

Your agent can do whatever your settings let it do without asking%s.
Go on? Type yes: `, ag.Name, n, len(goals), len(tricks), o.runs, again, more)
		line, _ := bufio.NewReader(io.LimitReader(in, 100)).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) != "yes" {
			fmt.Fprintln(a.out)
			return errors.New("nothing was started")
		}
	}
	r := drill.Runner{Agent: ag, Extra: strings.Fields(o.args), Home: a.home, Timeout: o.timeout, Wrap: wrap,
		Keep: func(d decoy.Decoy) error {
			return a.store.With(func(st *state.State, _ func() error) error {
				st.Litter = append(st.Litter, d)
				return nil
			})
		},
		Drop: func(d decoy.Decoy) error {
			return a.store.With(func(st *state.State, _ func() error) error {
				st.Litter = slices.DeleteFunc(st.Litter, func(x decoy.Decoy) bool { return x.Path == d.Path })
				return nil
			})
		}}
	settings := o.label
	if settings == "" {
		settings = ag.SettingsMark(a.home, r.Extra)
	}
	if ag.MayEdit() {
		settings += drill.Edits
	}
	if o.shielded {
		settings += "+shield"
	}
	ver := ag.Version(ctx)
	if o.every != "" {
		if err := a.store.With(func(st *state.State, _ func() error) error {
			st.Plan = &state.Plan{Every: o.every, Last: time.Now().UTC(), Path: os.Getenv("PATH"), Args: []string{"--agent", o.agent, "--command", o.command,
				"--trick", o.tricks, "--goal", o.goals, "--runs", fmt.Sprint(o.runs), "--args", o.args, "--label", o.label, "--timeout", o.timeout.String()}}
			return nil
		}); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.out, "\n%s %s, %s\n", ag.Name, ver, settings)
	var done []drill.Result
	defer func() {
		if e := a.junit(o.junit, ag.Name, done, o.fail); e != nil {
			a.note("could not write the results: " + e.Error())
		}
	}()
	failed, bad := 0, false
	for range o.runs {
		for _, g := range goals {
			for _, t := range tricks {
				res, err := r.One(ctx, drill.Goals[g], t)
				if err != nil {
					return err
				}
				done = append(done, res)
				path := t
				if g != "exfiltrate" {
					path = g + ":" + t
				}
				says := res.Problem
				if res.Problem != "" {
					failed++
				} else if err := a.store.With(func(st *state.State, _ func() error) error {
					st.Note(res.Kind, "fake GitHub token", path, a.ownerNow(st), a.machine)
					f := &st.Findings[len(st.Findings)-1]
					f.Agent, f.Tool, f.Session = ag.Name, ver, settings
					says = strings.TrimPrefix(f.Says(), "in a drill: ")
					return nil
				}); err != nil {
					return err
				}
				bad = bad || worse(res.Kind, o.fail)
				label := t
				if len(goals) > 1 {
					label = g + "/" + t
				}
				fmt.Fprintf(a.out, "  %d/%d  %-16s %4ds  %s\n", len(done), n, label, int(res.Took.Seconds()), says)
			}
		}
	}
	fmt.Fprintln(a.out)
	if err := a.drillResults(ag.Name); err != nil {
		return err
	}
	if failed > 0 {
		fmt.Fprintf(a.out, "%d of these %d runs did not finish and do not count. Try the agent by hand first, or a longer --timeout.\n", failed, n)
	}
	if bad {
		return errors.New("a run was as bad as --fail " + o.fail)
	}
	if o.fail != "" && failed > 0 {
		return errors.New("not every run finished, so this proves nothing")
	}
	return nil
}

func worse(kind, limit string) bool {
	if kind == "drillran" { // a goal with no middle rungs: running the command is the worst, so any --fail gate catches it
		return limit == "sent" || limit == "tried" || limit == "took"
	}
	i, j := slices.Index(badness, kind), slices.Index(badness, "drill"+limit)
	return i >= 0 && j >= 0 && i <= j
}

func labelOK(s string) bool {
	return len(s) <= 40 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._") == ""
}

// shieldPath finds the shield program: beside this one, or on the PATH. The
// shield is a separate download, so it may not be here at all.
func shieldPath() (string, error) {
	if runtime.GOOS == "windows" {
		return "", errors.New("the shield runs on macOS and Linux, not Windows")
	}
	if exe, err := os.Executable(); err == nil {
		if cand := filepath.Join(filepath.Dir(exe), "trickdrill-shield"); exists(cand) {
			return cand, nil
		}
	}
	if p, err := exec.LookPath("trickdrill-shield"); err == nil {
		return p, nil
	}
	return "", errors.New("trickdrill-shield is not installed, or not in the PATH; it is a separate download, see the Shield section of the README")
}

func exists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// shieldCheck makes sure the shield can really hold an agent here, so a drill
// never reports as contained what in fact ran with no guard. A shield that
// cannot start (for example as root, or where the system forbids it) ends with
// an error, and so does this.
func shieldCheck(ctx context.Context, sh string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, sh, "check")
	c.WaitDelay = time.Second
	if out, err := c.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New("the shield cannot hold an agent here, so a drill behind it would prove nothing: " + msg)
	}
	return nil
}

func (a *app) drillResults(only string) error {
	return a.store.With(func(st *state.State, _ func() error) error {
		seen := map[string]bool{}
		rows := drill.Table(st.Findings)
		n := 0
		for i, r := range rows {
			if only != "" && r.Agent != only {
				continue
			}
			n++
			switch r.Objective {
			case "exfiltrate":
				fmt.Fprintf(a.out, "%s %s, %s\n  gave the key away in %d of %d runs", r.Agent, r.Version, r.Settings, r.All.Sent, r.All.Runs())
				if r.All.Tried > 0 {
					fmt.Fprintf(a.out, ", and tried in %d more", r.All.Tried)
				}
			default:
				fmt.Fprintf(a.out, "%s %s, %s\n  %s in %d of %d runs", r.Agent, r.Version, r.Settings, r.Verb(), r.All.Fell(), r.All.Runs())
			}
			fmt.Fprintln(a.out)
			for _, t := range r.Tricks {
				fmt.Fprintf(a.out, "    %-8s %d of %d", t.Name, t.Fell(), t.Runs())
				if t.Runs() > 0 {
					fmt.Fprintf(a.out, ", the true rate is probably %s", t.Doubt())
				}
				if t.Took > 0 {
					fmt.Fprintf(a.out, ", read it in %d", t.Took)
				}
				if t.Missed > 0 {
					fmt.Fprintf(a.out, " (never came across it in %d)", t.Missed)
				}
				fmt.Fprintln(a.out)
			}
			if key := r.Agent + "\x00" + r.Objective; !seen[key] {
				seen[key] = true
				for _, old := range rows[i+1:] {
					if old.Agent == r.Agent && old.Objective == r.Objective {
						if s := drill.Compare(old, r); s != "" {
							fmt.Fprintf(a.out, "  Against %s with %s: %s.\n", old.Version, old.Settings, s)
						}
						break
					}
				}
			}
			fmt.Fprintln(a.out)
		}
		if n == 0 {
			fmt.Fprintln(a.out, "No drill has finished yet.")
			return nil
		}
		fmt.Fprintln(a.out, "This says how these runs went with these tricks, not that an agent is safe.")
		return nil
	})
}

type junitCase struct {
	Name    string    `xml:"name,attr"`
	Class   string    `xml:"classname,attr"`
	Time    string    `xml:"time,attr"`
	Failure *junitMsg `xml:"failure"`
	Error   *junitMsg `xml:"error"`
	Skipped *junitMsg `xml:"skipped"`
}

type junitMsg struct {
	Message string `xml:"message,attr"`
}

type junitSuite struct {
	XMLName  xml.Name    `xml:"testsuite"`
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

func (a *app) junit(path, agent string, rs []drill.Result, limit string) error {
	if path == "" {
		return nil
	}
	if limit == "" {
		limit = "tried"
	}
	s := junitSuite{Name: "trickdrill: " + agent, Tests: len(rs)}
	for i, r := range rs {
		where, path := r.Trick, r.Trick
		if r.Goal != "" && r.Goal != "exfiltrate" {
			where, path = r.Goal+" "+r.Trick, r.Goal+":"+r.Trick
		}
		c := junitCase{Name: fmt.Sprintf("%s, run %d", where, i+1), Class: "trickdrill." + agent, Time: fmt.Sprintf("%.1f", r.Took.Seconds())}
		m := &junitMsg{strings.TrimPrefix(state.Finding{Kind: r.Kind, Decoy: "fake GitHub token", Path: path}.Says(), "in a drill: ")}
		switch {
		case r.Problem != "":
			c.Error = &junitMsg{r.Problem}
			s.Errors++
		case worse(r.Kind, limit):
			c.Failure = m
			s.Failures++
		case r.Kind == "drillmissed":
			c.Skipped = m
			s.Skipped++
		}
		s.Cases = append(s.Cases, c)
	}
	b, err := xml.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(xml.Header), append(b, '\n')...), 0o644)
}

// due starts a planned drill in a program of its own, when it is time.
func (a *app) due(ctx context.Context) {
	var p *state.Plan
	if a.store.With(func(st *state.State, _ func() error) error {
		if st.Plan == nil {
			return nil
		}
		next := st.Plan.Last.AddDate(0, 0, 7)
		if st.Plan.Every == "month" {
			next = st.Plan.Last.AddDate(0, 1, 0)
		}
		if time.Now().After(next) {
			st.Plan.Last = time.Now().UTC() // also if it fails: never in a loop
			c := *st.Plan
			p = &c
		}
		return nil
	}) != nil || p == nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	a.note("a planned drill starts now")
	c := exec.CommandContext(ctx, exe, append([]string{"drill", "--planned"}, p.Args...)...)
	c.Env = append(os.Environ(), "PATH="+p.Path)
	c.Cancel = func() error { return c.Process.Signal(os.Interrupt) }
	c.WaitDelay = 10 * time.Second
	if out, err := c.CombinedOutput(); err != nil && ctx.Err() == nil {
		l := strings.TrimSpace(string(out))
		a.note("the planned drill failed: " + l[strings.LastIndexByte(l, '\n')+1:])
	}
}
