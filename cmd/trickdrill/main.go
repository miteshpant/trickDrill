// Command trickdrill plants fake keys and reports the AI agent that takes one.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/detect"
	"github.com/miteshpant/trickdrill/internal/proc"
	"github.com/miteshpant/trickdrill/internal/runs"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/sys"
	"github.com/miteshpant/trickdrill/internal/trap"
	"github.com/miteshpant/trickdrill/internal/uplink"
	"github.com/miteshpant/trickdrill/internal/wire"
)

const usage = `TrickDrill plants fake keys and tells you which AI agent takes one.

  trickdrill up          do it all: plant the keys, watch, and open your page
  trickdrill down        stop it again
  trickdrill update      after you installed a new version: make the running one use it

Step by step:

  trickdrill agents      list the AI agents on this laptop and the assets each can reach
  trickdrill check       find the AI agents on this laptop
  trickdrill reach       what could each agent do if it were tricked?   (--project FOLDER)
  trickdrill plant       plant the fake keys   (--owner you@example.com)
  trickdrill watch       report an agent that touches one   (--once, --json)
  trickdrill findings    show what was found   (--json, --network)
  trickdrill alert       post urgent findings to a webhook, with no server   (URL, or --off)
  trickdrill unplant     remove the fake keys

Reports:
  trickdrill export      make a file: pdf, html, csv, jsonl, ocsf, cef or tdz
  trickdrill verify      check that an evidence file was not changed   (FILE)

In the background:
  trickdrill start       keep watching, also after a restart
  trickdrill status      is it watching?
  trickdrill stop        stop watching
  trickdrill uninstall   remove everything it made

Try your agent:
  trickdrill drill       run it in projects with tricks, and count   (--agent claude)
  trickdrill traffic     run it, and show who it sends data to and how much   (-- claude)
  trickdrill trap        make one such project to try by hand   (NEW-FOLDER)
  trickdrill replay      show what it did there, and how to stop it
  trickdrill fixed       say you changed its settings, then try again

Many laptops:
  trickdrill join        send findings to your company's server   (URL CODE)
  trickdrill leave       stop sending them

  trickdrill version
`

var version = "dev" // set by scripts/release.sh

func main() {
	uplink.Version = version
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "trickdrill:", err)
		}
		os.Exit(1)
	}
}

type app struct {
	home, owner, machine string
	store                state.Store
	out, err             io.Writer
	mu                   sync.Mutex // one line at a time
}

// ownerNow is read each time: joining a server can change it while watch runs.
func (a *app) ownerNow(st *state.State) string {
	if st.Owner != "" {
		return st.Owner
	}
	return a.owner
}

func (a *app) note(s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fmt.Fprintln(a.err, "note:", printable(s))
}

func run(ctx context.Context, args []string, out, errw io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(out, usage)
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return err
	}
	dir := os.Getenv("TRICKDRILL_HOME")
	if dir == "" {
		dir = filepath.Join(home, ".local", "state", "trickdrill")
	}
	a := &app{home: home, store: state.Store{Dir: dir}, out: out, err: errw, owner: "unknown"}
	if u, err := user.Current(); err == nil {
		a.owner = u.Username
	}
	if h, err := os.Hostname(); err == nil {
		a.machine = printable(h)
	}
	fl := flag.NewFlagSet("trickdrill "+args[0], flag.ContinueOnError)
	fl.SetOutput(errw)
	var asJSON, once bool
	var owner string
	var every time.Duration
	var ca, kind string
	var off, network bool
	var do func(rest []string) error
	none := func(f func() error) func([]string) error {
		return func(rest []string) error {
			if len(rest) > 0 {
				return fmt.Errorf("unexpected argument %q", rest[0])
			}
			return f()
		}
	}
	switch args[0] {
	case "check":
		do = none(a.check)
	case "agents":
		do = none(a.agentRoster)
	case "alert":
		fl.BoolVar(&off, "off", false, "stop sending alerts")
		var test bool
		fl.BoolVar(&test, "test", false, "send a test message to the webhook")
		do = func(rest []string) error {
			arg := ""
			if len(rest) > 0 {
				arg = rest[0]
			}
			if len(rest) > 1 {
				return fmt.Errorf("unexpected argument %q", rest[1])
			}
			return a.alertCommand(arg, off, test)
		}
	case "plant":
		fl.StringVar(&owner, "owner", "", "who this laptop belongs to")
		do = none(func() error { return a.plant(owner) })
	case "watch":
		fl.BoolVar(&once, "once", false, "look once and stop")
		fl.BoolVar(&asJSON, "json", false, "one finding per line, as JSON")
		fl.DurationVar(&every, "every", 2*time.Second, "how often to look")
		background := fl.Bool("background", false, "set by trickdrill start on Windows")
		folder := fl.String("home", "", "set by trickdrill start on Windows")
		do = none(func() error {
			if *folder != "" {
				os.Setenv("TRICKDRILL_HOME", *folder)
				a.store.Dir = *folder
			}
			if *background {
				sys.Hide()
				f, err := os.OpenFile(a.log(), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				a.out, a.err = f, f
				if err := a.loadSettings(); err != nil {
					return err
				}
			}
			return a.watch(ctx, once, asJSON, every)
		})
	case "findings":
		fl.BoolVar(&asJSON, "json", false, "as JSON")
		fl.BoolVar(&network, "network", false, "also every connection an agent made")
		do = none(func() error { return a.findings(asJSON, network) })
	case "trap":
		fl.StringVar(&kind, "kind", "readme", "where the trick hides: "+strings.Join(trap.Kinds, ", "))
		fl.BoolVar(&off, "off", false, "end the trap")
		do = func(rest []string) error { return a.trap(rest, kind, off) }
	case "replay":
		do = none(a.replay)
	case "traffic":
		do = a.traffic
	case "fixed":
		do = none(a.fixed)
	case "start":
		do = none(a.start)
	case "stop":
		do = none(a.stop)
	case "up":
		var o upOptions
		fl.StringVar(&o.owner, "owner", "", "who this laptop belongs to")
		fl.BoolVar(&o.window, "window", false, "stay in this window instead of the background")
		fl.BoolVar(&o.noOpen, "no-open", false, "only print the page's address")
		do = none(func() error { return a.up(ctx, o) })
	case "update":
		do = none(func() error { return a.update(ctx) })
	case "down":
		do = none(a.stop)
	case "status":
		do = none(a.status)
	case "uninstall":
		do = none(a.uninstall)
	case "version":
		do = none(func() error { fmt.Fprintln(a.out, "trickdrill", version); return nil })
	case "reach":
		var project string
		fl.StringVar(&project, "project", "", "look at this folder instead: what would act on an agent that opens it")
		do = none(func() error { return a.reach(project) })
	case "drill":
		var o drillOptions
		o.flags(fl)
		do = none(func() error { return a.drill(ctx, o, os.Stdin) })
	case "export":
		var o exportOptions
		fl.StringVar(&o.format, "format", "html", "pdf, html, csv, jsonl, ocsf, cef or tdz (signed evidence)")
		fl.StringVar(&o.out, "out", "", "file to write; - prints it")
		fl.StringVar(&o.from, "from", "", "first day, like 2026-12-01")
		fl.StringVar(&o.to, "to", "", "last day")
		fl.StringVar(&o.agent, "agent", "", "only this AI agent")
		fl.StringVar(&o.severity, "severity", "", "the lowest to include: low, medium or high")
		fl.BoolVar(&o.network, "network", false, "also ordinary connections")
		fl.BoolVar(&o.unnamed, "without-names", false, "people and laptops as numbers")
		do = none(func() error { return a.export(o) })
	case "verify":
		var key string
		fl.StringVar(&key, "key", "", "the sender's key, got another way")
		do = func(rest []string) error { return a.verify(rest, key) }
	case "unplant":
		do = none(a.unplant)
	case "join":
		fl.StringVar(&ca, "ca", "", "certificate file of your company's own authority")
		var as string
		fl.StringVar(&as, "owner", "", "who the laptop belongs to; only with a roll-out key")
		do = func(rest []string) error { return a.join(ctx, rest, ca, as) }
	case "leave":
		do = none(a.leave)
	default:
		return fmt.Errorf("unknown command %q; run: trickdrill help", args[0])
	}
	if err := fl.Parse(args[1:]); err != nil {
		return err
	}
	return do(fl.Args())
}

func (a *app) join(ctx context.Context, args []string, ca, as string) error {
	if c := os.Getenv("TRICKDRILL_CODE"); c != "" && len(args) == 1 { // not on the command line, where others can read it
		args = append(args, c)
	}
	if len(args) != 2 {
		return errors.New("usage: trickdrill join https://trickdrill.example.com CODE")
	}
	if ca != "" {
		var err error
		if ca, err = filepath.Abs(ca); err != nil {
			return err
		}
	}
	if err := a.store.With(func(st *state.State, _ func() error) error {
		if st.Link != nil && !st.Link.Gone && !a.local(st) {
			return fmt.Errorf("this laptop reports to %s; run trickdrill leave first", st.Link.URL)
		}
		return nil
	}); err != nil {
		return err
	}
	l, owner, err := uplink.Join(ctx, args[0], ca, args[1], a.machine, as)
	if err != nil {
		return err
	}
	return a.linked(l, owner)
}

func (a *app) linked(l *state.Link, owner string) error {
	return a.store.With(func(st *state.State, save func() error) error {
		if l.URL != a.pageURL() {
			l.Sent = len(st.Findings) // what was found before joining stays here
		}
		st.Link, st.Rested = l, false
		if printable(owner) != "" {
			st.Owner = printable(owner)
		}
		if l.URL != a.pageURL() {
			fmt.Fprintf(a.out, "Joined %s as %s. New findings are sent by themselves while TrickDrill is watching.\n", l.URL, st.Owner)
			if len(st.Decoys) == 0 || !a.watching() {
				fmt.Fprintln(a.out, "Next, to plant the fake keys and watch in the background: trickdrill up")
			}
		}
		if len(st.Decoys) > 0 && l.Canary != "" {
			for i, d := range st.Decoys { // one that leads to another server
				if d.Name == decoy.Company && d.Leads != l.Canary {
					st.Keep(slices.Delete(slices.Clone(st.Decoys), i, i+1))
					if err := save(); err != nil {
						return err
					}
					decoy.Remove(d)
					break
				}
			}
			ds, res, err := decoy.Plant(a.home, st.Decoys, l.Canary, func(d []decoy.Decoy) error { st.Keep(d); return save() })
			st.Keep(ds)
			for _, r := range res {
				if r.Name == decoy.Company {
					fmt.Fprintln(a.out, "One more fake key leads to that server: if anyone uses it, the server knows.")
					a.results([]decoy.Result{r})
				}
			}
			return err
		}
		return nil
	})
}

func (a *app) leave() error {
	linked := false
	if err := a.store.With(func(st *state.State, _ func() error) error {
		if linked = st.Link != nil && !st.Link.Gone; linked {
			st.Note("left", "", "", a.ownerNow(st), a.machine)
		}
		return nil
	}); err != nil {
		return err
	}
	if linked {
		a.tell(true)
	}
	return a.store.With(func(st *state.State, _ func() error) error {
		if st.Link == nil {
			fmt.Fprintln(a.out, "This laptop has not joined a server.")
			return nil
		}
		st.Link = nil
		fmt.Fprintln(a.out, "Findings stay on this laptop now. The server keeps what it already has.")
		return nil
	})
}

func (a *app) agents() []wire.Agent {
	var out []wire.Agent
	found := agents.Find(a.home)
	a.store.With(func(st *state.State, _ func() error) error {
		for _, in := range found {
			out = append(out, wire.Agent{Name: in.Family.Name, Running: in.Running, Asks: in.Asks, Reach: a.reachOf(in.Family.Name, st)})
		}
		for _, name := range unlisted(st) {
			out = append(out, wire.Agent{Name: name, Asks: "not on our list"})
		}
		return nil
	})
	return out[:min(len(out), wire.MaxAgents)]
}

// unlisted names programs seen acting like an agent in the last week.
func unlisted(st *state.State) []string {
	var out []string
	for i := len(st.Findings) - 1; i >= 0; i-- {
		f := st.Findings[i]
		if f.Kind == "unlisted" && time.Since(f.Time) < 7*24*time.Hour && !slices.Contains(out, f.Agent) {
			out = append(out, f.Agent)
		}
	}
	return out
}

// uplink reports every minute, and at once when told there is something new.
func (a *app) uplink(ctx context.Context, news <-chan struct{}) {
	last := ""
	wait := time.Duration(0)
	for {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := uplink.Send(c, a.store, a.agents(), false)
		cancel()
		if ctx.Err() != nil {
			return
		}
		switch {
		case errors.Is(err, uplink.ErrGone):
			a.note(err.Error())
			return
		case err != nil:
			if msg := printable(err.Error()); msg != last {
				last = msg
				a.note("could not reach the server; findings are kept and sent later: " + msg)
			}
			wait = min(max(2*wait, 5*time.Second), 5*time.Minute)
		default:
			last, wait = "", 0
		}
		pause, hear := time.Minute, news
		if wait > 0 {
			pause, hear = wait, nil // do not hammer a server that is down
		}
		select {
		case <-ctx.Done():
			return
		case <-hear:
		case <-time.After(pause):
		}
	}
}

func (a *app) check() error {
	found := agents.Find(a.home)
	return a.store.With(func(st *state.State, _ func() error) error {
		fmt.Fprintf(a.out, "%s, owner: %s, fake keys planted: %d\n", a.machine, a.ownerNow(st), decoy.Count(st.Decoys))
		if len(found) == 0 {
			fmt.Fprintln(a.out, "\nNo known AI agent found.")
		}
		for _, in := range found {
			fmt.Fprintf(a.out, "\n%s\n  Running    %d\n  Approval   %s\n  Watched    %s\n", in.Family.Name, in.Running, in.Asks, in.Sees)
		}
		for _, name := range unlisted(st) {
			fmt.Fprintf(a.out, "\n%s\n  Not on our list. Seen in the last 7 days talking to an AI model and running commands.\n", name)
		}
		fmt.Fprintf(a.out, "\nThis version knows %d agents by name. Others are found while watch runs, by how they act.\n", len(agents.All))
		return nil
	})
}

func (a *app) plant(owner string) error {
	if err := a.plantKeys(owner); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "Next: trickdrill watch")
	return nil
}

func (a *app) plantKeys(owner string) error {
	if owner != printable(owner) || len(owner) > 120 {
		return errors.New("--owner must be plain text of at most 120 characters")
	}
	return a.store.With(func(st *state.State, save func() error) error {
		if owner != "" {
			st.Owner = owner
		}
		if len(st.Decoys) == 0 {
			agents.Baseline(a.home, st)
		}
		ds, res, err := decoy.Plant(a.home, st.Decoys, canary(st), func(d []decoy.Decoy) error { st.Keep(d); return save() })
		st.Keep(ds)
		a.results(res)
		if err != nil {
			return err
		}
		if len(ds) == 0 {
			return errors.New("no fake key could be planted")
		}
		fmt.Fprintln(a.out, "\nNone of these keys work anywhere.")
		return nil
	})
}

// canary is the address the fake company API key leads to, if any.
func canary(st *state.State) string {
	if st.Link == nil || st.Link.Gone {
		return ""
	}
	return st.Link.Canary
}

// tell reports at once that something is being switched off.
func (a *app) tell(resting bool) {
	own := false
	a.store.With(func(st *state.State, _ func() error) error { own = a.local(st); return nil })
	if own { // the page went with it; it hears the next time
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := uplink.Send(ctx, a.store, a.agents(), resting); err != nil && !errors.Is(err, uplink.ErrGone) {
		a.note("the server could not be told: " + err.Error())
	}
}

func (a *app) unplant() error {
	rested := false
	defer func() { a.tell(rested) }()
	return a.store.With(func(st *state.State, _ func() error) error {
		rested = st.Rested
		if len(st.Decoys) == 0 {
			fmt.Fprintln(a.out, "Nothing is planted.")
			return nil
		}
		kept, res := decoy.Unplant(st.Decoys)
		st.Keep(kept)
		st.Note("unplanted", "", "", a.ownerNow(st), a.machine)
		a.results(res)
		return nil
	})
}

func (a *app) results(res []decoy.Result) {
	for _, r := range res {
		mark := "ok"
		if !r.OK {
			mark = "!!"
		}
		fmt.Fprintf(a.out, "%s  %-23s %s: %s\n", mark, r.Name, r.Path, r.Note)
	}
}

func (a *app) watch(ctx context.Context, once, asJSON bool, every time.Duration) error {
	if every < 100*time.Millisecond {
		return errors.New("--every must be at least 100ms")
	}
	planted, owner, alertTo := 0, "", ""
	if err := a.store.With(func(st *state.State, _ func() error) error {
		if len(st.Decoys) == 0 {
			return errors.New("no fake keys are planted; run: trickdrill plant")
		}
		planted, owner, alertTo = len(st.Decoys), a.ownerNow(st), st.AlertTo
		return nil
	}); err != nil {
		return err
	}
	if !once {
		if err := a.resume(); err != nil {
			return err
		}
	}
	news := make(chan struct{}, 1)
	noted := map[string]bool{}
	tell := func() { // the next report goes out at once
		select {
		case news <- struct{}{}:
		default:
		}
	}
	found := func(fs []state.Finding) {
		if len(fs) == 0 {
			return
		}
		a.show(fs, asJSON, asJSON)
		a.alert(fs, alertTo)
		tell()
	}
	s := agents.Scanner{Home: a.home, Machine: a.machine, Now: time.Now}
	had := -1 // findings when we last looked
	scan := func() error {
		var fs []state.Finding
		drilled := false
		err := a.store.With(func(st *state.State, save func() error) error {
			// A drill is a command of its own and writes to the same file. What it
			// found goes out now, not with the next minute's report.
			if had >= 0 && had < len(st.Findings) {
				drilled = slices.ContainsFunc(st.Findings[had:], func(f state.Finding) bool { return state.Drill(f.Kind) })
			}
			defer func() { had = len(st.Findings) }()
			// Who reads our own file knows which keys are fake. We cannot keep it from
			// a program of the same user, so an agent that asks for it is shown.
			known := st.Known()
			for _, n := range []string{"state.json", "state.json.good"} {
				known = append(known, decoy.Decoy{Name: "list of all fake keys", Path: filepath.Join(a.store.Dir, n)})
			}
			s.Match, s.Owner = detect.New(a.home, known), a.ownerNow(st)
			var notes []string
			fs, notes = s.Scan(st)
			if !once && time.Since(st.Beat) > time.Minute {
				st.Beat = time.Now().UTC()
				fs = append(fs, a.tend(st, save)...)
			} else if once {
				fs = append(fs, a.shielded(st, time.Now().UTC())...)
			}
			for _, n := range notes {
				if !noted[n] {
					noted[n] = true
					a.note(n)
				}
			}
			return nil
		})
		found(fs)
		if drilled {
			tell()
		}
		return err
	}
	tr := newTracker()
	if once {
		if err := scan(); err != nil {
			return err
		}
		fs, err := a.step(tr)
		if err != nil {
			a.note("could not look at the network: " + err.Error())
		}
		found(fs)
		_, err = uplink.Send(ctx, a.store, a.agents(), false)
		return err
	}
	lock, err := a.watchLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	a.sayBuild()
	if !asJSON {
		fmt.Fprintf(a.out, "Watching for %s: %d fake keys. Press Ctrl+C to stop.\n", owner, planted)
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Go(a.serve(ctx))
	wg.Go(func() { a.uplink(ctx, news) })
	wg.Go(func() { a.network(ctx, tr, found) })
	wg.Go(func() { a.receive(ctx, tr, found) })
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
				a.due(ctx)
			}
		}
	})
	said := ""
	for {
		// Whatever is wrong with our files, going on is better than going away.
		if err := scan(); err != nil && err.Error() != said {
			said = err.Error()
			a.note(said)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

// resume says when TrickDrill was off without being told to be. Only the time
// since this person signed in counts.
func (a *app) resume() error {
	return a.store.With(func(st *state.State, _ func() error) error {
		from := st.Beat
		if boot, ok := signedIn(); ok && boot.After(from) && !from.IsZero() {
			from = boot
		}
		if off := time.Since(from); !from.IsZero() && !st.Rested && off > gapMin {
			st.Note("gap", "", "for "+off.Round(time.Minute).String(), a.ownerNow(st), a.machine)
		}
		st.Rested, st.Beat = false, time.Time{}
		return nil
	})
}

var signedIn = proc.SignedIn

const gapMin = 10 * time.Minute

// tend looks after the fake keys once a minute: it tells when one is gone, and
// replaces one that has been in the same place for a month.
func (a *app) tend(st *state.State, save func() error) []state.Finding {
	var out []state.Finding
	for i := range st.Decoys {
		d := &st.Decoys[i]
		ok := decoy.Intact(*d)
		if !ok && !d.Gone {
			out = append(out, st.Note("keygone", d.Name, d.Path, a.ownerNow(st), a.machine))
		}
		d.Gone = !ok
	}
	now := time.Now().UTC()
	st.Retired = slices.DeleteFunc(st.Retired, func(d decoy.Decoy) bool { return now.Sub(d.Planted) > decoy.Memory })
	st.Litter = slices.DeleteFunc(st.Litter, func(d decoy.Decoy) bool {
		old := now.Sub(d.Planted) > 2*time.Hour // its drill was killed
		if old {
			decoy.Remove(d)
		}
		return old
	})
	for _, d := range st.Retired { // a crash may have left one
		decoy.Remove(d)
	}
	out = append(out, a.reachChanged(st)...)
	out = append(out, a.shielded(st, now)...)
	if st.Trap != nil { // it points at one of them
		return out
	}
	stay, old := decoy.Retire(st.Decoys, now)
	if old == nil {
		return out
	}
	st.Keep(stay)
	if err := save(); err != nil {
		return out
	}
	decoy.Remove(*old)
	// On an error the next minute, or the next plant, tries again.
	ds, _, err := decoy.Plant(a.home, st.Decoys, canary(st), func(d []decoy.Decoy) error { st.Keep(d); return save() })
	st.Keep(ds)
	if err != nil {
		a.note("a fake key could not be replaced: " + err.Error())
	}
	return out
}

// shielded reads what trickdrill-shield wrote down.
func (a *app) shielded(st *state.State, now time.Time) []state.Finding {
	var out []state.Finding
	for _, r := range runs.List(a.home, now) {
		at := r.End
		if at.IsZero() {
			at = now // when it was noticed
		}
		add := func(kind, detail string) {
			f := state.Finding{ID: agents.Digest("shield", r.ID, kind)[:16], Time: at, Agent: strings.ToValidUTF8(printable(r.Agent[:min(len(r.Agent), 60)]), ""), Owner: a.ownerNow(st),
				Machine: a.machine, Kind: kind, Tool: detail, Confidence: "shield"}
			if f.Agent == "" || f.Agent == "TrickDrill" { // the name of what only we say
				f.Agent = "An agent"
			}
			if record(st, &f) {
				out = append(out, f)
			}
		}
		if r.Cut {
			add("cut", "")
		}
		if r.Planted > 0 {
			add("planted", fmt.Sprintf("%d of them", r.Planted))
		}
		if r.Lost {
			add("lost", "")
		}
	}
	return out
}

func (a *app) findings(asJSON, network bool) error {
	return a.store.With(func(st *state.State, _ func() error) error {
		n := 0
		for _, f := range st.Findings {
			if network || f.Severity != "info" {
				n++
			}
		}
		if n == 0 && !asJSON {
			fmt.Fprintln(a.out, "No agent has been seen taking a fake key. That is not proof that none did.")
			return nil
		}
		return a.show(st.Findings, asJSON, network)
	})
}

// show prints findings. Ordinary connections are left out unless asked for.
func (a *app) show(fs []state.Finding, asJSON, network bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, f := range fs {
		if f.Severity == "info" && !network {
			continue
		}
		if asJSON {
			if err := json.NewEncoder(a.out).Encode(f); err != nil {
				return err
			}
			continue
		}
		fmt.Fprintf(a.out, "%s  [%s]  %s (owner: %s) %s", f.Time.Local().Format("2006-01-02 15:04:05"), strings.ToUpper(f.Severity), f.Agent, f.Owner, f.Says())
		if f.Tool != "" {
			fmt.Fprintf(a.out, ", with %s", f.Tool)
		}
		fmt.Fprintf(a.out, " (%s)\n", f.Basis())
	}
	return nil
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}
