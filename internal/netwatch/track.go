package netwatch

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/proc"
)

// Who is the agent behind a program.
type Who struct {
	Agent      string
	Confidence string // signed or name: its family tree; mark: its environment; behaviour
	Root       bool   // the agent's own program, not something it started
}

// Event is a connection or port seen for the first time while it is open.
type Event struct {
	Who
	Program string
	Dir     string
	Addr    netip.AddrPort // the other side; for Listen, our own
}

// Tracker remembers which programs belong to which agent, also after the
// program that started them has ended.
type Tracker struct {
	mu   sync.Mutex
	who  map[string]Who // by proc key
	acts map[string]*acts
	open map[string]bool
	last time.Time // of the look at programs that are no known agent
	list func() (map[int]proc.P, error)
	env  func(pids []int) map[int][]string
	sock func([]int) ([]Socket, error)
	sign map[string]string // by proc key
	dns  func() map[netip.Addr]bool
}

// acts is what a program that is no known agent was seen doing.
type acts struct{ hint, model, out, shell bool }

// agent says whether that adds up. An AI agent talks to a model and lets it
// run commands; many ordinary programs do one of the two.
func (a *acts) agent() bool { return a.shell && (a.model || a.hint && a.out) }

// New makes a tracker for this computer.
func New() *Tracker {
	return &Tracker{who: map[string]Who{}, acts: map[string]*acts{}, open: map[string]bool{}, sign: map[string]string{}, list: proc.List, env: proc.Env, sock: Sockets, dns: nameServers()}
}

// Only makes a tracker that sees just these programs' sockets, for tests.
func Only(keep func(pid int) bool) *Tracker {
	t := New()
	t.sock = func(pids []int) ([]Socket, error) {
		return Sockets(slices.DeleteFunc(slices.Clone(pids), func(p int) bool { return !keep(p) }))
	}
	return t
}

// basis says how a program is known to be the agent. A name proves little:
// anyone can use it. On a Mac the maker's signature is checked, once.
func (t *Tracker) basis(p proc.P, f agents.Family) string {
	if f.Signer == "" {
		return "name"
	}
	b, ok := t.sign[p.Key()]
	if !ok {
		b = "name"
		if proc.Signed(p.PID, f.Signer) {
			b = "signed"
		}
		t.sign[p.Key()] = b
	}
	return b
}

func (t *Tracker) programs() (map[int]proc.P, map[int]Who, error) {
	ps, err := t.list()
	if err != nil {
		return nil, nil, err
	}
	marks := t.lookNew(ps)
	now := map[string]Who{}
	byPID := map[int]Who{}
	var find func(p proc.P, depth int) (Who, bool)
	find = func(p proc.P, depth int) (Who, bool) {
		if w, ok := now[p.Key()]; ok {
			return w, w.Agent != ""
		}
		w := Who{}
		if p.PID == os.Getpid() {
			now[p.Key()] = w // TrickDrill itself, whoever started it
			return w, false
		}
		for _, f := range agents.All {
			if f.Is(p.Args) {
				w = Who{f.Name, t.basis(p, f), true}
				break
			}
		}
		if w.Agent == "" {
			// First what we saw before: its parent may be gone, and its
			// number may belong to something else by now.
			if old, ok := t.who[p.Key()]; ok && old.Agent != "" {
				w = old
			} else if up, ok := ps[p.PPID]; ok && depth < 200 {
				if u, ok := find(up, depth+1); ok {
					w = Who{u.Agent, u.Confidence, false}
				}
			}
		}
		if w.Agent == "" {
			if m := marks[p.PID]; m != "" {
				w = Who{m, "mark", false}
			}
		}
		now[p.Key()] = w
		return w, w.Agent != ""
	}
	for pid, p := range ps {
		if w, ok := find(p, 0); ok {
			byPID[pid] = w
		}
	}
	t.who = now
	return ps, byPID, nil
}

// lookNew reads the environment of programs not seen before. Only the names of
// marks and hints are kept.
func (t *Tracker) lookNew(ps map[int]proc.P) map[int]string {
	var fresh []int
	live := map[string]bool{}
	for pid, p := range ps {
		live[p.Key()] = true
		if t.acts[p.Key()] == nil && pid != os.Getpid() {
			fresh = append(fresh, pid)
		}
	}
	for k := range t.acts {
		if !live[k] {
			delete(t.acts, k)
			delete(t.sign, k)
		}
	}
	marks := map[int]string{}
	envs := t.env(fresh)
	for _, pid := range fresh {
		p := ps[pid]
		t.acts[p.Key()] = &acts{hint: agents.Hints(p.Args, envs[pid])}
		if m := agents.Marked(envs[pid]); m != "" {
			marks[pid] = m
		}
	}
	return marks
}

// Ports that programs serving a model on this machine use: Ollama, LM Studio.
var modelPorts = map[uint16]bool{11434: true, 1234: true}

// unlisted finds programs that act like an AI agent but are not known ones.
func (t *Tracker) unlisted(ps map[int]proc.P, who map[int]Who) []Event {
	for _, p := range ps {
		// A child for a moment is enough, so this looks every time.
		if a := t.acts[ps[p.PPID].Key()]; a != nil && agents.Shell(p.Program()) {
			a.shell = true
		}
	}
	if time.Since(t.last) < time.Second {
		return nil
	}
	t.last = time.Now()
	var look []int
	for pid, p := range ps {
		a := t.acts[p.Key()]
		if _, known := who[pid]; !known && a != nil && pid != os.Getpid() && !agents.Host(p.Program()) && (a.shell || a.hint) {
			look = append(look, pid)
		}
	}
	socks, _ := t.sock(look)
	for _, s := range socks {
		if s.Dir != Out {
			continue
		}
		a := t.acts[ps[s.PID].Key()]
		if s.Remote.Addr().IsLoopback() {
			a.model = a.model || modelPorts[s.Remote.Port()]
		} else if s.Remote.Port() != 53 || !t.resolver(s.Remote.Addr()) {
			a.out = true
		}
	}
	var out []Event
	for _, pid := range look {
		p := ps[pid]
		if !t.acts[p.Key()].agent() {
			continue
		}
		script := ""
		if len(p.Args) > 1 && !strings.HasPrefix(p.Args[1], "-") {
			script = p.Args[1]
		}
		w := Who{agents.Possible(p.Program(), script), "behaviour", true}
		t.who[p.Key()], who[pid] = w, w
		out = append(out, Event{Who: w, Program: p.Program(), Dir: Unlisted})
	}
	return out
}

// resolver says whether names are looked up there: at a server that this system
// uses, or one in a private network. Data can leave through the same port, so
// any other address is shown.
func (t *Tracker) resolver(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) || t.dns()[a]
}

// nameServers reads the system's own list, again each minute.
func nameServers() func() map[netip.Addr]bool {
	var at time.Time
	var is map[netip.Addr]bool
	return func() map[netip.Addr]bool {
		if is == nil || time.Since(at) > time.Minute {
			b, _ := os.ReadFile("/etc/resolv.conf")
			at, is = time.Now(), parseResolv(string(b))
		}
		return is
	}
}

func parseResolv(s string) map[netip.Addr]bool {
	is := map[netip.Addr]bool{}
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				is[a.Unmap().WithZone("")] = true
			}
		}
	}
	return is
}

// Step looks once and returns what was not open the last time.
func (t *Tracker) Step() ([]Event, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ps, who, err := t.programs()
	if err != nil {
		return nil, err
	}
	out := t.unlisted(ps, who)
	var pids []int
	for pid := range who {
		pids = append(pids, pid)
	}
	slices.Sort(pids)
	socks, err := t.sock(pids)
	if err != nil {
		return nil, err
	}
	open := map[string]bool{}
	for _, s := range socks {
		p, ok := ps[s.PID]
		if !ok {
			continue
		}
		e := Event{Who: who[s.PID], Program: p.Program(), Dir: s.Dir, Addr: s.Remote}
		if s.Dir == Listen {
			e.Addr = s.Local
		} else if s.Dir == Out && s.Remote.Port() == 53 && t.resolver(s.Remote.Addr()) {
			continue // looking up a name
		} else if s.Remote.Addr().IsLoopback() || s.Local.Addr() == s.Remote.Addr() {
			continue // talking to this same machine
		}
		k := p.Key() + s.Dir + s.Local.String() + s.Remote.String()
		if !t.open[k] {
			out = append(out, e)
		}
		open[k] = true
	}
	t.open = open
	return out, nil
}

// Behind says which agent, if any, holds the client side of a connection to a
// port on this machine.
func (t *Tracker) Behind(client netip.AddrPort) (w Who, program string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ps, who, err := t.programs()
	if err != nil {
		return Who{}, ""
	}
	var pids []int
	for pid := range ps {
		if pid != os.Getpid() {
			pids = append(pids, pid)
		}
	}
	socks, _ := t.sock(pids)
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	for _, s := range socks {
		if s.Dir != Listen && s.Local == client {
			// A child holds a copy of its parent's connection: prefer one
			// that belongs to an agent.
			if g, ok := who[s.PID]; ok && w.Agent == "" {
				w = g
				program = ps[s.PID].Program()
			} else if program == "" {
				program = ps[s.PID].Program()
			}
		}
	}
	return w, program
}
