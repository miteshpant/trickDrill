// Command trickdrill-shield starts an AI agent that can reach only approved
// addresses and see only its project. It is not part of trickdrill, which
// watches and never blocks.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/detect"
	"github.com/miteshpant/trickdrill/internal/runs"
	"github.com/miteshpant/trickdrill/internal/shield"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/traffic"
)

const usage = `TrickDrill Shield starts an AI agent behind a guard: it can reach only the
addresses you allow, and see only its project.

  trickdrill-shield run -- claude     start an agent behind the guard
  trickdrill-shield check             can this computer hold an agent? changes nothing
  trickdrill-shield containerize --image IMG -- claude
                                      print a docker command that runs the agent fenced;
                                      --allow-egress prints a compose file that lets it
                                      reach its maker and allowed hosts through a proxy
  trickdrill-shield rules             what is allowed and hidden

  trickdrill-shield allow NAME...     addresses, like docs.example.com or *.example.com,
                                      or "code": GitHub and where packages come from
  trickdrill-shield forbid NAME...    never reach them, also if allowed
  trickdrill-shield hide PATH...      files or folders the agent must not see
  trickdrill-shield show PATH...      ones outside the project that it may read
  trickdrill-shield forget NAME|PATH...  take rules back

  trickdrill-shield lock FILE         make a file with secrets useless to whoever copies it
  trickdrill-shield unlock FILE       make it readable again, with its key

It holds only an agent you start with it. It asks for no administrator rights.
`

var version = "dev" // set by scripts/release.sh

type rules struct {
	Allow  []string `json:"allow,omitempty"`
	Forbid []string `json:"forbid,omitempty"`
	shield.Lists
}

type app struct {
	home, rules, watcher string
	out                  io.Writer
	err                  io.Writer
}

func main() {
	shield.Inside()
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "trickdrill-shield:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return 1, err
	}
	a := &app{home: home, rules: filepath.Join(home, ".config", "trickdrill-shield", "rules.json"), watcher: filepath.Join(home, ".local", "state", "trickdrill"), out: os.Stdout, err: os.Stderr}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(a.out, usage)
		return 0, nil
	}
	rest := args[1:]
	switch args[0] {
	case "run":
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		return a.run(rest)
	case "version":
		fmt.Fprintln(a.out, "trickdrill-shield", version)
		return 0, nil
	case "check":
		return 0, a.check()
	case "containerize":
		return a.containerize(rest)
	case "proxy":
		return a.proxy(rest)
	case "rules":
		return 0, a.show()
	case "lock", "unlock":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return 1, fmt.Errorf("say one file, like: trickdrill-shield %s .env", args[0])
		}
		return 0, a.lockCommand(args[0], rest[0])
	case "allow", "forbid", "hide", "show", "forget":
		if len(rest) == 0 {
			return 1, fmt.Errorf("say at least one, like: trickdrill-shield %s %s", args[0], map[string]string{"allow": "docs.example.com", "forbid": "example.com", "hide": "FOLDER", "show": "FOLDER", "forget": "docs.example.com"}[args[0]])
		}
		return 0, a.change(args[0], rest)
	}
	return 1, fmt.Errorf("there is no command %q; see: trickdrill-shield help", args[0])
}

// load refuses rules it does not fully understand: a rule that is skipped
// could be one that forbids.
func (a *app) load() (rules, error) {
	var r rules
	b, err := os.ReadFile(a.rules)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, fmt.Errorf("%s cannot be understood: %w", a.rules, err)
	}
	for _, l := range [][]string{r.Allow, r.Forbid} {
		for _, n := range l {
			if t, err := shield.Tidy(n); err != nil || t != n {
				return r, fmt.Errorf("%s: %q is not a name", a.rules, n)
			}
		}
	}
	for _, l := range [][]string{r.Hide, r.Show} {
		for _, p := range l {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p {
				return r, fmt.Errorf("%s: %q is not a full path", a.rules, p)
			}
		}
	}
	return r, nil
}

func (a *app) save(r rules) error {
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.MkdirAll(filepath.Dir(a.rules), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(a.rules), "rules-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), a.rules)
}

// change applies one verb to one or more names or paths at once. Every
// argument is resolved and applied in memory first; if any is bad, nothing is
// saved, so a mistake in the third folder does not leave the first two set.
func (a *app) change(verb string, whats []string) error {
	if os.Getenv("TRICKDRILL_SHIELD") != "" {
		return errors.New("rules cannot be changed from behind the guard")
	}
	r, err := a.load()
	if err != nil {
		return err
	}
	for _, raw := range whats {
		what, err := a.resolve(verb, raw)
		if err != nil {
			return err
		}
		drop := func(l *[]string) bool {
			n := len(*l)
			*l = slices.DeleteFunc(*l, func(x string) bool { return x == what })
			return len(*l) < n
		}
		had := false
		for _, l := range []*[]string{&r.Allow, &r.Forbid, &r.Hide, &r.Show} {
			had = drop(l) || had
		}
		switch verb {
		case "allow":
			r.Allow = append(r.Allow, what)
		case "forbid":
			r.Forbid = append(r.Forbid, what)
		case "hide":
			r.Hide = append(r.Hide, what)
		case "show":
			r.Show = append(r.Show, what)
		case "forget":
			if !had {
				return fmt.Errorf("there is no rule for %s", what)
			}
		}
	}
	if err := a.save(r); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "Saved. It counts for agents you start from now on.")
	return a.show()
}

// resolve turns one argument into the exact string a rule stores: an absolute,
// symlink-resolved path for a path rule, or a tidied address otherwise.
func (a *app) resolve(verb, what string) (string, error) {
	path := verb == "hide" || verb == "show" || verb == "forget" && strings.ContainsAny(what, `/\~`)
	if !path {
		return shield.Tidy(what)
	}
	if what == "~" || strings.HasPrefix(what, "~/") {
		what = a.home + what[1:]
	}
	var err error
	if what, err = filepath.Abs(what); err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(what); err == nil {
		what = real
	} else if verb != "forget" {
		return "", err
	}
	if home, _ := filepath.EvalSymlinks(a.home); verb == "show" && (home == what || strings.HasPrefix(home, strings.TrimSuffix(what, "/")+"/")) {
		return "", errors.New("that would show your whole home folder")
	}
	return what, nil
}

func (a *app) show() error {
	r, err := a.load()
	if err != nil {
		return err
	}
	pol, err := readPolicy("/", policyFile(), 0)
	if err != nil {
		return err
	}
	if pol != nil {
		fmt.Fprintf(a.out, "Your company's policy is in %s, and wins over your own rules.\n", policyFile())
		if !pol.PeopleMayAdd {
			fmt.Fprintln(a.out, "It does not let you allow or show more.")
		}
		if len(pol.Agents) > 0 {
			fmt.Fprintf(a.out, "It lets these run: %s\n", strings.Join(pol.Agents, ", "))
		}
	}
	r = pol.apply(a.home, r)
	say := func(head string, l []string) {
		if len(l) > 0 {
			fmt.Fprintf(a.out, "%s: %s\n", head, strings.Join(l, ", "))
		}
	}
	fmt.Fprintln(a.out, "Always reached: the agent's own maker. Nothing else, unless it is allowed here.")
	say("Allowed too", r.Allow)
	say("Never", r.Forbid)
	fmt.Fprintln(a.out, "Seen: the project, the agent's own folder, and programs. The rest of your home folder is not there.")
	fmt.Fprintln(a.out, "Hidden in the project: files that usually hold secrets, like .env and .npmrc.")
	say("Hidden too", r.Hide)
	say("Shown too", r.Show)
	return nil
}

func (a *app) check() error {
	if err := shield.Possible(); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "trickdrill-shield-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	p, _, err := shield.NewPlan(a.home, dir, "/bin/sh", shield.Agent{}, shield.Lists{})
	if err != nil {
		return err
	}
	p.Args = []string{"-c", "exit 7"}
	res, err := shield.Run(*p, shield.Agent{}, shield.Gate{}, direct, os.Environ(), nil)
	if err == nil && res.Code != 7 {
		err = fmt.Errorf("a program behind the guard ended with %d", res.Code)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, "This computer can hold an agent. Start one in a project: trickdrill-shield run -- claude")
	return nil
}

// containerize prints a docker command that runs the agent fenced the way the
// shield fences it: the project and the agent's own folders bound in, the root
// read-only, the hidden paths masked, privileges dropped, and the network cut.
// It launches nothing and needs no sandbox here, so it also works as a way to
// see the policy. The image must already carry the agent and its runtime.
func (a *app) containerize(args []string) (int, error) {
	fl := flag.NewFlagSet("containerize", flag.ContinueOnError)
	fl.SetOutput(a.err)
	image := fl.String("image", "", "the base image to run the agent in; it must carry the agent and its runtime")
	egress := fl.Bool("allow-egress", false, "let the agent reach its maker and allowed hosts through a proxy sidecar, instead of cutting the network")
	if err := fl.Parse(args); err != nil {
		return 1, err
	}
	rest := fl.Args()
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return 1, errors.New("say what to start, like: trickdrill-shield containerize --image node:20 -- claude")
	}
	if *image == "" {
		return 1, errors.New("say which image with --image, like --image node:20")
	}
	path, err := exec.LookPath(rest[0])
	if err != nil {
		return 127, fmt.Errorf("%s is not installed, or not in the PATH", rest[0])
	}
	if path, err = filepath.Abs(path); err != nil {
		return 1, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return 1, err
	}
	who := shield.Which(path)
	r, err := a.load()
	if err != nil {
		return 1, err
	}
	pol, err := readPolicy("/", policyFile(), 0)
	if err != nil {
		return 1, err
	}
	if !pol.lets(who.Name) {
		return 1, fmt.Errorf("your company does not let %s run; it lets: %s", who.Name, strings.Join(pol.Agents, ", "))
	}
	r = pol.apply(a.home, r)
	p, notes, err := shield.NewPlan(a.home, dir, path, who, r.Lists)
	if err != nil {
		return 1, err
	}
	p.Args = rest[1:]
	for _, n := range notes {
		fmt.Fprintln(a.err, "Shield: note:", shield.Show(n))
	}
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 1000, 1000
		fmt.Fprintln(a.err, "Shield: running as root here; the container will run as 1000:1000. The project must be writable by that user.")
	}
	g := shield.Gate{Company: who.Company, Allow: r.Allow, Forbid: r.Forbid}
	spec := p.Container(who, g, os.Environ(), uid, gid, *image, rest)
	fmt.Fprintf(a.err, "Shield: %s sees %s and little else, with the root read-only.\n", who.Name, p.Project)

	if *egress {
		// Filtered egress: an opt-in. The agent runs on an internal network and
		// can reach nothing but the proxy sidecar, which allows the maker and the
		// allowed hosts. Weaker than no network at all, but the agent can work.
		if spec.Isolated() {
			fmt.Fprintln(a.err, "Shield: note: nothing is allowed out, so --allow-egress still lets the agent reach only its maker. `allow NAME` opens more.")
		}
		self, err := os.Executable()
		if err != nil {
			return 1, err
		}
		b := make([]byte, 16)
		rand.Read(b)
		yaml := spec.Compose(self, 8080, hex.EncodeToString(b))
		fmt.Fprintln(a.err, "Shield: this is a docker compose file. Save it and run: docker compose -f fence.yml run --rm agent")
		fmt.Fprintln(a.err, "Shield: the agent has no route out but the proxy; it reaches the maker and what you allow, nothing else.")
		fmt.Fprint(a.out, yaml)
		return 0, nil
	}

	if !spec.Isolated() {
		var names []string
		if spec.AllowMaker {
			names = append(names, who.Company)
		}
		names = append(names, spec.Allowed...)
		fmt.Fprintf(a.err, "Shield: the network is cut (--network none); %s is reachable only with --allow-egress, which routes it through a proxy.\n", strings.Join(names, ", "))
	}
	fmt.Fprintln(a.out, "docker "+shellJoin(spec.DockerArgs()))
	return 0, nil
}

// proxy runs the egress proxy that a filtered-egress container uses: it reaches
// the maker and the allowed hosts and refuses the rest. It is plumbing for the
// `containerize --allow-egress` sidecar, not something to run by hand; it binds
// all interfaces so the agent container can reach it across the internal
// network, and takes its password from the environment so it is not on the
// command line.
func (a *app) proxy(args []string) (int, error) {
	fl := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fl.SetOutput(a.err)
	port := fl.Int("port", 0, "the port to listen on for the fenced container")
	company := fl.String("company", "", "the agent's maker, always reachable")
	allow := fl.String("allow", "", "hosts to allow, comma-separated")
	forbid := fl.String("forbid", "", "hosts to forbid, comma-separated")
	if err := fl.Parse(args); err != nil {
		return 1, err
	}
	if *port <= 0 || *port > 65535 {
		return 1, errors.New("say a port with --port")
	}
	pass := os.Getenv("TRICKDRILL_SHIELD_PROXY_PASS")
	if pass == "" {
		return 1, errors.New("set TRICKDRILL_SHIELD_PROXY_PASS to the proxy password")
	}
	g := shield.Gate{Company: *company, Allow: commaList(*allow), Forbid: commaList(*forbid)}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		return 1, err
	}
	through := func(u *url.URL) (*url.URL, error) { return http.ProxyFromEnvironment(&http.Request{URL: u}) }
	m := traffic.OnAs(ln, through, g, pass)
	defer m.Close()
	fmt.Fprintf(a.err, "Shield: egress proxy on :%d; the maker and allowed hosts pass, the rest is refused.\n", *port)
	held := make(chan os.Signal, 1)
	signal.Notify(held, syscall.SIGINT, syscall.SIGTERM)
	<-held
	return 0, nil
}

// commaList splits a comma-separated flag into names, dropping blanks.
func commaList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// shellJoin renders args as a command line, single-quoting any that are not a
// plain word so the printed line can be pasted into a shell unchanged.
func shellJoin(args []string) string {
	safe := func(s string) bool {
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_./:=@,", c)) {
				return false
			}
		}
		return s != ""
	}
	out := make([]string, len(args))
	for i, s := range args {
		if safe(s) {
			out[i] = s
		} else {
			out[i] = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}

func direct(*url.URL) (*url.URL, error) { return nil, nil }

func (a *app) run(args []string) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("say what to start, like: trickdrill-shield run -- claude")
	}
	if os.Getenv("TRICKDRILL_SHIELD") != "" {
		return 1, errors.New("this already runs behind the guard")
	}
	if err := shield.Possible(); err != nil {
		return 1, err
	}
	r, err := a.load()
	if err != nil {
		return 1, err
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return 127, fmt.Errorf("%s is not installed, or not in the PATH", args[0])
	}
	if path, err = filepath.Abs(path); err != nil {
		return 1, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return 1, err
	}
	who := shield.Which(path)
	pol, err := readPolicy("/", policyFile(), 0)
	if err != nil {
		return 1, err
	}
	if !pol.lets(who.Name) {
		return 1, fmt.Errorf("your company does not let %s run; it lets: %s", who.Name, strings.Join(pol.Agents, ", "))
	}
	if r = pol.apply(a.home, r); pol != nil {
		fmt.Fprintln(a.err, "Shield: your company's policy counts:", policyFile())
	}
	lists := r.Lists
	lists.Hide = append(slices.Clone(lists.Hide), a.watcher, runs.Dir(a.home), filepath.Dir(a.rules))
	// Until its end is written down, nothing ends us: not a closed terminal, and
	// not one who presses Ctrl-C twice.
	held := make(chan os.Signal, 1)
	signal.Notify(held, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGPIPE)
	// Written before the plan is made, so that its folder is there to be hidden.
	log, err := runs.Begin(a.home, who.Name, version, pol != nil, time.Now())
	if err != nil {
		fmt.Fprintln(a.err, "Shield: note: this run cannot be written down:", err)
	}
	p, notes, err := shield.NewPlan(a.home, dir, path, who, lists)
	if err != nil {
		log.Drop()
		return 1, err
	}
	p.Args = args[1:]
	fmt.Fprintf(a.err, "Shield: %s can see %s and little else.\n", who.Name, p.Project)
	reach := "nothing"
	if who.Company != "" {
		reach = who.Company
	}
	if len(r.Allow) > 0 {
		reach = strings.TrimPrefix(reach+", "+strings.Join(r.Allow, ", "), "nothing, ")
	}
	fmt.Fprintf(a.err, "Shield: it can reach: %s.\n", reach)
	if len(p.Hidden) > 0 {
		fmt.Fprintf(a.err, "Shield: hidden from it:\n    %s\n", short(p.Project, p.Hidden))
	}
	for _, n := range notes {
		fmt.Fprintln(a.err, "Shield: note:", shield.Show(n))
	}
	before := p.Later(who)
	began := time.Now()
	g := shield.Gate{Company: who.Company, Allow: r.Allow, Forbid: r.Forbid}
	res, err := shield.Run(*p, who, g,
		func(u *url.URL) (*url.URL, error) { return http.ProxyFromEnvironment(&http.Request{URL: u}) }, os.Environ(), a.tripwire(who, p, began))
	if err != nil && len(res.Lines) == 0 {
		log.Drop()
		return max(res.Code, 1), err
	}
	blocked := 0
	for _, l := range res.Lines {
		blocked += l.Blocked
	}
	unwritten := log.End(time.Now(), blocked, 0, res.Cut != "")
	if planted := a.report(who, p, g, res, before, time.Since(began)); planted > 0 {
		unwritten = log.End(time.Now(), blocked, planted, res.Cut != "")
	}
	if unwritten != nil {
		fmt.Fprintln(a.err, "Shield: note: this run cannot be written down:", unwritten)
	}
	return res.Code, err
}

// tripwire looks whether the agent took one of the watcher's fake keys. It
// reads the agent's own log: a help against a tricked agent, not a wall.
func (a *app) tripwire(who shield.Agent, p *shield.Plan, began time.Time) func() string {
	st := state.Store{Dir: a.watcher}.Look()
	if !who.Log || st == nil || len(st.Known()) == 0 {
		return nil
	}
	m := detect.New(p.Home, st.Known())
	return func() string {
		for _, r := range agents.Replay(p.Home, p.Project, began, m) {
			if r.Worst != "" && r.Worst != detect.Touched {
				return "it took a fake key (" + r.Worst + ")"
			}
		}
		return ""
	}
}

func short(dir string, l []string) string {
	var out []string
	for i, f := range l {
		if i == 30 {
			out = append(out, fmt.Sprintf("and %d more", len(l)-30))
			break
		}
		if r, err := filepath.Rel(dir, f); err == nil && !strings.HasPrefix(r, "..") {
			f = r
		}
		out = append(out, shield.Show(f))
	}
	return strings.Join(out, "\n    ")
}

func (a *app) report(who shield.Agent, p *shield.Plan, g shield.Gate, res shield.Result, before map[string]string, took time.Duration) (planted int) {
	fmt.Fprintf(a.err, "\nShield: %s ran for %s.\n", who.Name, took.Round(time.Second))
	if res.Cut != "" {
		fmt.Fprintf(a.err, "ENDED EARLY: %s. Look at it with: trickdrill findings\n", res.Cut)
	}
	t := tabwriter.NewWriter(a.err, 0, 0, 2, ' ', 0)
	var blocked []traffic.Line
	head := false
	for _, l := range res.Lines {
		if l.Blocked > 0 {
			blocked = append(blocked, l)
		}
		if l.Blocked == l.Times {
			continue
		}
		if !head {
			head = true
			fmt.Fprintln(t, "REACHED\tSENT\tRECEIVED")
		}
		note := ""
		if l.Failed > 0 {
			note = fmt.Sprintf("\t%d not reached", l.Failed)
		}
		fmt.Fprintf(t, "%s\t%d B\t%d B%s\n", agents.Plain(l.Host, 120), l.Sent, l.Got, note)
	}
	t.Flush()
	for _, l := range res.Lines {
		if l.Host == "mcp-proxy.anthropic.com" && l.Blocked < l.Times {
			fmt.Fprintln(a.err, "Note: it reached connectors of your Claude account, such as mail or files. Those work at Anthropic, where the shield cannot hold them.\n  To keep an agent from them: trickdrill-shield forbid mcp-proxy.anthropic.com")
		}
	}
	for i, l := range blocked {
		if i == 0 {
			fmt.Fprintln(a.err, "Blocked:")
		}
		if i == 20 {
			fmt.Fprintf(a.err, "  and %d more\n", len(blocked)-20)
			break
		}
		company, kind := traffic.Who(l.Host)
		if company != "" {
			kind = company + ": " + kind
		}
		if name, _, err := net.SplitHostPort(l.Host); g.Allowed(l.Host) || err == nil && g.Allowed(name) {
			kind = "allowed, but this was not encrypted, on another port, or named another address"
		}
		fmt.Fprintf(a.err, "  %s, %d times (%s)\n", agents.Plain(l.Host, 120), l.Blocked, kind)
	}
	if len(blocked) > 0 {
		fmt.Fprintln(a.err, "If it needs one: trickdrill-shield allow NAME. Not sure? Leave it blocked.")
	}
	if len(res.Removed) > 0 {
		fmt.Fprintf(a.err, "Kept from it, because they look like secrets: %s\n", shield.Show(strings.Join(res.Removed, ", ")))
	}
	var changed []string
	after := p.Later(who)
	for f, x := range after {
		if before[f] != x {
			changed = append(changed, f)
		}
	}
	for f := range before {
		if _, ok := after[f]; !ok {
			changed = append(changed, f+" (gone)")
		}
	}
	sort.Strings(changed)
	if len(changed) > 0 {
		fmt.Fprintf(a.err, "LOOK AT THESE before you use git, an editor or the agent here. They changed, and can start programs outside the guard:\n    %s\n", short(p.Project, changed))
	}
	return len(changed)
}
