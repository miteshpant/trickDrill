package shield

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// ContainerSpec expresses the shield's policy for a container runtime: what the
// agent may change, what is masked, what it may reach, and the privilege limits.
// It is enough to render a container invocation. It launches nothing and proves
// nothing on its own: a runtime has to apply it, and only an in-container test
// shows it holds. See docs/shield-containers.md.
//
// The model is to bind the host's project and the agent's own folders onto an
// image the caller supplies, make the root read-only, mask the hidden paths,
// drop privileges, and keep the network off. The home folder is simply not
// mounted, so — as on the host — the rest of it is not there.
type ContainerSpec struct {
	Image        string   // the base image; it must carry the agent and its runtime
	WorkDir      string   // the project, at the same path inside the container
	Argv         []string // the agent and its arguments
	Env          []string // the person's environment, with secrets removed
	Mounts       []Mount
	Allowed      []string // hosts the agent should be able to reach (needs a proxy; see Isolated)
	Forbid       []string // never reached, even if allowed
	Company      string   // the agent's maker, always reachable through the proxy
	AllowMaker   bool     // the agent's own maker should be reachable (needs a proxy)
	User         string   // uid:gid to run as; never 0:0
	ReadonlyRoot bool
	DropCaps     bool
	NoNewPrivs   bool
}

// MountKind is how one path is given to the container.
type MountKind int

const (
	Bind    MountKind = iota // a read-write host path: the project, the agent's folders
	BindRO                   // a read-only host path: tools, the program, files that run later
	Sealed                   // an empty, read-only folder in place of a hidden folder
	EmptyRO                  // an empty, read-only file in place of a hidden file
)

// A Mount is one path rule for the container.
type Mount struct {
	Kind   MountKind
	Source string // host path, for Bind and BindRO; empty otherwise
	Target string // where it appears in the container
}

// Container turns a plan and its gate into a ContainerSpec. uid and gid are the
// user the agent runs as inside the container; pass the caller's own, never 0.
// The spec's network is off (Isolated) unless AllowMaker or Allowed is set, and
// enforcing those needs the shield's proxy, which the plain runtime args do not
// carry — so Isolated means provably no egress, and the rest is an open item.
// command is the agent and its arguments as the person named them (for example
// {"claude", "-p", "go"}); the image resolves the program on its own PATH, so a
// host path is not used here.
func (p *Plan) Container(who Agent, g Gate, env []string, uid, gid int, image string, command []string) ContainerSpec {
	s := ContainerSpec{
		Image:        image,
		WorkDir:      p.Project,
		Argv:         slices.Clone(command),
		Env:          containerEnv(who, env),
		User:         fmt.Sprintf("%d:%d", uid, gid),
		ReadonlyRoot: true,
		DropCaps:     true,
		NoNewPrivs:   true,
	}
	// Only the project comes in, and only it is writable. The home folder is not
	// mounted at all, so — as on the host — the rest of it is not there, and none
	// of the host's own toolchains or config leak in; the image brings its own.
	s.Mounts = append(s.Mounts, Mount{Bind, p.Project, p.Project})
	// Files inside the project that run later stay, but read-only.
	for _, f := range p.Fixed {
		if inside(f, p.Project) {
			s.Mounts = append(s.Mounts, Mount{BindRO, f, f})
		}
	}
	// Hidden paths inside the project become empty, read-only stand-ins.
	for _, h := range p.Hidden {
		if !inside(h, p.Project) {
			continue
		}
		kind := Sealed
		if fi, err := os.Lstat(h); err == nil && !fi.IsDir() {
			kind = EmptyRO
		}
		s.Mounts = append(s.Mounts, Mount{kind, "", h})
	}
	// Network: the maker, then the allowed names, with nothing that is forbidden.
	s.Company = who.Company
	s.AllowMaker = who.Company != ""
	for _, a := range g.Allow {
		if !slices.Contains(g.Forbid, a) && !slices.Contains(s.Allowed, a) {
			s.Allowed = append(s.Allowed, a)
		}
	}
	if slices.Contains(g.Forbid, who.Company) {
		s.AllowMaker = false
	}
	s.Forbid = slices.Clone(g.Forbid)
	return s
}

// Isolated says the container needs no egress at all, so the runtime can cut the
// network outright. When it is false, something the agent may reach remains, and
// a plain runtime cannot allowlist it — that needs the shield's proxy.
func (s ContainerSpec) Isolated() bool { return !s.AllowMaker && len(s.Allowed) == 0 }

// DockerArgs renders the spec as the arguments to `docker run`. The network is
// cut with --network none; when the spec is not Isolated, the caller is warned
// that the agent's allowed hosts cannot be reached without a proxy.
func (s ContainerSpec) DockerArgs() []string {
	a := []string{"run", "--rm", "-i",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", s.User,
		"--network", "none",
		"--workdir", s.WorkDir,
		// a small writable scratch, like the host shield's temp
		"--tmpfs", "/tmp:rw,nosuid,nodev",
	}
	for _, m := range s.Mounts {
		switch m.Kind {
		case Bind:
			a = append(a, "-v", m.Source+":"+m.Target)
		case BindRO:
			a = append(a, "-v", m.Source+":"+m.Target+":ro")
		case Sealed:
			a = append(a, "--tmpfs", m.Target+":ro,nosuid,nodev,mode=0555")
		case EmptyRO:
			// /dev/null, read-only, shows the agent an empty file
			a = append(a, "-v", "/dev/null:"+m.Target+":ro")
		}
	}
	for _, e := range s.Env {
		a = append(a, "-e", e)
	}
	a = append(a, s.Image)
	return append(a, s.Argv...)
}

// Compose renders a docker compose file for filtered egress. The agent runs on
// an internal network with no route out, so its only way to reach anything is
// the proxy sidecar, which allows the maker and the allowed hosts and nothing
// else. The filesystem fence is the same as DockerArgs. shieldBin is the host
// path to trickdrill-shield, bound into the proxy to run there; a static build
// runs on any image. pass is the proxy password, shared with the agent.
func (s ContainerSpec) Compose(shieldBin string, port int, pass string) string {
	q := func(v string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"` }
	list := func(ss []string) string {
		parts := make([]string, len(ss))
		for i, v := range ss {
			parts[i] = q(v)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	limits := func() {
		p("    read_only: true\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n    user: %s\n", q(s.User))
	}
	pargs := []string{"proxy", "--port", strconv.Itoa(port)}
	if s.Company != "" {
		pargs = append(pargs, "--company", s.Company)
	}
	if len(s.Allowed) > 0 {
		pargs = append(pargs, "--allow", strings.Join(s.Allowed, ","))
	}
	if len(s.Forbid) > 0 {
		pargs = append(pargs, "--forbid", strings.Join(s.Forbid, ","))
	}
	url := fmt.Sprintf("http://trickdrill:%s@egress:%d", pass, port)

	p("name: trickdrill-fence\n")
	p("services:\n")
	p("  egress: # the only way out; allows the maker and your allowed hosts, nothing else\n")
	p("    image: %s\n", q(s.Image))
	p("    entrypoint: [%s]\n", q("/trickdrill-shield"))
	p("    command: %s\n", list(pargs))
	p("    environment:\n      TRICKDRILL_SHIELD_PROXY_PASS: %s\n", q(pass))
	p("    volumes:\n      - %s\n", q(shieldBin+":/trickdrill-shield:ro"))
	p("    networks: [inside, outside]\n")
	limits()
	p("  agent: # only on the internal network, so the proxy is its sole route out\n")
	p("    image: %s\n", q(s.Image))
	p("    working_dir: %s\n", q(s.WorkDir))
	p("    command: %s\n", list(s.Argv))
	p("    depends_on: [egress]\n")
	p("    networks: [inside]\n")
	p("    environment:\n")
	p("      HTTP_PROXY: %s\n", q(url))
	p("      HTTPS_PROXY: %s\n", q(url))
	p("      NO_PROXY: %s\n", q("localhost,127.0.0.1"))
	for _, e := range s.Env {
		k, v, _ := strings.Cut(e, "=")
		p("      %s: %s\n", k, q(v))
	}
	p("    volumes:\n      - %s\n", q(s.WorkDir+":"+s.WorkDir))
	for _, m := range s.Mounts {
		switch m.Kind {
		case BindRO:
			p("      - %s\n", q(m.Source+":"+m.Target+":ro"))
		case EmptyRO:
			p("      - %s\n", q("/dev/null:"+m.Target+":ro"))
		}
	}
	p("    tmpfs:\n      - %s\n", q("/tmp:rw,nosuid,nodev"))
	for _, m := range s.Mounts {
		if m.Kind == Sealed {
			p("      - %s\n", q(m.Target+":ro,nosuid,nodev,mode=0555"))
		}
	}
	limits()
	p("networks:\n  inside:\n    internal: true\n  outside: {}\n")
	return b.String()
}

// containerEnv builds a small, safe environment for the container rather than
// carrying the host's in. The host's environment names the person, their
// account and this machine, and points at paths and a proxy the container does
// not have; passing it would leak all of that and break little-to-nothing by
// being left out. Only a short allowlist of display settings passes, none of it
// a secret, plus the agent's own non-sensitive settings. The agent's sign-in is
// deliberately not here: a secret on a command line is visible to every process,
// so the person supplies it to the image themselves.
func containerEnv(who Agent, env []string) []string {
	keep := map[string]bool{"TERM": true, "COLORTERM": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true}
	var out []string
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		if keep[k] && !secret(v) {
			out = append(out, e)
		}
	}
	for k, v := range who.Set {
		out = append(out, k+"="+v)
	}
	out = append(out, "TRICKDRILL_SHIELD=1")
	slices.Sort(out)
	return out
}
