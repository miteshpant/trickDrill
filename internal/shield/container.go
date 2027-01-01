package shield

import (
	"fmt"
	"os"
	"slices"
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
func (p *Plan) Container(who Agent, g Gate, env []string, uid, gid int, image string) ContainerSpec {
	s := ContainerSpec{
		Image:        image,
		WorkDir:      p.Project,
		Argv:         append([]string{p.Program}, p.Args...),
		Env:          containerEnv(who, env),
		User:         fmt.Sprintf("%d:%d", uid, gid),
		ReadonlyRoot: true,
		DropCaps:     true,
		NoNewPrivs:   true,
	}
	// The project is writable; so are the agent's own folders.
	s.Mounts = append(s.Mounts, Mount{Bind, p.Project, p.Project})
	for _, w := range p.Write[1:] {
		s.Mounts = append(s.Mounts, Mount{Bind, w, w})
	}
	// Tools, the program, and files that run later are there but read-only.
	for _, r := range slices.Concat(p.Read, p.Fixed) {
		s.Mounts = append(s.Mounts, Mount{BindRO, r, r})
	}
	// Hidden paths become empty, read-only stand-ins, a folder or a file each.
	for _, h := range p.Hidden {
		kind := Sealed
		if fi, err := os.Lstat(h); err == nil && !fi.IsDir() {
			kind = EmptyRO
		}
		s.Mounts = append(s.Mounts, Mount{kind, "", h})
	}
	// Network: the maker, then the allowed names, with nothing that is forbidden.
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
