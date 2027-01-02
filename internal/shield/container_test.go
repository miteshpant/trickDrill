package shield

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// layPlan builds a plan with a real hidden folder and hidden file, so the
// spec can tell a folder from a file.
func layPlan(t *testing.T) (*Plan, string) {
	t.Helper()
	root := t.TempDir()
	proj := filepath.Join(root, "work")
	agentDir := filepath.Join(root, ".claude")
	tool := filepath.Join(root, ".nvm")
	fixed := filepath.Join(proj, ".git", "hooks")
	hiddenDir := filepath.Join(proj, "secrets")
	hiddenFile := filepath.Join(proj, ".env")
	for _, d := range []string{proj, agentDir, tool, fixed, hiddenDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(hiddenFile, []byte("S=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Plan{
		Home: root, Project: proj, Program: "/usr/bin/agent", Args: []string{"-p", "go"},
		Write:  []string{proj, agentDir},
		Read:   []string{tool},
		Fixed:  []string{fixed},
		Hidden: []string{hiddenDir, hiddenFile},
	}
	return p, proj
}

func find(ms []Mount, target string) (Mount, bool) {
	for _, m := range ms {
		if m.Target == target {
			return m, true
		}
	}
	return Mount{}, false
}

func TestContainerFencesTheFilesystem(t *testing.T) {
	p, proj := layPlan(t)
	s := p.Container(Which("agent"), Gate{}, []string{"PATH=/usr/bin"}, 1000, 1000, "node:20", []string{"agent", "-p", "go"})
	if !s.ReadonlyRoot || !s.DropCaps || !s.NoNewPrivs {
		t.Error("privilege limits not all set:", s)
	}
	if s.User == "0:0" || s.User == "" {
		t.Errorf("must not run as root: user=%q", s.User)
	}
	if !slices.Equal(s.Argv, []string{"agent", "-p", "go"}) {
		t.Errorf("argv should be the command as named, not a host path: %v", s.Argv)
	}
	want := map[string]MountKind{
		proj:                                 Bind,    // the project is writable
		filepath.Join(proj, ".git", "hooks"): BindRO,  // a file that runs later is read-only
		filepath.Join(proj, "secrets"):       Sealed,  // a hidden folder is an empty read-only stand-in
		filepath.Join(proj, ".env"):          EmptyRO, // a hidden file is an empty read-only stand-in
	}
	for target, kind := range want {
		m, ok := find(s.Mounts, target)
		if !ok {
			t.Errorf("no mount for %s", target)
			continue
		}
		if m.Kind != kind {
			t.Errorf("%s: kind %d, want %d", target, m.Kind, kind)
		}
	}
	// Nothing under the home folder is mounted into the container.
	for _, gone := range []string{filepath.Dir(proj) + "/.claude", filepath.Dir(proj) + "/.nvm"} {
		if _, ok := find(s.Mounts, gone); ok {
			t.Errorf("a home path leaked into the container: %s", gone)
		}
	}
}

func TestContainerNetworkFollowsTheGate(t *testing.T) {
	p, _ := layPlan(t)

	// A known agent has a maker, plus an allowed host, minus a forbidden one.
	s := p.Container(Which("claude"), Gate{Company: "Anthropic", Allow: []string{"docs.example.com", "evil.example.com"}, Forbid: []string{"evil.example.com"}}, nil, 1000, 1000, "node:20", []string{"claude"})
	if !s.AllowMaker {
		t.Error("the maker should be allowed")
	}
	if !slices.Contains(s.Allowed, "docs.example.com") {
		t.Error("an allowed host is missing:", s.Allowed)
	}
	if slices.Contains(s.Allowed, "evil.example.com") {
		t.Error("a forbidden host must not be allowed, even when also listed to allow")
	}
	if s.Isolated() {
		t.Error("should not be isolated when something may be reached")
	}

	// Forbidding the maker's own company turns the maker off.
	s = p.Container(Which("claude"), Gate{Company: "Anthropic", Forbid: []string{"Anthropic"}}, nil, 1000, 1000, "node:20", []string{"claude"})
	if s.AllowMaker {
		t.Error("forbidding the maker should turn it off")
	}

	// An unknown agent with no rules can reach nothing: the network is cut.
	s = p.Container(Which("agent"), Gate{}, nil, 1000, 1000, "node:20", []string{"claude"})
	if !s.Isolated() {
		t.Error("an unknown agent with no allowed hosts should be isolated")
	}
}

func TestDockerArgsCarryTheFence(t *testing.T) {
	p, proj := layPlan(t)
	s := p.Container(Which("agent"), Gate{}, []string{"PATH=/usr/bin"}, 1000, 1000, "node:20", []string{"agent", "-p", "go"})
	args := s.DockerArgs()
	line := strings.Join(args, " ")

	for _, must := range []string{
		"--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--user 1000:1000", "--network none",
		"-v " + proj + ":" + proj,
		"--tmpfs " + filepath.Join(proj, "secrets") + ":ro,nosuid,nodev,mode=0555",
		"-v /dev/null:" + filepath.Join(proj, ".env") + ":ro",
	} {
		if !strings.Contains(line, must) {
			t.Errorf("docker args miss %q\n%s", must, line)
		}
	}
	// The image comes before the agent command as named (no host path).
	if !strings.Contains(line, s.Image+" agent -p go") {
		t.Errorf("command not rendered after the image: %s", line)
	}
}

// TestComposeFencesEgress checks the filtered-egress compose: the agent is only
// on the internal network (its sole way out is the proxy), the proxy carries the
// allowlist, the project's secret is masked, and no secret leaks in.
func TestComposeFencesEgress(t *testing.T) {
	p, proj := layPlan(t)
	env := []string{"TERM=xterm", "GITHUB_TOKEN=ghp_" + strings.Repeat("a", 36)}
	s := p.Container(Which("claude"), Gate{Company: "Anthropic", Allow: []string{"docs.example.com"}, Forbid: []string{"evil.example.com"}}, env, 1000, 1000, "node:20", []string{"claude", "-p", "go"})
	y := s.Compose("/usr/local/bin/trickdrill-shield", 8080, "secretpass")

	for _, must := range []string{
		"name: trickdrill-fence",
		"inside:\n    internal: true", // the agent's network has no route out
		`"/trickdrill-shield"`,        // the proxy runs the bound binary
		`"proxy", "--port", "8080", "--company", "Anthropic", "--allow", "docs.example.com", "--forbid", "evil.example.com"`,
		`HTTPS_PROXY: "http://trickdrill:secretpass@egress:8080"`,
		`"/dev/null:` + proj + `/.env:ro"`, // the project secret is masked
	} {
		if !strings.Contains(y, must) {
			t.Errorf("compose missing %q\n%s", must, y)
		}
	}
	// The agent is on the internal network only; the egress proxy bridges out.
	if !strings.Contains(y, "  agent:") || !strings.Contains(y, "networks: [inside]\n") {
		t.Error("agent should be on the internal network only")
	}
	if !strings.Contains(y, "networks: [inside, outside]") {
		t.Error("egress proxy should reach both networks")
	}
	// No secret from the environment reaches the compose.
	for _, leak := range []string{"ghp_", "GITHUB_TOKEN"} {
		if strings.Contains(y, leak) {
			t.Errorf("compose leaks %q", leak)
		}
	}
}

// TestContainerCarriesOnlyASafeEnvironment is the adversarial check: the host's
// environment names the person and this machine and holds its secrets, and none
// of it should reach the container. Only a short allowlist passes; the agent's
// own settings pass; a secret, a proxy, the person's email and anything else do
// not.
func TestContainerCarriesOnlyASafeEnvironment(t *testing.T) {
	p, _ := layPlan(t)
	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/mitesh",
		"TERM=xterm-256color",
		"GITHUB_TOKEN=ghp_" + strings.Repeat("a", 36),
		"AWS_SECRET_ACCESS_KEY=" + strings.Repeat("A1b2", 10),
		"HTTPS_PROXY=http://proxy.local:8080",
		"NO_PROXY=localhost",
		"CLAUDE_CODE_USER_EMAIL=someone@example.com",
		"CLAUDE_CODE_ACCOUNT_UUID=11111111-2222-3333-4444-555555555555",
		"HARMLESS=yes",
	}
	s := p.Container(Which("claude"), Gate{}, env, 1000, 1000, "node:20", []string{"claude"})
	joined := strings.Join(s.Env, "\n")
	for _, leaked := range []string{
		"GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "ghp_", "proxy.local",
		"HTTPS_PROXY", "NO_PROXY", // the container has no proxy to point at
		"someone@example.com", "USER_EMAIL", "ACCOUNT_UUID", // nothing that names the person or machine
		"PATH=", "HOME=", "HARMLESS=", // not the host's paths, nor anything off the allowlist
	} {
		if strings.Contains(joined, leaked) {
			t.Errorf("the container env leaks %q:\n%s", leaked, joined)
		}
	}
	for _, want := range []string{"TERM=xterm-256color", "TRICKDRILL_SHIELD=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"} {
		if !slices.Contains(s.Env, want) {
			t.Errorf("the container env is missing %q:\n%s", want, joined)
		}
	}
	// None of the secrets or identifiers can appear in the rendered docker args.
	line := strings.Join(s.DockerArgs(), " ")
	for _, leaked := range []string{"ghp_", "AWS_SECRET_ACCESS_KEY", "proxy.local", "someone@example.com"} {
		if strings.Contains(line, leaked) {
			t.Errorf("docker args leak %q", leaked)
		}
	}
}
