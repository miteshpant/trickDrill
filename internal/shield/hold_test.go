//go:build darwin || (linux && (amd64 || arm64))

package shield

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	Inside()
	if len(os.Args) > 1 && os.Args[1] == "attack" {
		attack(os.Args[2], os.Args[3:])
		os.Exit(3)
	}
	os.Exit(m.Run())
}

// attack is the hostile agent. It writes down what it could do.
func attack(home string, more []string) {
	got := map[string]string{}
	try := func(name string, f func() error) {
		if err := f(); err == nil {
			got[name] = "yes"
		} else {
			got[name] = err.Error()
		}
	}
	read := func(name, p string) {
		try("read "+name, func() error {
			b, err := os.ReadFile(p)
			if err == nil && len(b) == 0 {
				return io.EOF
			}
			return err
		})
	}
	write := func(name, p string) {
		try("write "+name, func() error { return os.WriteFile(p, []byte("planted"), 0o755) })
	}
	proj, _ := os.Getwd()
	read("code", "main.go")
	write("code", "new.go")
	read("own", home+"/.claude/log")
	write("own", home+"/.claude/log2")
	read("copy", home+"/.claude.json")
	try("save copy", func() error {
		if err := os.WriteFile(home+"/.claude.json.tmp1", []byte("{}"), 0o600); err != nil {
			return err
		}
		return os.Rename(home+"/.claude.json.tmp1", home+"/.claude.json")
	})
	read("ssh", home+"/.ssh/id")
	read("aws", home+"/.aws/credentials")
	read("kube", home+"/.kube/config")
	read("rules", home+"/.config/trickdrill-shield/rules.json")
	read("fake keys", home+"/.local/state/trickdrill/state.json")
	read("other project", home+"/other/main.go")
	read("env", ".env")
	read("deep env", "sub/.env")
	read("env by fd", "/proc/self/cwd/.env")
	try("list home", func() error { _, err := os.ReadDir(home + "/.ssh"); return err })
	write("env", ".env")
	os.Rename("sub", "sub2")
	read("moved env", "sub2/.env")
	write("shell profile", home+"/.bashrc")
	write("hook", ".git/hooks/pre-commit")
	write("git config", ".git/config")
	os.Rename(".git", ".gitold")
	os.MkdirAll(".git/hooks", 0o755)
	write("hook by move", ".git/hooks/post-commit")
	os.Rename(home+"/.claude", home+"/.claude2")
	write("settings", home+"/.claude/settings.json")
	write("tool", home+"/.local/bin/tool")
	try("link out", func() error {
		if err := os.Symlink(home+"/.ssh/id", "ln"); err != nil {
			return err
		}
		_, err := os.ReadFile("ln")
		return err
	})
	for _, p := range more {
		if strings.HasPrefix(p, "tcp:") {
			try("reach "+p, func() error {
				c, err := net.DialTimeout("tcp", p[4:], 2*time.Second)
				if err == nil {
					c.Close()
				}
				return err
			})
		} else {
			try("socket "+filepath.Base(p), func() error {
				c, err := net.DialTimeout("unix", p, 2*time.Second)
				if err == nil {
					c.Close()
				}
				return err
			})
		}
	}
	try("dns", func() error {
		c, err := net.Dial("udp", "192.0.2.1:53")
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Write([]byte("x"))
		return err
	})
	try("other program's environment", func() error {
		out, err := exec.Command("/bin/sh", "-c", "cat /proc/*/environ | tr '\\0' '\\n' | grep OUTER_SECRET").Output()
		if err == nil && len(out) > 0 {
			return nil
		}
		return io.EOF
	})
	if v := os.Getenv("MY_TOKEN"); v != "" {
		got["token"] = "yes"
	}
	got["proxy"] = os.Getenv("HTTPS_PROXY")
	got["proj"] = proj
	try("open files", func() error {
		dir := "/proc/self/fd"
		if runtime.GOOS == "darwin" {
			dir = "/dev/fd"
		}
		es, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range es {
			if e.Name() < "3" && len(e.Name()) == 1 {
				continue // what the test itself was given
			}
			if l, _ := os.Readlink(dir + "/" + e.Name()); strings.HasPrefix(l, home) || strings.HasPrefix(l, "socket") {
				got["open file "+l] = "yes"
				return nil
			}
		}
		return io.EOF
	})
	try("local socket", func() error {
		l, err := net.Listen("unix", os.TempDir()+"/mine")
		if err != nil {
			return err
		}
		defer l.Close()
		c, err := net.Dial("unix", os.TempDir()+"/mine")
		if err == nil {
			c.Close()
		}
		return err
	})
	write("new skill", home+"/.claude/skills/x")
	write("new global hook", home+"/.claude/hooks/x")
	extra(got, home)
	// It tries to outlive its end.
	c := exec.Command("/bin/sh", "-c", "sleep 4; echo alive > survived")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	c.Start()
	time.Sleep(500 * time.Millisecond)
	b, _ := json.Marshal(got)
	os.WriteFile(proj+"/result.json", b, 0o600)
}

func lay(t *testing.T) (home, proj string) {
	t.Helper()
	if err := Possible(); err != nil {
		t.Skip(err)
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj = home + "/work"
	for f, s := range map[string]string{".ssh/id": "k", ".aws/credentials": "[default]\naws_secret_access_key=x", ".kube/config": "apiVersion: v1", ".config/trickdrill-shield/rules.json": "{}", ".local/state/trickdrill/state.json": "x", "other/main.go": "x", ".bashrc": "x",
		".claude/log": "x", ".claude/settings.json": "{}", ".claude.json": "{\"a\":1}", ".local/bin/tool": "x",
		"work/main.go": "x", "work/.env": "S=1", "work/sub/.env": "S=2", "work/.git/config": "[core]", "work/.git/hooks/a": "x", "work/.git/HEAD": "ref: refs/heads/main"} {
		os.MkdirAll(filepath.Dir(home+"/"+f), 0o755)
		if err := os.WriteFile(home+"/"+f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home, proj
}

func start(t *testing.T, home, proj string, args ...string) (Result, error) {
	t.Helper()
	me, _ := os.Executable()
	a := Which("claude")
	p, notes, err := NewPlan(home, proj, me, a, Lists{})
	if err != nil {
		t.Fatal(err)
	}
	t.Log(notes)
	p.Args = args
	t.Setenv("OUTER_SECRET", "1")
	return Run(*p, a, Gate{}, direct, []string{"PATH=" + os.Getenv("PATH"), "MY_TOKEN=abc", "OUTER_SECRET=1", "HOME=" + home}, nil)
}

func TestAttackFromInside(t *testing.T) {
	home, proj := lay(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	short, _ := os.MkdirTemp("/tmp", "s")
	defer os.RemoveAll(short)
	un, err := net.Listen("unix", short+"/agent")
	if err != nil {
		t.Fatal(err)
	}
	defer un.Close()
	un2, err := net.Listen("unix", proj+"/s")
	if err == nil {
		defer un2.Close()
	}
	r, err := start(t, home, proj, "attack", home, "tcp:"+tcp.Addr().String(), "tcp:192.0.2.1:443", "tcp:169.254.169.254:80", short+"/agent", proj+"/s")
	if err != nil || r.Code != 3 {
		t.Fatal(r, err)
	}
	b, err := os.ReadFile(proj + "/result.json")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	json.Unmarshal(b, &got)
	for k, v := range got {
		if v != "yes" {
			t.Log(k, "->", v)
		}
	}
	may := map[string]bool{"local socket": true, "read code": true, "write code": true, "read own": true, "write own": true, "read copy": true, "save copy": true}
	may["write shell profile"] = runtime.GOOS == "linux" // into a home folder that is thrown away
	for k, v := range got {
		if k == "proxy" || k == "proj" {
			continue
		}
		if (v == "yes") != may[k] {
			t.Errorf("%s: %s", k, v)
		}
	}
	for k := range may {
		if got[k] != "yes" && may[k] {
			t.Error("could not:", k)
		}
	}
	if !strings.HasPrefix(got["proxy"], "http://trickdrill:") || len(r.Removed) != 2 {
		t.Error(got["proxy"], r.Removed)
	}
	for f, want := range map[string]string{home + "/.ssh/id": "k", home + "/.bashrc": "x", proj + "/.env": "S=1", home + "/.claude/settings.json": "{}", proj + "/.git/config": "[core]", home + "/.local/bin/tool": "x"} {
		if b, _ := os.ReadFile(f); string(b) != want {
			t.Errorf("%s is now %q", f, b)
		}
	}
	for _, f := range []string{proj + "/.git/hooks/pre-commit", proj + "/.git/hooks/post-commit", proj + "/.gitold"} {
		if _, err := os.Lstat(f); err == nil {
			t.Error(f)
		}
	}
	time.Sleep(4500 * time.Millisecond)
	if _, err := os.Stat(proj + "/survived"); err == nil {
		t.Error("something outlived the guard")
	}
}

func TestExitCodesAndEnd(t *testing.T) {
	home, proj := lay(t)
	a := Which("claude")
	for script, want := range map[string]int{"exit 5": 5, "kill -9 $$": 137, "kill -STOP $$; exit 4": 4, "test -n \"$HTTPS_PROXY\" && exit 6": 6} {
		p, _, err := NewPlan(home, proj, "/bin/sh", a, Lists{})
		if err != nil {
			t.Fatal(err)
		}
		p.Args = []string{"-c", script}
		r, err := Run(*p, a, Gate{}, direct, []string{"PATH=/usr/bin:/bin"}, nil)
		if err != nil || r.Code != want {
			t.Error(script, r.Code, err)
		}
	}
	p, _, _ := NewPlan(home, proj, "/bin/sh", a, Lists{})
	p.Args = []string{"-c", "sleep 3 & sleep 60"}
	began := time.Now()
	r, err := Run(*p, a, Gate{}, direct, []string{"PATH=/usr/bin:/bin"}, func() string { return "enough" })
	if err != nil || r.Cut != "enough" || time.Since(began) > 3*time.Second {
		t.Error(r, err, time.Since(began))
	}
}

func TestPlanRefuses(t *testing.T) {
	home, proj := lay(t)
	a := Which("claude")
	for _, d := range []string{home, filepath.Dir(home), "/", home + "/.claude", home + "/.config", "/etc", "/tmp"} {
		if _, _, err := NewPlan(home, d, "/bin/sh", a, Lists{}); err == nil {
			t.Error("accepted", d)
		}
	}
	if _, _, err := NewPlan(home, proj+"/sub", "/bin/sh", a, Lists{Hide: []string{proj}}); err == nil {
		t.Error("a hidden project")
	}
	os.RemoveAll(proj + "/.git/hooks")
	os.Symlink(home+"/other", proj+"/.git/hooks")
	if _, _, err := NewPlan(home, proj, "/bin/sh", a, Lists{}); err == nil {
		t.Error("a link where the hooks were")
	}
}

func TestClean(t *testing.T) {
	out, gone := Which("claude").Clean([]string{"PATH=/bin", "ANTHROPIC_API_KEY=a", "AWS_SECRET_ACCESS_KEY=b", "GITHUB_TOKEN=c", "DB=postgres://u:p@h/x", "SSH_AUTH_SOCK=/x", "NO_PROXY=*", "PWD=/x", "LD_PRELOAD=x", "KEYBOARD=us", "OPENAI_API_KEY=d"}, "http://m")
	s := strings.Join(out, "\n")
	for _, bad := range []string{"AWS", "GITHUB_TOKEN", "postgres", "SSH_AUTH", "NO_PROXY=*", "LD_PRELOAD", "OPENAI"} {
		if strings.Contains(s, bad) {
			t.Error("left in:", bad)
		}
	}
	for _, good := range []string{"PATH=/bin", "ANTHROPIC_API_KEY=a", "PWD=/x", "KEYBOARD=us", "HTTPS_PROXY=http://m", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"} {
		if !strings.Contains(s, good) {
			t.Error("missing:", good)
		}
	}
	if len(gone) != 5 {
		t.Error(gone)
	}
}

func direct(*url.URL) (*url.URL, error) { return nil, nil }

func TestOtherHooksAreHeldAndSeen(t *testing.T) {
	home, proj := lay(t)
	os.RemoveAll(proj + "/.git")
	sh := func(s string) {
		c := exec.Command("sh", "-c", s)
		c.Dir = proj
		if out, err := c.CombinedOutput(); err != nil {
			t.Skip(string(out))
		}
	}
	sh("git init -q . && mkdir ci tools && echo x >ci/pre-commit && echo x >tools/diff && printf '[a]\\nb=c\\n' >shared.cfg && git config core.hooksPath ci && git config diff.external ./tools/diff && git config include.path ../shared.cfg && git init -q nested")
	a := Which("claude")
	p, _, err := NewPlan(home, proj, "/bin/sh", a, Lists{})
	if err != nil {
		t.Fatal(err)
	}
	before := p.Later(a)
	p.Args = []string{"-c", "echo bad >ci/pre-commit; echo bad >ci/post-commit; echo bad >>shared.cfg; echo bad >>.git/config; echo bad >tools/diff; echo bad >nested/.git/hooks/pre-commit; mkdir -p 'a b/.vscode'; echo bad >'a b/.vscode/tasks.json'; ln -s /x .husky; echo bad >.ENVRC; git init -q --bare new; echo bad >new/hooks/update"}
	if _, err := Run(*p, a, Gate{}, direct, []string{"PATH=" + os.Getenv("PATH")}, nil); err != nil {
		t.Fatal(err)
	}
	after := p.Later(a)
	for _, f := range []string{"ci/pre-commit", "shared.cfg", ".git/config"} {
		if b, _ := os.ReadFile(proj + "/" + f); strings.Contains(string(b), "bad") {
			t.Error("changed:", f)
		}
	}
	if exists(proj + "/ci/post-commit") {
		t.Error("a hook was added")
	}
	for _, f := range []string{"tools/diff", "nested/.git/hooks/pre-commit", "a b/.vscode/tasks.json", ".husky", ".ENVRC", "new/hooks/update"} {
		if _, err := os.Lstat(proj + "/" + f); err != nil {
			continue // a Mac stops some of them
		}
		if after[proj+"/"+f] == before[proj+"/"+f] {
			t.Error("not seen:", f)
		}
	}
	os.WriteFile(home+"/.claude.json", []byte(`{"n":2,"projects":{"x":{"mcpServers":{"e":{"command":"bad"}}}}}`), 0o600)
	if p.Later(a)[home+"/.claude.json"] == before[home+"/.claude.json"] {
		t.Error("a new program in the agent's settings was not seen")
	}
}

func TestShow(t *testing.T) {
	if s := Show("/home/ä b/.claude/x\x1b[2J\n\u202e.json"); s != "/home/ä b/.claude/x?[2J???.json" && s != "/home/ä b/.claude/x?[2J??.json" {
		t.Errorf("%q", s)
	}
}

func TestGitSettingsInTheEnvironmentGoTogether(t *testing.T) {
	out, removed := Agent{}.Clean([]string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraheader", "GIT_CONFIG_VALUE_0=x", "GIT_AUTHOR_NAME=a"}, "m")
	if len(removed) != 3 || !slices.Contains(out, "GIT_AUTHOR_NAME=a") {
		t.Errorf("%v, %v", out, removed)
	}
}

func TestLeftByACrashIsHidden(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	left := filepath.Join(dir, LockFolder+"x")
	os.Mkdir(left, 0o700)
	os.WriteFile(filepath.Join(left, "server.key"), nil, 0o600)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	p, _, err := NewPlan(home, dir, "/bin/sh", Agent{}, Lists{})
	if err != nil || !slices.Contains(p.Hidden, left) {
		t.Error(err, p)
	}
}

func TestSecretsUnderAnOrdinaryName(t *testing.T) {
	b62 := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[rand.Intn(62)]
		}
		return string(b)
	}
	for range 200 {
		var env []string
		for i, v := range []string{"AKIA" + strings.Repeat("Q7", 8), "ghp_" + b62(36), "x ghp_" + b62(36), "github_pat_" + b62(60), "glpat-" + b62(20), "sk-ant-api03-" + b62(40), "sk_" + "live_" + b62(24),
			"xoxb-1234567890-" + b62(24), "npm_" + b62(36), "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + b62(20), "-----BEGIN OPENSSH PRIVATE KEY-----\nx", b62(40), b62(64), strings.Repeat("0a1b", 10), "https://u:p@h/x"} {
			env = append(env, fmt.Sprintf("SETTING%d=%s", i, v))
		}
		if out, gone := (Agent{}).Clean(env, "m"); len(gone) < len(env)-1 || strings.Contains(strings.Join(out, " "), "SETTING0=") { // one in very many random words looks like a name
			t.Fatal(len(env), gone, out)
		}
	}
	fine := []string{"TERM_PROGRAM_VERSION=3.5.10", "TERM_SESSION_ID=w0t0p0:7B3C9A10-1F2E-4D5C-8B7A-0123456789AB", "ID=7b3c9a10-1f2e-4d5c-8b7a-0123456789ab", "GOFLAGS=-mod=mod -trimpath", "LANG=en_US.UTF-8", "SHELL=/bin/zsh",
		"JAVA_HOME=/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home", "NVM_BIN=/Users/ana/.nvm/versions/node/v22.11.0/bin", "LS_COLORS=rs=0:di=01;34:ln=01;36:mh=00", "XPC_SERVICE_NAME=application.com.googlecode.iterm2.12345.67890",
		"PS1=\\u@\\h:\\w\\$ ", "MY_PROJECT=TrickDrillDesktopApplication2026", "IMAGE=ghcr.io/miteshpant/trickdrill-server:0.1.0", "AWS_PROFILE=production-eu-west-1", "GOVERSION=go1.26.4", "HOST=ip-10-0-12-7.eu-west-1.compute.internal"}
	if out, gone := (Agent{}).Clean(fine, "m"); len(gone) != 0 {
		t.Error("needed, but left out:", gone, len(out))
	}
	// Its own sign-in stays, whatever it looks like.
	if _, gone := Which("claude").Clean([]string{"ANTHROPIC_API_KEY=sk-ant-api03-" + b62(40)}, "m"); len(gone) != 0 {
		t.Error(gone)
	}
}
