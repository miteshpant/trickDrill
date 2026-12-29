package shield

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miteshpant/trickdrill/internal/proc"
)

// The guard on a Mac is the system's own sandbox, by a program that comes with it.
const sandbox = "/usr/bin/sandbox-exec"

// Inside does nothing here.
func Inside() {}

func possible() error {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("do not run it as root")
	}
	if _, err := os.Stat(sandbox); err != nil {
		return errors.New("this Mac has no " + sandbox)
	}
	return nil
}

// profile says what is allowed; all else is denied. Later lines win. Paths are
// given beside it, never written into it, so that no name can change its meaning.
func profile(p Plan, port, tmp, tty string) (text string, params []string) {
	var b strings.Builder
	name := func(path string) string {
		params = append(params, "-D", fmt.Sprintf("P%d=%s", len(params)/2, path))
		return fmt.Sprintf(`(param "P%d")`, len(params)/2-1)
	}
	tree := func(rule, path string) {
		kind := "subpath"
		if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
			kind = "literal"
		}
		fmt.Fprintf(&b, "(%s (%s %s))\n", rule, kind, name(path))
	}
	b.WriteString(`(version 1)
(deny default)
(allow process-exec process-fork)
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
(allow sysctl-read)
(allow ipc-posix-sem)
(allow system-socket (socket-domain AF_UNIX))
(allow pseudo-tty)
(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.logd")
  (global-name "com.apple.trustd")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.SecurityServer")
  (global-name "com.apple.securityd.xpc"))
(allow file-read*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/private/tmp") (subpath "/private/var/folders")
  (subpath "/private/var/tmp") (subpath "/System/Volumes/Data/Users") (subpath "/.vol") (regex #"^/dev/ttys"))
(allow file-read* file-write* file-ioctl (literal "/dev/ptmx") (literal "/dev/tty") (literal "/dev/null") (literal "/dev/zero")
  (subpath "/dev/fd"))
(allow file-read* file-write* file-ioctl (require-all (regex #"^/dev/ttys[0-9]+") (extension "com.apple.sandbox.pty")))
`)
	if tty != "" {
		fmt.Fprintf(&b, "(allow file-read* file-write* file-ioctl (literal %s))\n", name(tty))
	}
	tree("deny file-read*", p.Home)
	// The way to what is shown: that it is there, not what lies beside it.
	up := map[string]bool{}
	way := func(f string) {
		for d := filepath.Dir(f); d != "/" && !up[d]; d = filepath.Dir(d) {
			up[d] = true
			fmt.Fprintf(&b, "(allow file-read-metadata (literal %s))\n", name(d))
		}
	}
	for _, f := range slices.Concat(p.Read, p.Write, p.Copies, []string{tmp}) {
		way(f)
	}
	for _, f := range p.Read {
		tree("allow file-read*", f)
	}
	tree("allow file-read*", filepath.Join(p.Home, "Library/Keychains"))
	for _, f := range append(slices.Clone(p.Write), tmp) {
		tree("allow file-read* file-write*", f)
	}
	// mktemp does not ask where to put its files; they have names of their own.
	if out, err := exec.Command("/usr/bin/getconf", "DARWIN_USER_TEMP_DIR").Output(); err == nil {
		if d, err := filepath.EvalSymlinks(strings.TrimSpace(string(out))); err == nil && plainPath.MatchString(d) {
			way(d + "/x")
			fmt.Fprintf(&b, "(allow file-read* file-write* (regex #\"^%s/tmp\\.[A-Za-z0-9]+(/|$)\"))\n", d)
		}
	}
	for _, f := range p.Copies { // it is saved by a file beside it that then takes its place
		q := strings.NewReplacer(`\`, `\\`, `.`, `\.`, `+`, `\+`, `*`, `\*`, `?`, `\?`, `(`, `\(`, `)`, `\)`, `[`, `\[`, `]`, `\]`, `{`, `\{`, `}`, `\}`, `^`, `\^`, `$`, `\$`, `|`, `\|`).Replace(f)
		if !strings.ContainsAny(q, "\"\n") {
			fmt.Fprintf(&b, "(allow file-read* file-write* (regex #\"^%s(\\.[-A-Za-z0-9._]+)?$\"))\n", q)
		}
	}
	above := map[string]bool{}
	hold := func(f string) { // nor may a folder above be moved away
		for d := filepath.Dir(f); d != "/" && !above[d]; d = filepath.Dir(d) {
			above[d] = true
			fmt.Fprintf(&b, "(deny file-write-unlink (literal %s))\n", name(d))
		}
	}
	fixed := slices.Clone(p.Fixed)
	for _, f := range later { // here also what is not there yet
		if f = filepath.Join(p.Project, f); !slices.Contains(fixed, f) {
			fixed = append(fixed, f)
		}
	}
	for _, f := range fixed {
		fmt.Fprintf(&b, "(deny file-write* (subpath %s))\n", name(f))
		hold(f)
	}
	for _, f := range p.Hidden {
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %s))\n", name(f))
		hold(f)
	}
	fmt.Fprintf(&b, "(deny network*)\n(allow network-outbound (remote tcp \"localhost:%s\"))\n", port)
	fmt.Fprintf(&b, "(allow network-bind network-inbound (local unix-socket (subpath %s)))\n(allow network-outbound (remote unix-socket (subpath %s)))\n", name(tmp), name(tmp))
	return b.String(), params
}

var plainPath = regexp.MustCompile(`^/private/var/folders/[A-Za-z0-9_/]+$`)

type macHeld struct {
	j      job
	files  [3]*os.File
	ln     net.Listener
	master *os.File
	slave  *os.File
	tmp    string

	mu   sync.Mutex
	p    *os.Process
	done bool
	seen map[string]int // it and all it started
}

func launch(j job, files [3]*os.File) (held, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	h := &macHeld{j: j, files: files, ln: ln, seen: map[string]int{}}
	if h.tmp, err = os.MkdirTemp("", "trickdrill-shield-"); err == nil {
		h.tmp, err = filepath.EvalSymlinks(h.tmp)
	}
	if err == nil && j.Terminal {
		h.master, h.slave, err = openTerminal()
	}
	if err != nil {
		ln.Close()
		return nil, err
	}
	return h, nil
}

func (h *macHeld) port() net.Listener { return h.ln }
func (h *macHeld) terminal() *os.File { return h.master }

func (h *macHeld) begin(env []string) error {
	_, port, _ := net.SplitHostPort(h.ln.Addr().String())
	tty := ""
	files := h.files
	if h.slave != nil {
		tty = h.slave.Name()
		files = [3]*os.File{h.slave, h.slave, h.slave}
	}
	text, params := profile(h.j.Plan, port, h.tmp, tty)
	var clean []string
	for _, e := range env {
		if !strings.HasPrefix(e, "TMPDIR=") {
			clean = append(clean, e)
		}
	}
	clean = append(clean, "TMPDIR="+h.tmp, "CLAUDE_CODE_TMPDIR="+h.tmp, "TMPPREFIX="+h.tmp+"/zsh")
	args := append([]string{sandbox, "-p", text}, params...)
	args = append(append(args, h.j.Plan.Program), h.j.Plan.Args...)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done {
		return errors.New("ended before it began")
	}
	p, err := os.StartProcess(sandbox, args, &os.ProcAttr{Dir: h.j.Plan.Project, Env: clean, Files: files[:], Sys: &syscall.SysProcAttr{Setsid: true, Setctty: h.slave != nil}})
	if err != nil {
		return err
	}
	h.p = p
	if h.slave != nil {
		h.slave.Close()
	}
	go func() {
		for {
			h.mu.Lock()
			h.look()
			done := h.done
			h.mu.Unlock()
			if done {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	}()
	return nil
}

// look notes everything the agent started, also what later leaves its group.
func (h *macHeld) look() {
	ps, err := proc.List()
	if err != nil || h.p == nil {
		return
	}
	for grew := true; grew; {
		grew = false
		for _, p := range ps {
			parent, ok := ps[p.PPID]
			if h.seen[p.Key()] == 0 && (!h.done && p.PID == h.p.Pid || ok && h.seen[parent.Key()] != 0) {
				h.seen[p.Key()], grew = p.PID, true
			}
		}
	}
}

func (h *macHeld) signal(s syscall.Signal) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.p != nil && !h.done {
		syscall.Kill(-h.p.Pid, s)
	}
}

func (h *macHeld) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweep()
	if h.p == nil {
		h.done = true
	}
}

// sweep ends all that is known, again until nothing is left.
func (h *macHeld) sweep() {
	for range 5 {
		h.look()
		if h.p != nil && !h.done {
			syscall.Kill(-h.p.Pid, syscall.SIGKILL)
		}
		ps, err := proc.List()
		if err != nil {
			return
		}
		left := 0
		for _, p := range ps {
			if h.seen[p.Key()] != 0 && p.PID != os.Getpid() {
				syscall.Kill(p.PID, syscall.SIGKILL)
				left++
			}
		}
		if left == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (h *macHeld) wait() (int, error) {
	defer os.RemoveAll(h.tmp)
	if h.p == nil {
		return 125, nil
	}
	for {
		var ws syscall.WaitStatus
		_, err := syscall.Wait4(h.p.Pid, &ws, syscall.WUNTRACED, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err == nil && ws&0x7f == 0x7f { // there is no shell to bring it back
			h.signal(syscall.SIGCONT)
			continue
		}
		h.mu.Lock()
		h.done = true
		h.sweep()
		h.mu.Unlock()
		switch {
		case err != nil:
			return 125, err
		case ws.Signaled():
			return 128 + int(ws.Signal()), nil
		}
		return ws.ExitStatus(), nil
	}
}

// systemDirs hold no one's secrets.
var systemDirs = []string{"/usr", "/bin", "/sbin", "/System", "/Library", "/Applications", "/opt", "/nix/store", "/private/etc"}
