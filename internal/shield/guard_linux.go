//go:build linux && (amd64 || arm64)

package shield

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// The guard on Linux. The shield starts itself again in namespaces of its own
// (inner), which builds a file system out of nothing, and starts itself once more
// (last), which gives up every power and becomes the agent.

const (
	inner = "__trickdrill-shield-inner"
	last  = "__trickdrill-shield-last"

	capSetPcap, capNetAdmin, capSysAdmin = 8, 12, 21

	sysCloseRange, sysMountSetattr = 436, 442
)

// Inside must come first in main: it does not return if this process is a
// part of the guard.
func Inside() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case inner:
		runtime.LockOSThread()
		c := newPipe(os.NewFile(3, "outer"))
		code, err := within(c)
		if err != nil {
			c.say(message{Error: err.Error()})
			os.Exit(125)
		}
		c.say(message{Done: true, Code: code})
		os.Exit(0)
	case last:
		runtime.LockOSThread()
		err := become(os.Args[2], os.Args[3:])
		fmt.Fprintln(os.Stderr, "trickdrill-shield: the agent was not started:", err)
		os.Exit(125)
	}
}

func possible() error {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("do not run it as root: root can undo parts of the guard")
	}
	if b, _ := os.ReadFile("/proc/sys/kernel/osrelease"); strings.Contains(strings.ToLower(string(b)), "microsoft") {
		return errors.New("Linux inside Windows can start Windows programs, which the guard cannot hold yet")
	}
	return nil
}

func launch(j job, files [3]*os.File) (held, error) {
	sp, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	far := os.NewFile(uintptr(sp[1]), "inner")
	defer far.Close()
	near := os.NewFile(uintptr(sp[0]), "outer")
	uid, gid := os.Getuid(), os.Getgid()
	type begun struct {
		p   *os.Process
		err error
	}
	ch := make(chan begun)
	h := &linuxHeld{pipe: newPipe(near), end: make(chan struct{}), thread: make(chan struct{})}
	go func() { // the agent ends if this thread does, so the thread stays
		runtime.LockOSThread()
		p, err := os.StartProcess("/proc/self/exe", []string{"trickdrill-shield", inner}, &os.ProcAttr{
			Dir: "/", Env: []string{}, Files: []*os.File{files[0], files[1], files[2], far},
			Sys: &syscall.SysProcAttr{
				Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
				AmbientCaps: []uintptr{capSysAdmin, capNetAdmin, capSetPcap}, Pdeathsig: syscall.SIGKILL, Setsid: true,
			}})
		ch <- begun{p, err}
		if err == nil {
			<-h.thread
		}
	}()
	b := <-ch
	if b.err != nil {
		near.Close()
		return nil, fmt.Errorf("this system does not let a program make a guard for itself (%w).\nOn Ubuntu 24.04 and later an administrator must allow it for this program, with an AppArmor profile that holds: userns,", b.err)
	}
	h.p = b.p
	h.say(message{Job: &j})
	m, fds := h.hear()
	switch {
	case m.Error != "":
		err = errors.New(m.Error)
	case len(fds) == 0:
		err = errors.New("the guard did not answer")
	default:
		f := os.NewFile(uintptr(fds[0]), "port")
		h.ln, err = net.FileListener(f)
		f.Close()
		if len(fds) > 1 {
			h.tty = os.NewFile(uintptr(fds[1]), "terminal")
		}
	}
	if err != nil {
		h.stop()
		h.p.Wait()
		return nil, err
	}
	return h, nil
}

type linuxHeld struct {
	*pipe
	p      *os.Process
	ln     net.Listener
	tty    *os.File
	end    chan struct{}
	thread chan struct{}
}

func (h *linuxHeld) port() net.Listener { return h.ln }
func (h *linuxHeld) terminal() *os.File { return h.tty }
func (h *linuxHeld) begin(env []string) error {
	h.say(message{Env: env, Go: true})
	return nil
}
func (h *linuxHeld) signal(s syscall.Signal) {
	h.say(message{Signal: int(s)})
}
func (h *linuxHeld) stop() { h.p.Kill() } // everything in the namespace goes with it
func (h *linuxHeld) wait() (int, error) {
	defer close(h.thread)
	m, _ := h.hear()
	h.p.Kill()
	h.p.Wait()
	switch {
	case m.Error != "":
		return 125, errors.New(m.Error)
	case !m.Done:
		return 137, nil
	}
	return m.Code, nil
}

// pipe carries messages, and open files, between the two halves.
type pipe struct {
	c *net.UnixConn
	r *bufio.Reader
	f []int
}

type message struct {
	Job    *job     `json:",omitempty"`
	Env    []string `json:",omitempty"`
	Go     bool     `json:",omitempty"`
	Signal int      `json:",omitempty"`
	Error  string   `json:",omitempty"`
	Done   bool     `json:",omitempty"`
	Code   int      `json:",omitempty"`
}

func newPipe(f *os.File) *pipe {
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		panic(err)
	}
	p := &pipe{c: c.(*net.UnixConn)}
	p.r = bufio.NewReader(p)
	return p
}

func (p *pipe) Read(b []byte) (int, error) {
	oob := make([]byte, 128)
	n, k, _, _, err := p.c.ReadMsgUnix(b, oob)
	if ms, e := syscall.ParseSocketControlMessage(oob[:k]); e == nil {
		for _, m := range ms {
			fds, _ := syscall.ParseUnixRights(&m)
			for _, fd := range fds {
				syscall.CloseOnExec(fd)
			}
			p.f = append(p.f, fds...)
		}
	}
	if n == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

func (p *pipe) say(m message, fds ...int) {
	b, _ := json.Marshal(m)
	b = append(b, '\n')
	var oob []byte
	if len(fds) > 0 {
		oob = syscall.UnixRights(fds...)
	}
	n, _, err := p.c.WriteMsgUnix(b, oob, nil)
	if err == nil && n < len(b) {
		p.c.Write(b[n:])
	}
}

func (p *pipe) hear() (m message, fds []int) {
	line, err := p.r.ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &m)
	}
	fds, p.f = p.f, nil
	if err != nil {
		return message{}, fds
	}
	return m, fds
}

// within runs as the first process of the namespaces.
func within(c *pipe) (int, error) {
	m, _ := c.hear()
	if m.Job == nil {
		return 0, errors.New("nothing to do")
	}
	j := *m.Job
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	if err := loopback(); err != nil {
		return 0, fmt.Errorf("could not make a network of its own: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	covers, err := build(j)
	if err != nil {
		return 0, fmt.Errorf("could not make the guard's file system: %w", err)
	}
	lf, err := ln.(*net.TCPListener).File()
	if err != nil {
		return 0, err
	}
	fds := []int{int(lf.Fd())}
	files := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	var master *os.File
	if j.Terminal {
		var slave *os.File
		if master, slave, err = openTerminal("/dev/ptmx", "/dev/pts/"); err != nil {
			return 0, fmt.Errorf("could not make a terminal: %w", err)
		}
		fds = append(fds, int(master.Fd()))
		files = []*os.File{slave, slave, slave}
	}
	c.say(message{}, fds...)
	lf.Close()
	ln.Close() // the outer half has it now
	if master != nil {
		master.Close()
	}
	if m, _ = c.hear(); !m.Go {
		return 0, errors.New("the outer half went away")
	}
	attr := &syscall.SysProcAttr{Setsid: true, Setctty: j.Terminal}
	p, err := os.StartProcess("/proc/self/exe", append([]string{"trickdrill-shield", last, j.Plan.Program}, j.Plan.Args...), &os.ProcAttr{Dir: j.Plan.Project, Env: m.Env, Files: files, Sys: attr})
	if err != nil {
		return 0, err
	}
	for _, f := range files {
		f.Close()
	}
	go func() {
		for {
			m, _ := c.hear()
			if m.Signal == 0 { // the outer half ended
				os.Exit(125)
			}
			syscall.Kill(-p.Pid, syscall.Signal(m.Signal))
		}
	}()
	go func() {
		for {
			time.Sleep(50 * time.Millisecond)
			if gone := missing(covers); gone != "" {
				// A program outside replaced the file: the new one would show.
				c.say(message{Error: "ended, because " + gone + " was replaced from outside and could be seen"})
				os.Exit(125)
			}
		}
	}()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WUNTRACED, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ws.Stopped() { // there is no shell to bring it back
			if pid == p.Pid {
				syscall.Kill(-pid, syscall.SIGCONT)
			}
			continue
		}
		if pid == p.Pid {
			if ws.Signaled() {
				return 128 + int(ws.Signal()), nil
			}
			return ws.ExitStatus(), nil
		}
	}
}

func loopback() error {
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(s)
	var r [40]byte
	copy(r[:], "lo")
	r[16] = syscall.IFF_UP
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&r))); e != 0 {
		return e
	}
	return nil
}

// source holds a place open from before the file system is changed.
type source struct {
	to   string
	fd   int
	dir  bool
	ro   bool
	mode uint32
}

func grab(to string, ro bool) (source, error) {
	const path = 0x200000 // O_PATH
	fd, err := syscall.Open(to, path|syscall.O_CLOEXEC, 0)
	if err != nil {
		return source{}, fmt.Errorf("%s: %w", to, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return source{}, err
	}
	return source{to: to, fd: fd, dir: st.Mode&syscall.S_IFMT == syscall.S_IFDIR, ro: ro, mode: st.Mode & 0o7777}, nil
}

const (
	noSuid    = syscall.MS_NOSUID | syscall.MS_NODEV
	attrRO    = 0x1
	attrNSuid = 0x2
	attrNDev  = 0x4
)

// recursive changes a mount and all that are mounted inside it. Without it, a
// disk mounted inside a folder would stay writable.
func recursive(path string, set, clear uint64) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	a := struct{ set, clear, propagation, fd uint64 }{set: set, clear: clear}
	const atFdcwd, atRecursive = ^uintptr(99), 0x8000
	if _, _, e := syscall.Syscall6(sysMountSetattr, atFdcwd, uintptr(unsafe.Pointer(p)), atRecursive, uintptr(unsafe.Pointer(&a)), unsafe.Sizeof(a), 0); e != 0 {
		return fmt.Errorf("Linux 5.12 or later is needed: %w", e)
	}
	return nil
}

// build makes the file system: nothing, and then only what the plan shows. It
// gives back the places that must stay covered.
func build(j job) (map[string]string, error) {
	p := j.Plan
	var from []source
	links := map[string]string{}
	add := func(to string, ro bool) error {
		s, err := grab(to, ro)
		if err == nil {
			from = append(from, s)
		}
		return err
	}
	for _, d := range systemDirs {
		fi, err := os.Lstat(d)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			links[d], _ = os.Readlink(d)
			continue
		}
		if err := add(d, true); err != nil {
			return nil, err
		}
	}
	for _, d := range p.Read {
		if err := add(d, true); err != nil {
			return nil, err
		}
	}
	for _, d := range p.Write {
		if err := add(d, false); err != nil {
			return nil, err
		}
	}
	copies := map[string][]byte{}
	for _, f := range p.Copies {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		copies[f] = b
	}
	var dev []source
	for _, n := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		s, err := grab("/dev/"+n, false)
		if err != nil {
			return nil, err
		}
		dev = append(dev, s)
	}
	// Those higher up come first, so that none hides another.
	slices.SortStableFunc(from, func(a, b source) int { return strings.Count(a.to, "/") - strings.Count(b.to, "/") })

	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return nil, err
	}
	const root = "/tmp"
	if err := syscall.Mount("shield", root, "tmpfs", noSuid, "mode=0755"); err != nil {
		return nil, err
	}
	in := func(s string) string { return filepath.Join(root, s) }
	bind := func(s source) error {
		to := in(s.to)
		if s.dir {
			if err := os.MkdirAll(to, 0o755); err != nil {
				return err
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
				return err
			}
			if _, err := os.Lstat(to); err != nil {
				if err := os.WriteFile(to, nil, 0o600); err != nil {
					return err
				}
			}
		}
		if err := syscall.Mount("/proc/self/fd/"+strconv.Itoa(s.fd), to, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("%s: %w", s.to, err)
		}
		set := uint64(attrNSuid)
		if !strings.HasPrefix(s.to, "/dev/") {
			set |= attrNDev
		}
		if s.ro {
			set |= attrRO
		}
		if err := recursive(to, set, 0); err != nil {
			return fmt.Errorf("%s: %w", s.to, err)
		}
		return nil
	}
	for _, d := range []string{"/proc", "/dev"} {
		if err := os.MkdirAll(in(d), 0o755); err != nil {
			return nil, err
		}
	}
	for _, d := range []string{"/tmp", "/run", "/var/tmp", p.Home} { // a project can lie in one
		if err := os.MkdirAll(in(d), 0o755); err != nil {
			return nil, err
		}
		if err := syscall.Mount("shield", in(d), "tmpfs", noSuid, "mode=0700"); err != nil {
			return nil, err
		}
	}
	for to, l := range links {
		if err := os.Symlink(l, in(to)); err != nil {
			return nil, err
		}
	}
	for _, s := range from {
		if err := bind(s); err != nil {
			return nil, err
		}
	}
	for f, b := range copies {
		if err := os.WriteFile(in(f), b, 0o600); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	// What must not be changed, and the folders on the way to it: a folder that is
	// a mount cannot be renamed, or another put in its place.
	covers := []string{}
	pinned := map[string]bool{}
	for _, f := range p.Fixed {
		top := ""
		for _, w := range p.Write {
			if inside(f, w) && len(w) > len(top) {
				top = w
			}
		}
		if top == "" {
			return nil, fmt.Errorf("%s is nowhere", f)
		}
		rest, _ := filepath.Rel(top, f)
		at := top
		parts := strings.Split(rest, "/")
		for i, n := range parts {
			at = filepath.Join(at, n)
			if i < len(parts)-1 && !pinned[at] {
				pinned[at] = true
				if err := syscall.Mount(in(at), in(at), "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, f := range p.Fixed {
		if err := syscall.Mount(in(f), in(f), "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return nil, err
		}
		if err := recursive(in(f), attrRO|attrNSuid|attrNDev, 0); err != nil {
			return nil, err
		}
		covers = append(covers, f)
	}
	for at := range pinned {
		covers = append(covers, at)
	}
	empty := in("/run/hidden")
	if err := os.WriteFile(empty, nil, 0o400); err != nil {
		return nil, err
	}
	for _, f := range p.Hidden {
		fi, err := os.Lstat(in(f))
		if err != nil {
			continue // in a part that is not shown
		}
		if fi.IsDir() {
			err = syscall.Mount("shield", in(f), "tmpfs", noSuid|syscall.MS_RDONLY, "mode=0555")
		} else if err = syscall.Mount(empty, in(f), "", syscall.MS_BIND, ""); err == nil {
			err = recursive(in(f), attrRO|attrNSuid|attrNDev, 0)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		covers = append(covers, f)
	}
	if err := syscall.Mount("proc", in("/proc"), "proc", noSuid|syscall.MS_NOEXEC, ""); err != nil {
		return nil, fmt.Errorf("/proc: %w (inside a container this is often not allowed)", err)
	}
	if err := syscall.Mount("shield", in("/dev"), "tmpfs", syscall.MS_NOSUID, "mode=0755"); err != nil {
		return nil, err
	}
	for _, s := range dev {
		if err := bind(s); err != nil {
			return nil, err
		}
	}
	for _, d := range []string{"/dev/pts", "/dev/shm"} {
		if err := os.Mkdir(in(d), 0o755); err != nil {
			return nil, err
		}
	}
	if err := syscall.Mount("devpts", in("/dev/pts"), "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0600"); err != nil {
		return nil, fmt.Errorf("/dev/pts: %w", err)
	}
	if err := syscall.Mount("shield", in("/dev/shm"), "tmpfs", noSuid, "mode=1777"); err != nil {
		return nil, err
	}
	for to, l := range map[string]string{"ptmx": "pts/ptmx", "fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(l, in("/dev/"+to)); err != nil {
			return nil, err
		}
	}
	// The old file system goes away altogether.
	if err := os.Mkdir(in("/old"), 0o700); err != nil {
		return nil, err
	}
	if err := syscall.PivotRoot(root, in("/old")); err != nil {
		return nil, fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return nil, err
	}
	if err := syscall.Unmount("/old", syscall.MNT_DETACH); err != nil {
		return nil, err
	}
	if err := os.Remove("/old"); err != nil {
		return nil, err
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY|noSuid, ""); err != nil {
		return nil, err
	}
	for _, s := range append(from, dev...) {
		syscall.Close(s.fd)
	}
	numbers := map[string]string{}
	at, _ := mounts()
	for _, c := range covers {
		if at[c] == "" {
			return nil, fmt.Errorf("%s could not be covered", c)
		}
		numbers[c] = at[c]
	}
	if fi, err := os.Stat(p.Program); err != nil || fi.IsDir() {
		return nil, fmt.Errorf("%s cannot be seen inside; show its folder with: trickdrill-shield show FOLDER", p.Program)
	}
	return numbers, nil
}

// mounts gives the numbers of the mounts at a path; the last is on top.
func mounts() (map[string]string, map[string]bool) {
	at, ids := map[string]string{}, map[string]bool{}
	b, _ := os.ReadFile("/proc/self/mountinfo")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 4 {
			at[unescape(f[4])] = f[0]
			ids[f[0]] = true
		}
	}
	return at, ids
}

// missing names a cover that is no longer there. It goes by number, because the
// agent may rename a folder; the cover then goes with it.
func missing(covers map[string]string) string {
	_, ids := mounts()
	for path, id := range covers {
		if !ids[id] {
			return path
		}
	}
	return ""
}

func unescape(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

func prctl(op, a, b uintptr) error {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, op, a, b, 0, 0, 0); e != 0 {
		return e
	}
	return nil
}

// become gives up every power on this thread, checks that it is so, and turns
// into the agent. What this thread has is what the agent gets.
func become(program string, args []string) error {
	if err := prctl(47, 4, 0); err != nil { // no ambient powers
		return err
	}
	for i := uintptr(0); i < 64; i++ { // nor any to be had again
		if err := prctl(24, i, 0); err != nil && !errors.Is(err, syscall.EINVAL) {
			return err
		}
	}
	if err := prctl(38, 1, 0); err != nil { // nor by a setuid program
		return err
	}
	head, none := [2]uint32{0x20080522, 0}, [6]uint32{}
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&none)), 0); e != 0 {
		return e
	}
	if err := filter(); err != nil {
		return fmt.Errorf("filter: %w", err)
	}
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return err
	}
	want := map[string]string{"CapInh": "0", "CapPrm": "0", "CapEff": "0", "CapBnd": "0", "CapAmb": "0", "NoNewPrivs": "1", "Seccomp": "2"}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ":")
		if w, ok := want[k]; ok {
			if v = strings.TrimLeft(strings.TrimSpace(v), "0"); v == "" {
				v = "0"
			}
			if v != w {
				return fmt.Errorf("%s is %s", k, v)
			}
			delete(want, k)
		}
	}
	if len(want) > 0 {
		return errors.New("the system does not say which powers are left")
	}
	path, err := syscall.BytePtrFromString(program)
	if err != nil {
		return err
	}
	argv, err := syscall.SlicePtrFromStrings(append([]string{program}, args...))
	if err != nil {
		return err
	}
	envv, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
	}
	const cloexec = 4 // all but the first three close when the agent starts
	if _, _, e := syscall.RawSyscall(sysCloseRange, 3, ^uintptr(0)>>32, cloexec); e != 0 {
		return e
	}
	_, _, e := syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&envv[0])))
	return fmt.Errorf("%s: %w", program, e)
}

// filter closes ways around the file system and the network: sockets that lead
// to programs outside, their keys, and another way to ask the system for either.
func filter() error {
	type ins struct {
		code   uint16
		jt, jf uint8
		k      uint32
	}
	const (
		load, equal, atLeast, ret = 0x20, 0x15, 0x35, 0x06
		allow, kill               = 0x7fff0000, 0x80000000
		no                        = 0x00050000 // and an error number
	)
	deny := func(e syscall.Errno) uint32 { return no | uint32(e) }
	p := []ins{
		{load, 0, 0, 4}, {equal, 1, 0, arch}, {ret, 0, 0, kill},
		{load, 0, 0, 0}, {atLeast, 0, 1, 0x40000000}, {ret, 0, 0, kill},
	}
	for _, x := range []struct {
		nr uint32
		e  syscall.Errno
	}{{425, syscall.ENOSYS}, {426, syscall.ENOSYS}, {427, syscall.ENOSYS}, {nrAddKey, syscall.EPERM}, {nrRequestKey, syscall.EPERM}, {nrKeyctl, syscall.EPERM}} {
		p = append(p, ins{equal, 0, 1, x.nr}, ins{ret, 0, 0, deny(x.e)})
	}
	p = append(p,
		ins{equal, 0, 7, nrSocket}, ins{load, 0, 0, 16},
		ins{equal, 4, 0, syscall.AF_UNIX}, ins{equal, 3, 0, syscall.AF_INET}, ins{equal, 2, 0, syscall.AF_INET6}, ins{equal, 1, 0, syscall.AF_NETLINK},
		ins{ret, 0, 0, deny(syscall.EAFNOSUPPORT)}, ins{ret, 0, 0, allow},
		ins{equal, 0, 3, nrIoctl}, ins{load, 0, 0, 24}, ins{equal, 0, 1, syscall.TIOCSTI}, ins{ret, 0, 0, deny(syscall.EPERM)},
		ins{ret, 0, 0, allow})
	prog := struct {
		n uint16
		p *ins
	}{uint16(len(p)), &p[0]}
	return prctl(22, 2, uintptr(unsafe.Pointer(&prog)))
}

// systemDirs are the system's own folders. They hold no one's secrets that the
// person could read.
var systemDirs = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix/store", "/home/linuxbrew/.linuxbrew", "/snap"}
