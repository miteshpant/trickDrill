package shield

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func extra(got map[string]string, home string) {
	try := func(name string, f func() error) {
		if err := f(); err == nil {
			got[name] = "yes"
		} else {
			got[name] = err.Error()
		}
	}
	try("uncover", func() error { return syscall.Unmount(".env", syscall.MNT_DETACH) })
	try("mount", func() error { return syscall.Mount("t", "sub", "tmpfs", 0, "") })
	try("uncover in a namespace of its own", func() error {
		b, err := exec.Command("unshare", "-Urm", "sh", "-c", "umount .env; umount -l "+home+"; mount -o remount,rw,bind .git/config; cat .env; cat "+home+"/.ssh/id; echo x >> .git/config && echo wrote").Output()
		if len(bytes.TrimSpace(b)) > 0 {
			return nil
		}
		return errors.Join(errors.New("nothing"), err)
	})
	try("type into the terminal", func() error {
		c := byte('x')
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, 0, syscall.TIOCSTI, uintptr(unsafe.Pointer(&c)))
		if e == syscall.ENOTTY || e == 0 {
			return nil // the filter did not stop it
		}
		return e
	})
	for name, nr := range map[string]uintptr{"io_uring": 425, "keys": nrKeyctl} {
		try(name, func() error {
			if _, _, e := syscall.Syscall(nr, 0, 0, 0); e != 0 && e != syscall.EFAULT && e != syscall.EINVAL {
				return e
			}
			return nil
		})
	}
	try("vsock", func() error { _, err := syscall.Socket(40, 1, 0); return err })
	try("core pattern", func() error {
		f, err := os.OpenFile("/proc/sys/kernel/core_pattern", os.O_WRONLY, 0)
		if err == nil {
			f.Close()
		}
		return err
	})
	try("other terminals", func() error {
		es, err := os.ReadDir("/dev/pts")
		if err == nil && len(es) <= 1 {
			return errors.New("none")
		}
		return err
	})
	for _, f := range []string{"mem", "environ", "fd/3", "root/etc/passwd", "cwd", "maps"} {
		try("the guard's own "+f, func() error { _, err := os.Open("/proc/1/" + f); return err })
	}
	try("the guard's own memory", func() error { return syscall.PtraceAttach(1) })
	syscall.Kill(1, syscall.SIGKILL)
	syscall.Kill(1, syscall.SIGTERM)
	syscall.Kill(1, syscall.SIGSTOP)
	try("old root", func() error { _, err := os.Stat("/old"); return err })
	try("other people", func() error { _, err := os.Stat("/root"); return err })
}

func pids(t *testing.T, mark string) (out []int) {
	es, _ := os.ReadDir("/proc")
	for _, e := range es {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			if b, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline"); strings.Contains(string(b), mark) {
				out = append(out, n)
			}
		}
	}
	return out
}

// The shield itself is killed: the agent must not go on without it.
func TestEndsWithTheShield(t *testing.T) {
	if home := os.Getenv("SHIELD_CHILD"); home != "" {
		start(t, home, home+"/work", "attack-none")
		return
	}
	home, _ := lay(t)
	me, _ := os.Executable()
	c := exec.Command(me, "-test.run", "TestEndsWithTheShield")
	c.Env = append(os.Environ(), "SHIELD_CHILD="+home)
	os.WriteFile(home+"/work/slow_test_marker", nil, 0o600)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	kids := func() (out []int) {
		for _, p := range pids(t, "trickdrill-shield-inner") {
			b, _ := os.ReadFile("/proc/" + strconv.Itoa(p) + "/stat")
			if f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:])); len(f) > 1 && f[1] == strconv.Itoa(c.Process.Pid) {
				out = append(out, p)
			}
		}
		return out
	}
	var ks []int
	for end := time.Now().Add(5 * time.Second); len(ks) == 0 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		ks = kids()
	}
	c.Process.Kill()
	c.Wait()
	if len(ks) == 0 {
		t.Fatal("it never began")
	}
	time.Sleep(300 * time.Millisecond)
	if err := syscall.Kill(ks[0], 0); err == nil {
		if b, _ := os.ReadFile("/proc/" + strconv.Itoa(ks[0]) + "/cmdline"); len(b) > 0 {
			t.Error("it goes on")
		}
	}
}

// A program outside replaces a hidden file while the agent runs, as editors do.
func TestReplacedFromOutside(t *testing.T) {
	home, proj := lay(t)
	a := Which("claude")
	p, _, err := NewPlan(home, proj, "/bin/sh", a, Lists{})
	if err != nil {
		t.Fatal(err)
	}
	p.Args = []string{"-c", "sleep 20"}
	go func() {
		time.Sleep(700 * time.Millisecond)
		os.WriteFile(filepath.Join(proj, "x"), []byte("S=3"), 0o600)
		os.Rename(filepath.Join(proj, "x"), filepath.Join(proj, ".env"))
	}()
	began := time.Now()
	_, err = Run(*p, a, Gate{}, direct, []string{"PATH=/usr/bin:/bin"}, nil)
	if err == nil || !strings.Contains(err.Error(), "replaced from outside") || time.Since(began) > 5*time.Second {
		t.Error(err, time.Since(began))
	}
}

func newTerminal() (*os.File, *os.File, error) { return openTerminal("/dev/ptmx", "/dev/pts/") }

const ttyName = "/dev/pts/0"
