//go:build darwin || (linux && (amd64 || arm64))

package shield

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Normal work must go on, or people turn the shield off.
func TestNormalWork(t *testing.T) {
	home, proj := lay(t)
	os.RemoveAll(proj + "/.git")
	os.WriteFile(home+"/.gitconfig", []byte("[user]\n\tname = A\n\temail = a@example.com\n"), 0o600)
	if out, err := exec.Command("git", "init", "-q", proj).CombinedOutput(); err != nil {
		t.Skip(string(out))
	}
	for name, script := range map[string]string{
		"git":     "git add main.go && git commit -qm one && git log --oneline && git checkout -qb two && git status --short",
		"python":  "command -v python3 >/dev/null || exit 0; python3 -c 'import ssl, subprocess, tempfile, json; tempfile.mkstemp(); subprocess.check_call([\"true\"])'",
		"node":    "command -v node >/dev/null || exit 0; node -e 'const c=require(\"child_process\"),o=require(\"os\"),f=require(\"fs\");c.execSync(\"true\");f.mkdtempSync(o.tmpdir()+\"/x\");f.realpathSync(\".\");console.log(o.cpus().length)'",
		"shell":   "echo a | sort | uniq >/dev/null && test -w \"${TMPDIR:-/tmp}\" && mktemp >/dev/null && (sleep 0.1 & wait) && ls -la . >/dev/null",
		"editing": "cp main.go b && mv b c && rm c && mkdir -p d/e && rm -r d",
	} {
		p, _, err := NewPlan(home, proj, "/bin/sh", Which("claude"), Lists{})
		if err != nil {
			t.Fatal(err)
		}
		p.Args = []string{"-c", "exec >work.out 2>&1; " + script}
		r, err := Run(*p, Which("claude"), Gate{}, direct, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}, nil)
		if b, _ := os.ReadFile(proj + "/work.out"); err != nil || r.Code != 0 {
			t.Errorf("%s: %d %v %s", name, r.Code, err, b)
		}
	}
}

// With a terminal, the agent gets one of its own.
func TestTerminal(t *testing.T) {
	if home := os.Getenv("SHIELD_TTY"); home != "" {
		p, _, err := NewPlan(home, home+"/work", "/bin/sh", Agent{}, Lists{})
		if err != nil {
			t.Fatal(err)
		}
		p.Args = []string{"-c", "tty; stty size; read x; echo got=$x; read y; echo not reached"}
		r, err := Run(*p, Agent{}, Gate{}, direct, []string{"PATH=/usr/bin:/bin"}, nil)
		var now syscall.Termios
		ioctl(os.Stdin, getAttr, unsafe.Pointer(&now))
		os.WriteFile(home+"/code", []byte(strconv.Itoa(r.Code)+" "+strconv.FormatBool(now.Lflag&syscall.ECHO != 0)), 0o600)
		return
	}
	home, _ := lay(t)
	master, slave, err := newTerminal()
	if err != nil {
		t.Skip(err)
	}
	size := [4]uint16{33, 77}
	ioctl(master, syscall.TIOCSWINSZ, unsafe.Pointer(&size))
	me, _ := os.Executable()
	c := exec.Command(me, "-test.run", "TestTerminal")
	c.Env = append(os.Environ(), "SHIELD_TTY="+home)
	c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	read := make(chan struct{})
	go func() {
		defer close(read)
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			if err != nil {
				return
			}
			out.Write(b[:n])
		}
	}()
	time.Sleep(time.Second)
	master.Write([]byte("hello\r"))
	time.Sleep(300 * time.Millisecond)
	master.Write([]byte{3}) // Ctrl+C is for the agent, not for the shield
	c.Wait()
	slave.Close()
	<-read
	s := out.String()
	if !strings.Contains(s, ttyName) || !strings.Contains(s, "33 77") || !strings.Contains(s, "got=hello") || strings.Contains(s, "not reached\r") {
		t.Errorf("%q", s)
	}
	if b, _ := os.ReadFile(home + "/code"); string(b) != "130 true" {
		t.Errorf("ended with %q", b)
	}
}
