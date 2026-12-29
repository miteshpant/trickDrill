// Package proc lists running programs and who started them.
package proc

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// P is one running program.
type P struct {
	PID, PPID, UID int
	Start          string // with PID, names this program and no later one
	Args           []string
}

// Key is unique to this run of the program.
func (p P) Key() string { return strconv.Itoa(p.PID) + "@" + p.Start }

// Program is its short name.
func (p P) Program() string {
	if len(p.Args) == 0 {
		return ""
	}
	return filepath.Base(strings.TrimPrefix(p.Args[0], "-"))
}

func ps() (map[int]P, error) {
	cmd := exec.Command("/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,lstart=,command=")
	cmd.Env = []string{"LC_ALL=C"}
	b, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parsePS(string(b), os.Getuid()), nil
}

// parsePS reads "pid ppid uid Mon Dec 28 03:00:00 2026 command args".
func parsePS(s string, uid int) map[int]P {
	out := map[int]P{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 9 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		ppid, e2 := strconv.Atoi(f[1])
		u, e3 := strconv.Atoi(f[2])
		if e1 != nil || e2 != nil || e3 != nil || u != uid {
			continue
		}
		out[pid] = P{PID: pid, PPID: ppid, UID: u, Start: strings.Join(f[3:8], " "), Args: f[8:]}
	}
	return out
}

// Env returns the environment these programs were started with. It can hold
// secrets: callers look at names and must not keep it.
func Env(pids []int) map[int][]string {
	out := map[int][]string{}
	if runtime.GOOS == "linux" {
		for _, pid := range pids {
			if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ"); err == nil {
				out[pid] = strings.Split(string(b), "\x00")
			}
		}
		return out
	}
	if runtime.GOOS == "windows" {
		for _, pid := range pids {
			if e := environment(pid); e != nil {
				out[pid] = e
			}
		}
		return out
	}
	for len(pids) > 0 {
		n := min(len(pids), 200)
		var ids []string
		for _, p := range pids[:n] {
			ids = append(ids, strconv.Itoa(p))
		}
		pids = pids[n:]
		cmd := exec.Command("/bin/ps", "-Eww", "-o", "pid=,command=", "-p", strings.Join(ids, ","))
		cmd.Env = []string{"LC_ALL=C"}
		b, _ := cmd.Output() // fails when one of them has ended; the rest is there
		for pid, env := range parseEnv(string(b)) {
			out[pid] = env
		}
	}
	return out
}

// parseEnv reads "pid command args NAME=value ...". Spaces in values cannot be
// told apart, which is fine for finding names.
func parseEnv(s string) map[int][]string {
	out := map[int][]string{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		for _, w := range f[1:] {
			if strings.Contains(w, "=") {
				out[pid] = append(out[pid], w)
			}
		}
	}
	return out
}

// Signed says whether macOS vouches that this running program is unchanged and
// signed by the holder of this Apple team number. Elsewhere it is always false.
func Signed(pid int, team string) bool {
	return meets(pid, `anchor apple generic and certificate leaf[subject.OU] = "`+team+`"`)
}

func meets(pid int, requirement string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R="+requirement, strconv.Itoa(pid)).Run() == nil
}

// SignedIn is about when this user's session began: the start of their oldest
// program.
func SignedIn() (time.Time, bool) {
	ps, err := List()
	if err != nil {
		return time.Time{}, false
	}
	var boot int64
	if runtime.GOOS == "linux" {
		b, _ := os.ReadFile("/proc/stat")
		_, s, _ := strings.Cut(string(b), "\nbtime ")
		s, _, _ = strings.Cut(s, "\n")
		if boot, err = strconv.ParseInt(s, 10, 64); err != nil {
			return time.Time{}, false
		}
	}
	first := time.Time{}
	for _, p := range ps {
		var t time.Time
		if runtime.GOOS == "linux" {
			ticks, err := strconv.ParseInt(p.Start, 10, 64) // always 100 a second here
			if err != nil {
				continue
			}
			t = time.Unix(boot+ticks/100, 0)
		} else if runtime.GOOS == "windows" {
			n, err := strconv.ParseInt(p.Start, 10, 64)
			if err != nil || n == 0 {
				continue
			}
			t = time.Unix(0, n)
		} else if t, err = time.ParseInLocation("Mon Jan 2 15:04:05 2006", p.Start, time.Local); err != nil {
			continue
		}
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	return first, !first.IsZero()
}
