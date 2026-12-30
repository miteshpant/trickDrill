//go:build !windows

package proc

import (
	"bytes"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// List returns the current user's programs, by process number.
func List() (map[int]P, error) {
	if runtime.GOOS == "linux" {
		return linux()
	}
	return ps()
}

func linux() (map[int]P, error) {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := map[int]P{}
	var young []int
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		dir := "/proc/" + d.Name()
		var st syscall.Stat_t
		if syscall.Stat(dir, &st) != nil || int(st.Uid) != os.Getuid() {
			continue
		}
		b, err := os.ReadFile(dir + "/stat")
		i := bytes.LastIndexByte(b, ')') // the name before it may hold anything
		if err != nil || i < 0 {
			continue
		}
		f := strings.Fields(string(b[i+1:]))
		if len(f) < 20 {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		c, _ := os.ReadFile(dir + "/cmdline")
		var args []string
		if s := strings.TrimRight(string(c), "\x00"); s != "" {
			args = strings.Split(s, "\x00")
		} else if _, err := os.Readlink(dir + "/exe"); err == nil {
			young = append(young, pid)
		}
		out[pid] = P{PID: pid, PPID: ppid, UID: int(st.Uid), Start: f[19], Args: args}
	}
	if len(young) > 0 { // started this moment: its name is there a moment later
		time.Sleep(2 * time.Millisecond)
	}
	for _, pid := range young {
		c, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		if s := strings.TrimRight(string(c), "\x00"); s != "" {
			p := out[pid]
			p.Args = strings.Split(s, "\x00")
			out[pid] = p
		}
	}
	return out, nil
}

func environment(int) []string { return nil }
