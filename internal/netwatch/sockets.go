// Package netwatch ties network connections to the AI agent that made them.
package netwatch

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Directions.
const (
	Out    = "out"
	In     = "in"
	Listen = "listen"
	// Unlisted is not a connection: a program was seen to act like an agent.
	Unlisted = "unlisted"
)

// Socket is one open connection or port.
type Socket struct {
	PID           int
	Dir           string
	Local, Remote netip.AddrPort
}

// Sockets lists what these programs have open.
func Sockets(pids []int) ([]Socket, error) {
	if len(pids) == 0 {
		return nil, nil
	}
	switch runtime.GOOS {
	case "linux":
		return linux(pids)
	case "windows":
		return windows(pids)
	}
	return lsof(pids)
}

func linux(pids []int) ([]Socket, error) {
	table := map[string]Socket{} // by inode
	listening := map[uint16]bool{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile("/proc/net/" + name)
		if err != nil {
			continue // for example no IPv6 here
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 {
				continue
			}
			l, ok1 := hexAddr(f[1])
			r, ok2 := hexAddr(f[2])
			if !ok1 || !ok2 {
				continue
			}
			s := Socket{Dir: Out, Local: l, Remote: r}
			if strings.HasPrefix(name, "tcp") && f[3] == "0A" {
				s.Dir = Listen
				listening[l.Port()] = true
			} else if r.Port() == 0 {
				continue // a UDP socket that talks to nobody in particular
			}
			table[f[9]] = s
		}
	}
	var out []Socket
	for _, pid := range pids {
		dir := "/proc/" + strconv.Itoa(pid) + "/fd"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue // it just ended
		}
		seen := map[string]bool{}
		for _, fd := range fds {
			t, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil || !strings.HasPrefix(t, "socket:[") {
				continue
			}
			s, ok := table[t[8:len(t)-1]]
			if !ok || seen[t] {
				continue
			}
			seen[t] = true
			s.PID = pid
			if s.Dir == Out && listening[s.Local.Port()] {
				s.Dir = In
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// hexAddr reads the kernel's form: address in 32-bit little-endian groups.
func hexAddr(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(a)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || err2 != nil || len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	ip, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), true
}

func lsof(pids []int) ([]Socket, error) {
	var ids []string
	for _, p := range pids {
		ids = append(ids, strconv.Itoa(p))
	}
	path := "/usr/sbin/lsof"
	if _, err := os.Stat(path); err != nil {
		path = "/usr/bin/lsof"
	}
	cmd := exec.Command(path, "-nP", "-w", "-a", "-p", strings.Join(ids, ","), "-i", "-F", "pPnT")
	b, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) { // it also "fails" when it finds nothing
		return nil, err
	}
	return parseLsof(string(b)), nil
}

func parseLsof(s string) []Socket {
	var out []Socket
	pid := 0
	listening := map[uint16]bool{}
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(v)
		case 'n':
			l, r, conn := strings.Cut(v, "->")
			la, ok := parseAddr(l)
			if !ok {
				continue
			}
			if !conn {
				out = append(out, Socket{PID: pid, Dir: "bound", Local: la})
				continue
			}
			if ra, ok := parseAddr(r); ok {
				out = append(out, Socket{PID: pid, Dir: Out, Local: la, Remote: ra})
			}
		case 'T':
			if v == "ST=LISTEN" && len(out) > 0 && out[len(out)-1].Dir == "bound" {
				out[len(out)-1].Dir = Listen
				listening[out[len(out)-1].Local.Port()] = true
			}
		}
	}
	keep := out[:0]
	for _, x := range out {
		if x.Dir == Out && listening[x.Local.Port()] {
			x.Dir = In
		}
		if x.Dir != "bound" {
			keep = append(keep, x)
		}
	}
	return keep
}

func parseAddr(s string) (netip.AddrPort, bool) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "*:"); ok {
		s = "0.0.0.0:" + rest
	}
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return a, false
	}
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()), true
}
