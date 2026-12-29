package netwatch

import (
	"fmt"
	"slices"
	"syscall"
	"unsafe"
)

var tcpTable = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// windows reads the system's list of TCP connections. For UDP it does not say
// who is at the other end, so UDP is left out.
func windows(pids []int) ([]Socket, error) {
	var out []Socket
	for _, v := range []struct {
		family uintptr
		size   int
	}{{syscall.AF_INET, 24}, {syscall.AF_INET6, 56}} {
		var b []byte
		n := uint32(64 << 10)
		for try := 0; ; try++ {
			b = make([]byte, n)
			const allWithOwner = 5
			r, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, v.family, allWithOwner, 0)
			if r == 0 {
				break
			}
			if r != uintptr(syscall.ERROR_INSUFFICIENT_BUFFER) || try == 5 {
				return nil, fmt.Errorf("the list of connections could not be read (%d)", r)
			}
			n += 16 << 10 // it can grow in between
		}
		out = append(out, tcpRows(b, v.size)...)
	}
	listening := map[[2]int]bool{}
	for _, s := range out {
		if s.Dir == Listen {
			listening[[2]int{s.PID, int(s.Local.Port())}] = true
		}
	}
	keep := out[:0]
	for _, s := range out {
		if !slices.Contains(pids, s.PID) {
			continue
		}
		if s.Dir == Out && listening[[2]int{s.PID, int(s.Local.Port())}] {
			s.Dir = In
		}
		keep = append(keep, s)
	}
	return keep, nil
}
