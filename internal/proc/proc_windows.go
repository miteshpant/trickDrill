package proc

import (
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	ntdll     = syscall.NewLazyDLL("ntdll.dll")
	queryInfo = ntdll.NewProc("NtQueryInformationProcess")
	kernel    = syscall.NewLazyDLL("kernel32.dll")
	readMem   = kernel.NewProc("ReadProcessMemory")
	imageName = kernel.NewProc("QueryFullProcessImageNameW")
)

const (
	limited = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
	full    = 0x0400 // PROCESS_QUERY_INFORMATION
	vmRead  = 0x0010 // PROCESS_VM_READ
)

func userOf(h syscall.Handle) string {
	var t syscall.Token
	if syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &t) != nil {
		return ""
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return ""
	}
	s, _ := u.User.Sid.String()
	return s
}

// List returns the current user's programs, by process number.
func List() (map[int]P, error) {
	now := time.Now().UnixNano()
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snap)
	self, _ := syscall.GetCurrentProcess()
	me := userOf(self)
	out, began := map[int]P{}, map[int]int64{}
	e := syscall.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		pid := int(e.ProcessID)
		h, err := syscall.OpenProcess(limited, false, e.ProcessID)
		if err != nil {
			continue
		}
		var made, x1, x2, x3 syscall.Filetime
		if userOf(h) == me && syscall.GetProcessTimes(h, &made, &x1, &x2, &x3) == nil && made.Nanoseconds() <= now { // later: the number was used again meanwhile
			args := commandLine(h)
			if p := image(h); p != "" { // the real program, not what the command line says
				if len(args) == 0 {
					args = []string{p}
				}
				args[0] = p
			} else if len(args) == 0 {
				args = []string{syscall.UTF16ToString(e.ExeFile[:])}
			}
			args[0] = short(args[0])
			if len(args) > 1 && strings.Contains(args[1], `\`) && !strings.HasPrefix(args[1], "-") {
				args[1] = strings.ReplaceAll(args[1], `\`, "/")
			}
			began[pid] = made.Nanoseconds()
			out[pid] = P{PID: pid, PPID: int(e.ParentProcessID), Start: strconv.FormatInt(made.Nanoseconds(), 10), Args: args}
		}
		syscall.CloseHandle(h)
	}
	for pid, p := range out { // the parent may be gone and its number used again
		if t, ok := began[p.PPID]; ok && t > began[pid] {
			p.PPID = 0
			out[pid] = p
		}
	}
	return out, nil
}

// short writes a program's path as on other systems, without its ending.
func short(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.EqualFold(path.Ext(p), ".exe") {
		p = p[:len(p)-4]
	}
	return p
}

func image(h syscall.Handle) string {
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if r, _, _ := imageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

type unicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

func commandLine(h syscall.Handle) []string {
	var need uint32
	const commandLineInformation = 60
	queryInfo.Call(uintptr(h), commandLineInformation, 0, 0, uintptr(unsafe.Pointer(&need)))
	if need < uint32(unsafe.Sizeof(unicodeString{})) || need > 1<<20 {
		return nil
	}
	buf := make([]uint64, need/8+2) // aligned; the text lies behind the head, in the same piece
	if r, _, _ := queryInfo.Call(uintptr(h), commandLineInformation, uintptr(unsafe.Pointer(&buf[0])), uintptr(need), uintptr(unsafe.Pointer(&need))); r != 0 {
		return nil
	}
	u := (*unicodeString)(unsafe.Pointer(&buf[0]))
	if u.Length == 0 || u.Buffer == nil {
		return nil
	}
	line := append([]uint16{}, unsafe.Slice(u.Buffer, u.Length/2)...)
	line = append(line, 0)
	var n int32
	argv, err := syscall.CommandLineToArgv(&line[0], &n)
	if err != nil {
		return nil
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(argv)))
	var out []string
	for _, a := range unsafe.Slice((**uint16)(unsafe.Pointer(argv)), n) {
		out = append(out, text(a))
	}
	return out
}

func text(p *uint16) string {
	n := 0
	for q := unsafe.Pointer(p); *(*uint16)(q) != 0 && n < 1<<16; n++ {
		q = unsafe.Add(q, 2)
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

func peek(h syscall.Handle, at uintptr, to []byte) bool {
	var n uintptr
	r, _, _ := readMem.Call(uintptr(h), at, uintptr(unsafe.Pointer(&to[0])), uintptr(len(to)), uintptr(unsafe.Pointer(&n)))
	return r != 0 && n == uintptr(len(to))
}

func pointer(h syscall.Handle, at uintptr) uintptr {
	var b [8]byte
	if at == 0 || !peek(h, at, b[:]) {
		return 0
	}
	return uintptr(*(*uint64)(unsafe.Pointer(&b[0])))
}

// environment reads what a program of the same user was started with, where
// Windows keeps it (64-bit only).
func environment(pid int) []string {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return nil
	}
	h, err := syscall.OpenProcess(full|vmRead, false, uint32(pid))
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(h)
	var basic [6]uintptr // the second is the address of the process's own block
	if r, _, _ := queryInfo.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&basic[0])), unsafe.Sizeof(basic), 0); r != 0 {
		return nil
	}
	params := pointer(h, basic[1]+0x20)
	if params == 0 {
		return nil
	}
	at, size := pointer(h, params+0x80), pointer(h, params+0x3f0)
	if at == 0 || size < 4 || size > 1<<20 {
		return nil
	}
	b := make([]uint16, size/2)
	if !peek(h, at, unsafe.Slice((*byte)(unsafe.Pointer(&b[0])), len(b)*2)) {
		return nil
	}
	var out []string
	for len(b) > 0 {
		s := syscall.UTF16ToString(b)
		if s == "" {
			break
		}
		out = append(out, s)
		i := 0
		for i < len(b) && b[i] != 0 {
			i++
		}
		b = b[min(i+1, len(b)):]
	}
	return out
}
