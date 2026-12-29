// Package sys holds what differs between Windows and other systems.
package sys

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

var (
	kernel      = syscall.NewLazyDLL("kernel32.dll")
	lockFileEx  = kernel.NewProc("LockFileEx")
	freeConsole = kernel.NewProc("FreeConsole")
)

// Open opens a file but never follows a link.
func Open(path string, flag int, perm fs.FileMode) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() && !fi.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: errors.New("not an ordinary file")}
	}
	return os.OpenFile(path, flag, perm)
}

// A lock here keeps others from reading what is locked, so one byte far behind
// the end is used.
func lock(f *os.File, flags uintptr) error {
	o := syscall.Overlapped{Offset: 0xfffffff0}
	r, _, err := lockFileEx.Call(f.Fd(), flags, 0, 1, 0, uintptr(unsafe.Pointer(&o)))
	if r == 0 {
		return err
	}
	return nil
}

// Lock waits until nobody else has this file locked.
func Lock(f *os.File) error { return lock(f, 2) }

// TryLock fails at once if somebody has.
func TryLock(f *os.File) error { return lock(f, 2|1) }

// ID tells a file from another that later has the same name.
func ID(fi fs.FileInfo) uint64 {
	if s, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return uint64(s.CreationTime.Nanoseconds())
	}
	return 0
}

// Loose is false: a person's own folder is closed to other users by its access
// list, which the mode does not show.
func Loose(fs.FileInfo) bool { return false }

// Owner is not known here.
func Owner(fs.FileInfo) (uint32, bool) { return 0, false }

// Group makes a program and all it starts end together.
func Group(c *exec.Cmd) {
	c.Cancel = func() error { EndGroup(c); return c.Process.Kill() }
}

// EndGroup ends what it started. Once it has ended itself, that is no longer
// known, and its number may belong to another program.
func EndGroup(c *exec.Cmd) {
	if c.ProcessState != nil {
		return
	}
	exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "taskkill.exe"), "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid)).Run()
}

// Hide closes the window that Windows opens for a program in the background.
func Hide() { freeConsole.Call() }
