//go:build !windows

// Package sys holds what differs between Windows and other systems.
package sys

import (
	"io/fs"
	"os"
	"os/exec"
	"syscall"
)

// Open opens a file but never follows a link or waits at a pipe.
func Open(path string, flag int, perm fs.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, perm)
}

// Lock waits until nobody else has this file locked.
func Lock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }

// TryLock fails at once if somebody has.
func TryLock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }

// ID tells a file from another that later has the same name.
func ID(fi fs.FileInfo) uint64 {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino)
	}
	return 0
}

// Loose says whether other users can open it.
func Loose(fi fs.FileInfo) bool { return fi.Mode().Perm()&0o077 != 0 }

// Owner is the number of the person a file belongs to.
func Owner(fi fs.FileInfo) (uint32, bool) {
	s, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return s.Uid, true
}

// Group makes a program and all it starts end together.
func Group(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
}

// EndGroup ends what it left running.
func EndGroup(c *exec.Cmd) { syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }

// Hide does nothing here.
func Hide() {}
