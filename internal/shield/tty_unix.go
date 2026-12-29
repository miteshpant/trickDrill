//go:build linux || darwin

package shield

import (
	"os"
	"syscall"
	"unsafe"
)

func ioctl(f *os.File, op uintptr, arg unsafe.Pointer) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var e syscall.Errno
	if err := c.Control(func(fd uintptr) { _, _, e = syscall.Syscall(syscall.SYS_IOCTL, fd, op, uintptr(arg)) }); err != nil {
		return err
	}
	if e != 0 {
		return e
	}
	return nil
}

func isTerminal(f *os.File) bool {
	var t syscall.Termios
	return ioctl(f, getAttr, unsafe.Pointer(&t)) == nil
}

// raw passes every key on as it is, until undo is called.
func raw(f *os.File) (undo func(), err error) {
	var was syscall.Termios
	if err := ioctl(f, getAttr, unsafe.Pointer(&was)); err != nil {
		return nil, err
	}
	t := was
	t.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	t.Oflag &^= syscall.OPOST
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	t.Cflag &^= syscall.CSIZE | syscall.PARENB
	t.Cflag |= syscall.CS8
	t.Cc[syscall.VMIN], t.Cc[syscall.VTIME] = 1, 0
	if err := ioctl(f, setAttr, unsafe.Pointer(&t)); err != nil {
		return nil, err
	}
	return func() { ioctl(f, setAttr, unsafe.Pointer(&was)) }, nil
}

func sameSize(from, to *os.File) {
	var s [4]uint16
	if ioctl(from, syscall.TIOCGWINSZ, unsafe.Pointer(&s)) == nil {
		ioctl(to, syscall.TIOCSWINSZ, unsafe.Pointer(&s))
	}
}

// Quiet stops a terminal from showing what is typed, and gives the way back.
func Quiet(f *os.File) (func(), error) { return echo(f, false) }

// Loud shows it again.
func Loud(f *os.File) { echo(f, true) }

func echo(f *os.File, on bool) (func(), error) {
	var was syscall.Termios
	if err := ioctl(f, getAttr, unsafe.Pointer(&was)); err != nil {
		return nil, err
	}
	t := was
	if t.Lflag |= syscall.ECHO; !on {
		t.Lflag &^= syscall.ECHO
	}
	if err := ioctl(f, setAttr, unsafe.Pointer(&t)); err != nil {
		return nil, err
	}
	return func() { ioctl(f, setAttr, unsafe.Pointer(&was)) }, nil
}
