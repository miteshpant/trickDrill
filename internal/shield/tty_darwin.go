package shield

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

const getAttr, setAttr = syscall.TIOCGETA, syscall.TIOCSETA

// openTerminal makes a new terminal.
func openTerminal() (master, slave *os.File, err error) {
	if master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0); err != nil {
		return nil, nil, err
	}
	var name [128]byte
	if err = ioctl(master, syscall.TIOCPTYGRANT, nil); err == nil {
		if err = ioctl(master, syscall.TIOCPTYUNLK, nil); err == nil {
			if err = ioctl(master, syscall.TIOCPTYGNAME, unsafe.Pointer(&name)); err == nil {
				n, _, _ := bytes.Cut(name[:], []byte{0})
				slave, err = os.OpenFile(string(n), os.O_RDWR|syscall.O_NOCTTY, 0)
			}
		}
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}
