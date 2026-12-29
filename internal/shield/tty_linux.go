package shield

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

const getAttr, setAttr = syscall.TCGETS, syscall.TCSETS

// openTerminal makes a new terminal, in the given folder.
func openTerminal(ptmx, dir string) (master, slave *os.File, err error) {
	if master, err = os.OpenFile(ptmx, os.O_RDWR|syscall.O_NOCTTY, 0); err != nil {
		return nil, nil, err
	}
	var n uint32
	unlock := 0
	if err = ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err == nil {
		if err = ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&n)); err == nil {
			slave, err = os.OpenFile(dir+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
		}
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}
