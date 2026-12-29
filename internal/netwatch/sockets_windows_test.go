package netwatch

import (
	"net"
	"os"
	"testing"
)

func TestWindowsSockets(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for c, err := l.Accept(); err == nil; c, err = l.Accept() {
			defer c.Close()
		}
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ss, err := Sockets([]int{os.Getpid()})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, s := range ss {
		if s.Local.String() == l.Addr().String() || s.Local.String() == c.LocalAddr().String() {
			seen[s.Dir] = true
		}
	}
	if !seen[Out] || !seen[Listen] {
		t.Fatalf("%+v", ss)
	}
}
