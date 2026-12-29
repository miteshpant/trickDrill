package netwatch

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestTCPRows(t *testing.T) {
	le := binary.LittleEndian
	b := make([]byte, 4+3*24)
	le.PutUint32(b, 3)
	row := func(i, state, pid int, lp, rp uint16) {
		r := b[4+i*24:]
		le.PutUint32(r, uint32(state))
		copy(r[4:], []byte{10, 0, 0, 5})
		binary.BigEndian.PutUint16(r[8:], lp)
		copy(r[12:], []byte{192, 0, 2, 1})
		binary.BigEndian.PutUint16(r[16:], rp)
		le.PutUint32(r[20:], uint32(pid))
	}
	row(0, 5, 7, 50000, 443)
	row(1, 2, 8, 80, 0)
	row(2, 11, 0, 50001, 443) // over, and nobody's
	s := tcpRows(b, 24)
	if len(s) != 2 || s[0] != (Socket{7, Out, netip.MustParseAddrPort("10.0.0.5:50000"), netip.MustParseAddrPort("192.0.2.1:443")}) || s[1].Dir != Listen || s[1].Local.Port() != 80 {
		t.Fatalf("%+v", s)
	}
	le.PutUint32(b, 1<<31-1) // a count that is not true
	if s := tcpRows(b, 24); len(s) != 2 {
		t.Fatal(s)
	}
	b6 := make([]byte, 4+56)
	le.PutUint32(b6, 1)
	r := b6[4:]
	copy(r, netip.MustParseAddr("2001:db8::5").AsSlice())
	binary.BigEndian.PutUint16(r[20:], 50000)
	copy(r[24:], netip.MustParseAddr("2001:db8::1").AsSlice())
	binary.BigEndian.PutUint16(r[44:], 443)
	le.PutUint32(r[48:], 5)
	le.PutUint32(r[52:], 9)
	if s := tcpRows(b6, 56); len(s) != 1 || s[0].PID != 9 || s[0].Remote != netip.MustParseAddrPort("[2001:db8::1]:443") {
		t.Fatalf("%+v", s)
	}
	if tcpRows(nil, 24) != nil || len(tcpRows(b6[:30], 56)) != 0 {
		t.Fatal("read behind the end")
	}
}
