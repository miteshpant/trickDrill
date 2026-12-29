package netwatch

import (
	"encoding/binary"
	"net/netip"
)

// tcpRows reads Windows' tables MIB_TCPTABLE_OWNER_PID (24 bytes a row) and
// MIB_TCP6TABLE_OWNER_PID (56).
func tcpRows(b []byte, size int) []Socket {
	if len(b) < 4 {
		return nil
	}
	var out []Socket
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*size <= len(b); i++ {
		r := b[4+i*size:]
		num := func(at int) int { return int(binary.LittleEndian.Uint32(r[at:])) }
		port := func(at int) uint16 { return binary.BigEndian.Uint16(r[at:]) }
		var s Socket
		state := 0
		if size == 24 {
			state, s.PID = num(0), num(20)
			s.Local = netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), port(8))
			s.Remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[12:16])), port(16))
		} else {
			state, s.PID = num(48), num(52)
			s.Local = netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[0:16])).Unmap(), port(20))
			s.Remote = netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[24:40])).Unmap(), port(44))
		}
		switch {
		case state == 2:
			s.Dir, s.Remote = Listen, netip.AddrPort{}
		case state >= 3 && state <= 10 && s.Remote.Port() != 0:
			s.Dir = Out
		default:
			continue
		}
		out = append(out, s)
	}
	return out
}
