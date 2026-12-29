// Package shield holds everything that blocks. The watcher must never import it;
// a test sees to that.
package shield

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/traffic"
)

// Gate lets through encrypted connections to approved names, and nothing else.
type Gate struct {
	Company string   // whose agent it is, as traffic.Who names it
	Allow   []string // names, *.names, or the word code
	Forbid  []string // wins
}

// Tidy checks a name for the lists, and writes it in one way.
func Tidy(name string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if n == "code" {
		return n, nil
	}
	bare := strings.TrimPrefix(n, "*.")
	if _, err := netip.ParseAddr(bare); err == nil {
		return "", errors.New("give a name, not a number: a number does not say who it is")
	}
	if len(bare) > 253 || !strings.Contains(bare, ".") {
		return "", errors.New("give a full name, like example.com or *.example.com")
	}
	for _, l := range strings.Split(bare, ".") {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", errors.New("give only the name, like example.com or *.example.com")
		}
	}
	if strings.HasPrefix(n, "*.") && strings.Count(bare, ".") == 0 {
		return "", errors.New("that is too wide")
	}
	return n, nil
}

func fits(rule, host string) bool {
	if s, ok := strings.CutPrefix(rule, "*."); ok {
		return strings.HasSuffix(host, "."+s)
	}
	return rule == host
}

// Allowed says whether a name may be reached, by the lists and by whose it is.
func (g Gate) Allowed(host string) bool {
	host, err := Tidy(host)
	if err != nil || host == "code" || strings.HasPrefix(host, "*") {
		return false
	}
	company, kind := traffic.Who(host)
	for _, r := range g.Forbid {
		if fits(r, host) || r == "code" && kind == traffic.Code {
			return false
		}
	}
	for _, r := range g.Allow {
		if fits(r, host) || r == "code" && kind == traffic.Code {
			return true
		}
	}
	return g.Company != "" && company == g.Company && kind == traffic.Vendor
}

// Name is asked first.
func (g Gate) Name(host, port string) bool { return port == "443" && g.Allowed(host) }

// Plain requests can be read and changed on the way.
func (g Gate) Plain() bool { return false }

// Reached refuses a name that leads into the person's own network.
func (g Gate) Reached(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if a = a.Unmap(); !ok || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var notPublic = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2002::/16", "2001::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var errName = errors.New("the connection is not encrypted, or names another address")

// Tunnel reads the start of the encryption, which holds the name of the far end
// in the clear, and lets it go on only if it is the name that was approved.
func (g Gate) Tunnel(host string, from io.Reader) (io.Reader, error) {
	var seen bytes.Buffer
	named := ""
	got := errors.New("got it")
	err := tls.Server(peek{io.TeeReader(io.LimitReader(from, 64<<10), &seen)}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		named = h.ServerName
		return nil, got
	}}).Handshake()
	if !errors.Is(err, got) || !strings.EqualFold(strings.TrimSuffix(named, "."), strings.TrimSuffix(host, ".")) {
		return nil, errName
	}
	return io.MultiReader(&seen, from), nil
}

// peek is a connection that can only be read.
type peek struct{ io.Reader }

func (peek) Write(p []byte) (int, error)      { return len(p), nil } // the refusal goes nowhere
func (peek) Close() error                     { return nil }
func (peek) LocalAddr() net.Addr              { return nil }
func (peek) RemoteAddr() net.Addr             { return nil }
func (peek) SetDeadline(time.Time) error      { return nil }
func (peek) SetReadDeadline(time.Time) error  { return nil }
func (peek) SetWriteDeadline(time.Time) error { return nil }
