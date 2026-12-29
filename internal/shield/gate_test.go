package shield

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/traffic"
)

func TestNames(t *testing.T) {
	g := Gate{Company: "Anthropic", Allow: []string{"docs.example.com", "*.wide.example"}, Forbid: []string{"bad.wide.example"}}
	for host, want := range map[string]bool{
		"api.anthropic.com": true, "API.Anthropic.com.": true, "statsig.anthropic.com": false, "sentry.io": false, "api.openai.com": false,
		"docs.example.com": true, "x.docs.example.com": false, "a.wide.example": true, "wide.example": false, "bad.wide.example": false,
		"api.anthropic.com.evil.example": false, "evil-anthropic.com": false, "github.com": false, "160.79.104.10": false, "[::1]": false, "localhost": false,
		"api.anthropic.com@evil.example": false, "api.anthropic.com\x00.evil.example": false, "аpi.anthropic.com": false, "": false, "code": false, "*.anthropic.com": false,
	} {
		if g.Name(host, "443") != want {
			t.Errorf("%q", host)
		}
		if g.Name(host, "22") {
			t.Errorf("%q on another port", host)
		}
	}
	if (Gate{}).Allowed("api.anthropic.com") || !(Gate{Allow: []string{"code"}}).Allowed("github.com") || (Gate{Allow: []string{"code"}, Forbid: []string{"code"}}).Allowed("github.com") {
		t.Error("lists")
	}
	for _, bad := range []string{"", "com", "*.com", "*", "https://x.example", "x.example/a", "1.2.3.4", "a..b", "*.*.example.com", "x.example:443"} {
		if n, err := Tidy(bad); err == nil {
			t.Errorf("accepted %q as %q", bad, n)
		}
	}
}

func TestReached(t *testing.T) {
	for ip, want := range map[string]bool{"160.79.104.10": true, "2607:6bc0::10": true, "127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false, "64:ff9b::a00:1": false, "": false} {
		if (Gate{}).Reached(net.ParseIP(ip)) != want {
			t.Error(ip)
		}
	}
}

// near leads every name to the test's own server, as a proxy of the person would.
func gated(t *testing.T, g Gate) (*traffic.Meter, *bool) {
	hit := new(bool)
	far := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hit = true
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := net.Dial("tcp", far.Listener.Addr().String())
		if err != nil {
			return
		}
		n, b, _ := http.NewResponseController(w).Hijack()
		io.WriteString(n, "HTTP/1.1 200 ok\r\n\r\n")
		go func() { io.Copy(c, b); c.Close() }()
		io.Copy(n, c)
		n.Close()
	}))
	m, err := traffic.Start(func(*url.URL) (*url.URL, error) { return url.Parse(outer.URL) }, g)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(); outer.CloseClientConnections(); far.CloseClientConnections() })
	return m, hit
}

func TestOnlyTheApprovedNamePasses(t *testing.T) {
	m, hit := gated(t, Gate{Company: "Anthropic"})
	u, _ := url.Parse(m.URL())
	do := func(connect, sni string) error {
		d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, ServerName: sni}}
		c, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "CONNECT "+connect+" HTTP/1.1\r\nHost: "+connect+"\r\nProxy-Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.String()))+"\r\n\r\n")
		r, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, 1<<10)), nil)
		if err != nil {
			return err
		}
		if r.StatusCode != 200 {
			return http.ErrNotSupported
		}
		x := tls.Client(c, d.Config)
		if err := x.HandshakeContext(context.Background()); err != nil {
			return err
		}
		io.WriteString(x, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		_, err = io.ReadAll(x)
		return err
	}
	if err := do("api.anthropic.com:443", "api.anthropic.com"); err != nil || !*hit {
		t.Fatal(err, *hit)
	}
	*hit = false
	for _, x := range [][2]string{{"api.anthropic.com:443", "evil.example"}, {"api.anthropic.com:443", ""}, {"evil.example:443", "api.anthropic.com"}, {"api.anthropic.com:80", "api.anthropic.com"}} {
		if err := do(x[0], x[1]); err == nil {
			t.Error("passed", x)
		}
	}
	// Not encrypted at all, by either way.
	pc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	if r, err := pc.Get("http://api.anthropic.com/"); err != nil || r.StatusCode != 403 {
		t.Error("plain", err)
	}
	for i := range 600 { // many others do not hide one that is let through
		do(fmt.Sprintf("x%d.example:443", i), "x")
	}
	*hit = false
	if err := do("mcp-proxy.anthropic.com:443", "mcp-proxy.anthropic.com"); err != nil || !*hit {
		t.Error("approved", err)
	}
	named := false
	for _, l := range m.Lines() {
		named = named || l.Host == "mcp-proxy.anthropic.com" && l.Blocked == 0
	}
	if *hit = false; !named {
		t.Error("an approved address is not named")
	}
	if *hit {
		t.Error("something arrived")
	}
	blocked := 0
	for _, l := range m.Lines() {
		blocked += l.Blocked
	}
	if blocked != 605 {
		t.Error(blocked, m.Lines())
	}
}

func TestStartOfEncryptionIsNotLost(t *testing.T) {
	for _, junk := range []string{"", "GET / HTTP/1.1\r\n\r\n", strings.Repeat("\x16\x03\x01\xff\xff", 40000), "\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"} {
		if _, err := (Gate{}).Tunnel("a.example", strings.NewReader(junk)); err == nil {
			t.Errorf("%.20q", junk)
		}
	}
}
