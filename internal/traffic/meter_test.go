package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func straight(*url.URL) (*url.URL, error) { return nil, nil }

func start(t *testing.T, through func(*url.URL) (*url.URL, error)) *Meter {
	m, err := Start(through, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func by(m string) *http.Client {
	u, _ := url.Parse(m)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
}

func echo(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	if r.Header.Get("Proxy-Authorization") != "" {
		http.Error(w, "our password went out", 500)
		return
	}
	w.Write(b[:len(b)/2])
}

func TestMeterCounts(t *testing.T) {
	safe, open := httptest.NewTLSServer(http.HandlerFunc(echo)), httptest.NewServer(http.HandlerFunc(echo))
	defer safe.Close()
	defer open.Close()
	outer := start(t, straight) // the person's own proxy
	chain := func(*url.URL) (*url.URL, error) { return url.Parse(outer.URL()) }
	for name, m := range map[string]*Meter{"straight": start(t, straight), "by a proxy": start(t, chain)} {
		for _, to := range []string{safe.URL, open.URL} {
			r, err := by(m.URL()).Post(to, "text/plain", bytes.NewReader(make([]byte, 200_000)))
			if err != nil {
				t.Fatal(name, err)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if r.StatusCode != 200 || len(b) != 100_000 {
				t.Fatal(name, to, r.StatusCode, len(b))
			}
		}
		ls := m.Lines()
		if len(ls) != 2 {
			t.Fatal(name, ls)
		}
		for _, l := range ls {
			if l.Sent < 200_000 || l.Sent > 215_000 || l.Got < 100_000 || l.Got > 110_000 || l.Times != 1 {
				t.Errorf("%s: %+v", name, l)
			}
		}
	}
}

func TestMeterIsNotForOthers(t *testing.T) {
	reached := false
	far := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer far.Close()
	m := start(t, straight)
	u, _ := url.Parse(m.URL())
	for _, who := range []*url.Userinfo{nil, url.UserPassword("trickdrill", ""), url.UserPassword("trickdrill", strings.Repeat("0", 32))} {
		v := *u
		v.User = who
		r, err := by(v.String()).Get(far.URL)
		if err != nil || r.StatusCode != 407 {
			t.Error(who, r, err)
		}
	}
	if r, err := http.Get("http://" + u.Host + "/"); err != nil || r.StatusCode != 407 {
		t.Error("a page can talk to it", err)
	}
	if reached || len(m.Lines()) != 0 {
		t.Error("passed on")
	}
}

func TestMeterUnreachableAndClosed(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()
	m := start(t, straight)
	if _, err := by(m.URL()).Get("https://" + dead); err == nil {
		t.Error("reached")
	}
	if ls := m.Lines(); len(ls) != 1 || ls[0].Failed != 1 {
		t.Error(ls)
	}
	// A connection that never ends does not outlive the meter.
	hang, _ := net.Listen("tcp", "127.0.0.1:0")
	defer hang.Close()
	u, _ := url.Parse(m.URL())
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q, _ := http.NewRequest("CONNECT", "http://"+hang.Addr().String(), nil)
	p, _ := u.User.Password()
	q.SetBasicAuth(u.User.Username(), p)
	io.WriteString(c, "CONNECT "+hang.Addr().String()+" HTTP/1.1\r\nHost: x\r\nProxy-Authorization: "+q.Header.Get("Authorization")+"\r\n\r\n")
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil || !strings.Contains(string(b), "200") {
		t.Fatal(err, string(b))
	}
	m.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Error("still open")
		}
	}
}

func TestWho(t *testing.T) {
	for host, want := range map[string]string{
		"api.anthropic.com": Vendor, "statsig.anthropic.com": Stats, "http-intake.logs.us5.datadoghq.com": Errors, "o1.ingest.sentry.io": Errors,
		"play.googleapis.com": Stats, "storage.googleapis.com": Unknown, "evil-anthropic.com": Unknown, "anthropic.com.evil.example": Unknown,
		"api.github.com": Code, "10.1.2.3:8080": Own, "192.0.2.1": Unknown, "localhost:3000": Own, "[::1]:99": Own, "API.OpenAI.com:8443": Vendor, "2001:db8::1": Unknown,
	} {
		if _, k := Who(host); k != want {
			t.Error(host, k)
		}
	}
}
