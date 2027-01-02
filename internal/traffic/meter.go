// Package traffic counts what one program sends to each address. It is a proxy
// on this machine that passes everything on unread: names and amounts only.
package traffic

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Line is one address. Sent and Got include the cost of encryption.
type Line struct {
	Host        string
	Times       int
	Sent, Got   int64
	First, Last time.Time
	Failed      int
	Blocked     int
}

// Gate decides about connections.
type Gate interface {
	// Name says whether an address, as host and port, may be asked for.
	Name(host, port string) bool
	// Plain says whether unencrypted requests are let through.
	Plain() bool
	// Tunnel can look at the start of what is sent before it goes out. It gives
	// back what to send on in its place, or an error to end the connection.
	Tunnel(host string, from io.Reader) (io.Reader, error)
	// Reached is asked about the address that a name led to.
	Reached(ip net.IP) bool
}

type count struct {
	times, failed int
	blocked       int
	sent, got     atomic.Int64
	first, last   time.Time
}

var errNotPublic = errors.New("the name leads to an address inside your network")

// most addresses that are told apart; the others are counted together.
const most = 500

// Meter is the proxy.
type Meter struct {
	// Through is the proxy that the person uses anyway, if any.
	Through func(*url.URL) (*url.URL, error)

	// Gate, if there is one, decides which connections are let through.
	// The watcher sets none; the shield does.
	Gate Gate

	pass  string
	ln    net.Listener
	srv   *http.Server
	plain *http.Transport
	mu    sync.Mutex
	hosts map[string]*count
	open  map[net.Conn]bool
	done  bool
}

// Start listens on this machine only, and serves only who knows the address
// that URL gives.
func Start(through func(*url.URL) (*url.URL, error), gate Gate) (*Meter, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return On(ln, through, gate), nil
}

// On is the same with a port that is open already. It makes its own password.
func On(ln net.Listener, through func(*url.URL) (*url.URL, error), gate Gate) *Meter {
	b := make([]byte, 16)
	rand.Read(b)
	return OnAs(ln, through, gate, hex.EncodeToString(b))
}

// OnAs is On with a chosen password. Use it when the meter is reached across a
// network instead of on localhost, such as from another container, where the
// caller must know the password in advance to hand it to the client.
func OnAs(ln net.Listener, through func(*url.URL) (*url.URL, error), gate Gate, pass string) *Meter {
	m := &Meter{Through: through, Gate: gate, pass: pass, hosts: map[string]*count{}, open: map[net.Conn]bool{}, ln: ln}
	m.plain = &http.Transport{DisableCompression: true, Proxy: func(r *http.Request) (*url.URL, error) { return through(r.URL) }}
	m.srv = &http.Server{Handler: m, ReadHeaderTimeout: 10 * time.Second}
	go m.srv.Serve(m.ln)
	return m
}

// URL is what to set as HTTPS_PROXY.
func (m *Meter) URL() string { return "http://trickdrill:" + m.pass + "@" + m.ln.Addr().String() }

// Close ends every connection.
func (m *Meter) Close() {
	m.srv.Close()
	m.plain.CloseIdleConnections()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.done = true
	for c := range m.open {
		c.Close()
	}
}

// keep notes an open connection, unless the meter was closed.
func (m *Meter) keep(c net.Conn) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done {
		c.Close()
		return false
	}
	m.open[c] = true
	return true
}

func (m *Meter) drop(c net.Conn) { m.mu.Lock(); delete(m.open, c); m.mu.Unlock(); c.Close() }

func (m *Meter) to(host string, may bool) *count {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if h, p, err := net.SplitHostPort(host); err == nil && (p == "443" || p == "80") {
		host = strings.Trim(h, "[]")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.hosts[host]
	if c == nil {
		// One that is let through is always named, however many others were tried.
		if len(m.hosts) >= most && (!may || m.Gate == nil || len(m.hosts) >= 20*most) {
			host = "(others)"
		}
		if c = m.hosts[host]; c == nil {
			c = &count{first: time.Now()}
			m.hosts[host] = c
		}
	}
	c.times++
	c.last = time.Now()
	return c
}

func (m *Meter) block(c *count, w http.ResponseWriter) {
	m.mu.Lock()
	c.blocked++
	m.mu.Unlock()
	if w != nil {
		http.Error(w, "blocked by trickdrill-shield", http.StatusForbidden)
	}
}

func (m *Meter) fail(c *count) { m.mu.Lock(); c.failed++; m.mu.Unlock() }

// Lines gives what was counted so far, the most sent first.
func (m *Meter) Lines() []Line {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Line
	for h, c := range m.hosts {
		out = append(out, Line{h, c.times, c.sent.Load(), c.got.Load(), c.first, c.last, c.failed, c.blocked})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sent != out[j].Sent {
			return out[i].Sent > out[j].Sent
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func (m *Meter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("trickdrill:"+m.pass))
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="trickdrill"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		m.tunnel(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "not a request for a proxy", http.StatusBadRequest)
		return
	}
	c := m.to(r.URL.Host, m.Gate == nil || m.Gate.Plain())
	if m.Gate != nil && !m.Gate.Plain() {
		m.block(c, w)
		return
	}
	q := r.Clone(r.Context())
	q.RequestURI = ""
	for _, h := range []string{"Proxy-Authorization", "Proxy-Connection", "Connection", "Keep-Alive", "Te", "Upgrade"} {
		q.Header.Del(h)
	}
	var head strings.Builder
	q.Header.Write(&head)
	c.sent.Add(int64(len(r.Method) + len(r.URL.RequestURI()) + 12 + head.Len()))
	q.Body = io.NopCloser(&counter{r.Body, &c.sent})
	if r.ContentLength == 0 {
		q.Body = http.NoBody
	}
	res, err := m.plain.RoundTrip(q)
	if err != nil {
		m.fail(c)
		http.Error(w, "trickdrill: could not reach the address", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	for k, v := range res.Header {
		if k != "Connection" && k != "Keep-Alive" && k != "Transfer-Encoding" {
			w.Header()[k] = v
		}
	}
	w.WriteHeader(res.StatusCode)
	body := &counter{res.Body, &c.got}
	b := make([]byte, 32<<10)
	for {
		n, err := body.Read(b)
		if _, e := w.Write(b[:n]); e != nil || err != nil {
			return
		}
		http.NewResponseController(w).Flush() // answers can come bit by bit
	}
}

type counter struct {
	io.Reader
	n *atomic.Int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (m *Meter) tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "no port", http.StatusBadRequest)
		return
	}
	may := m.Gate == nil || m.Gate.Name(host, port)
	c := m.to(r.Host, may)
	if !may {
		m.block(c, w)
		return
	}
	far, err := m.dial(r.Context(), r.Host)
	if err != nil {
		m.fail(c)
		http.Error(w, "trickdrill: could not reach the address", http.StatusBadGateway)
		return
	}
	if !m.keep(far) {
		return
	}
	defer m.drop(far)
	near, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	near.SetDeadline(time.Time{})
	if !m.keep(near) {
		return
	}
	defer m.drop(near)
	if _, err := io.WriteString(near, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	var both sync.WaitGroup
	pass := func(to net.Conn, from io.Reader, n *atomic.Int64) {
		_, err := io.Copy(to, &counter{from, n})
		if h, ok := to.(interface{ CloseWrite() error }); ok && err == nil {
			h.CloseWrite() // the other way can still be busy
			return
		}
		near.Close()
		far.Close()
	}
	out := io.Reader(buf.Reader)
	if m.Gate != nil {
		near.SetReadDeadline(time.Now().Add(20 * time.Second))
		if out, err = m.Gate.Tunnel(host, out); err != nil {
			m.block(c, nil)
			return
		}
		near.SetReadDeadline(time.Time{})
	}
	both.Go(func() { pass(far, out, &c.sent) })
	both.Go(func() { pass(near, far, &c.got) })
	both.Wait()
	m.mu.Lock()
	c.last = time.Now()
	m.mu.Unlock()
}

// dial reaches the address, by the person's own proxy if there is one.
func (m *Meter) dial(ctx context.Context, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 20 * time.Second}
	reach := &net.Dialer{Timeout: 20 * time.Second}
	if m.Gate != nil {
		reach.Control = func(_, to string, _ syscall.RawConn) error { // after the name was looked up
			h, _, err := net.SplitHostPort(to)
			if h, _, _ = strings.Cut(h, "%"); err != nil || !m.Gate.Reached(net.ParseIP(h)) {
				return errNotPublic
			}
			return nil
		}
	}
	up, err := m.Through(&url.URL{Scheme: "https", Host: addr})
	if err != nil {
		return nil, err
	}
	if up == nil {
		return reach.DialContext(ctx, "tcp", addr)
	}
	host := up.Host
	if up.Port() == "" {
		host = net.JoinHostPort(up.Hostname(), map[string]string{"https": "443"}[up.Scheme]+map[string]string{"http": "80"}[up.Scheme])
	}
	var c net.Conn
	switch up.Scheme {
	case "http":
		c, err = d.DialContext(ctx, "tcp", host)
	case "https":
		c, err = (&tls.Dialer{NetDialer: d}).DialContext(ctx, "tcp", host)
	default:
		return nil, errors.New("only http and https proxies are supported")
	}
	if err != nil {
		return nil, err
	}
	q := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if up.User != nil {
		p, _ := up.User.Password()
		q.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(up.User.Username()+":"+p)))
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	if err = q.Write(c); err == nil {
		var res *http.Response
		if res, err = http.ReadResponse(br, q); err == nil && res.StatusCode != 200 {
			err = fmt.Errorf("the proxy answered %d", res.StatusCode)
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return &early{c, br}, nil
}

// early gives first what came together with the proxy's answer.
type early struct {
	net.Conn
	r *bufio.Reader
}

func (e *early) Read(p []byte) (int, error) { return e.r.Read(p) }

func (e *early) CloseWrite() error {
	if h, ok := e.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return e.Conn.Close()
}
