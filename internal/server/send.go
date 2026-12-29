package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/report"
	"github.com/miteshpant/trickdrill/internal/state"
)

// Sending is where findings and reports go by themselves. It is read from a
// file that only the server's owner can write, so addresses inside the
// company's network are fine here.
type Sending struct {
	Destinations []*Destination `json:"destinations"`
	Reports      []*Scheduled   `json:"reports"`
	Version      string         `json:"-"`
}

// Destination takes each finding once, in order. After a failure some can
// arrive twice; the number of a finding shows it.
type Destination struct {
	Name      string `json:"name"`
	Type      string `json:"type"` // splunk, syslog, https, s3 or folder
	Address   string `json:"address"`
	Format    string `json:"format"`     // ocsf, cef or jsonl
	SecretEnv string `json:"secret_env"` // name of the variable that holds the token
	KeyEnv    string `json:"key_id_env"` // s3 only
	Region    string `json:"region"`     // s3 only
	CA        string `json:"ca"`         // the company's own authority
	Severity  string `json:"severity"`   // the lowest that is sent
	Network   bool   `json:"network"`    // ordinary connections too

	secret, id string
	tls        *tls.Config
	client     *http.Client
	paused     bool // only for reports
}

// Scheduled is a report made for each day, week or month that has ended.
type Scheduled struct {
	Name         string `json:"name"`
	Every        string `json:"every"`
	To           string `json:"to"`
	Format       string `json:"format"`
	WithoutNames bool   `json:"without_names"`
	Only         bool   `json:"only"` // the destination takes no single findings
}

// LoadSending reads and checks the file.
func LoadSending(path, version string) (*Sending, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &Sending{Version: version}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := s.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func (s *Sending) check() error {
	names := map[string]*Destination{}
	for _, d := range s.Destinations {
		if d.Name == "" || !text(d.Name, 60) || names[d.Name] != nil {
			return errors.New("each destination needs a name of its own")
		}
		names[d.Name] = d
		if err := d.check(); err != nil {
			return fmt.Errorf("%s: %w", d.Name, err)
		}
	}
	seen := map[string]bool{}
	for _, r := range s.Reports {
		if r.Name == "" || !nameRE.MatchString(r.Name) || seen[r.Name] {
			return errors.New("each report needs a plain name of its own")
		}
		seen[r.Name] = true
		if _, _, ok := period(r.Every, time.Now()); !ok {
			return fmt.Errorf("%s: every is day, week or month", r.Name)
		}
		if _, ok := report.Named(r.Format); !ok {
			return fmt.Errorf("%s: no format %q", r.Name, r.Format)
		}
		d := names[r.To]
		if d == nil || d.Type == "splunk" || d.Type == "syslog" {
			return fmt.Errorf("%s: to must name a destination of type https, s3 or folder", r.Name)
		}
		d.paused = d.paused || r.Only
	}
	return nil
}

func (d *Destination) check() error {
	if d.Format == "" {
		if d.Format = "ocsf"; d.Type == "syslog" {
			d.Format = "cef"
		}
	}
	if d.Format != "ocsf" && d.Format != "cef" && d.Format != "jsonl" || d.Type == "splunk" && d.Format == "cef" {
		return errors.New("format is ocsf, cef or jsonl; splunk takes ocsf or jsonl")
	}
	if d.Severity != "" && !slices.Contains(report.Severities, d.Severity) {
		return errors.New("severity is low, medium or high")
	}
	for _, v := range []struct {
		env string
		to  *string
	}{{d.SecretEnv, &d.secret}, {d.KeyEnv, &d.id}} {
		if v.env != "" {
			if *v.to = os.Getenv(v.env); *v.to == "" {
				return fmt.Errorf("the variable %s is not set", v.env)
			}
		}
	}
	d.tls = &tls.Config{MinVersion: tls.VersionTLS12}
	if d.CA != "" {
		b, err := os.ReadFile(d.CA)
		if err != nil {
			return err
		}
		d.tls.RootCAs = x509.NewCertPool()
		if !d.tls.RootCAs.AppendCertsFromPEM(b) {
			return errors.New(d.CA + " holds no certificate")
		}
	}
	d.client = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: d.tls},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if d.Type == "folder" {
		if fi, err := os.Stat(d.Address); err != nil || !fi.IsDir() {
			return errors.New("address must be a folder that exists")
		}
		return nil
	}
	u, err := url.Parse(d.Address)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return errors.New("the address is not usable")
	}
	switch d.Type {
	case "splunk", "https", "s3":
		if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
			return errors.New("the address must start with https://")
		}
		if d.Type == "splunk" && d.secret == "" {
			return errors.New("splunk needs its token: set secret_env")
		}
		if d.Type == "s3" && (d.secret == "" || d.id == "" || d.Region == "" || strings.Trim(u.Path, "/") == "") {
			return errors.New("s3 needs key_id_env, secret_env, region, and an address like https://s3.eu-west-1.amazonaws.com/bucket/folder")
		}
	case "syslog":
		if u.Scheme != "tls" || u.Port() == "" {
			return errors.New("syslog needs an address like tls://siem.example.com:6514; it is never sent unencrypted")
		}
	default:
		return errors.New("type is splunk, syslog, https, s3 or folder")
	}
	return nil
}

func (r *Record) item() report.Item {
	i := report.From(r.Number, r.Received, r.Finding)
	i.Incident = r.Incident
	return i
}

// items are the findings after a number, at most max of them, and the number
// reached: also what the filter left out counts as done.
func (s *Store) items(after, max int, f report.Filter, sees func(string) bool) (out []report.Item, reached int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reached = after
	i := sort.Search(len(s.recs), func(i int) bool { return s.recs[i].Number > after })
	for ; i < len(s.recs) && len(out) < max; i++ {
		r := s.recs[i]
		reached = r.Number
		if r.Laptop == "" || sees != nil && !sees(r.Owner) {
			continue
		}
		if x := r.item(); f.Takes(x) {
			out = append(out, x)
		}
	}
	return out, reached
}

// Send runs until ctx ends.
func (s *Server) Send(ctx context.Context) {
	if s.Sending == nil {
		return
	}
	for _, d := range s.Sending.Destinations {
		if !d.paused {
			go s.feed(ctx, d)
		}
	}
	for {
		for _, r := range s.Sending.Reports {
			if err := s.scheduled(ctx, r); err != nil {
				s.trouble(r.Name, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

func (s *Server) trouble(name string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.troubles == nil {
		s.troubles = map[string]string{}
	}
	if err == nil {
		delete(s.troubles, name)
		return
	}
	if m := err.Error(); s.troubles[name] != m {
		s.troubles[name] = m
		log.Print("send to ", name, ": ", m)
	}
}

func (s *Server) feed(ctx context.Context, d *Destination) {
	wait := time.Second
	for {
		n, err := s.feedOnce(ctx, d)
		if ctx.Err() != nil {
			return
		}
		s.trouble(d.Name, err)
		pause := 2 * time.Second
		switch {
		case err != nil:
			pause, wait = wait, min(2*wait, 5*time.Minute)
		case n > 0:
			pause, wait = 0, time.Second
		default:
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (s *Server) feedOnce(ctx context.Context, d *Destination) (int, error) {
	s.Store.mu.Lock()
	at := s.m.Sent[d.Name]
	lost := s.findings.base.Count - at
	s.Store.mu.Unlock()
	if lost > 0 && at > 0 { // deleted for their age while it was away
		s.Did("TrickDrill", fmt.Sprintf("deleted %d findings for their age before %s took them", lost, d.Name))
	}
	is, reached := s.items(at, 200, report.Filter{Severity: d.Severity, Network: d.Network}, nil)
	if reached == at {
		return 0, nil
	}
	if len(is) > 0 {
		if err := d.send(ctx, is, s.Sending.Version); err != nil {
			return 0, err
		}
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if s.m.Sent == nil {
		s.m.Sent = map[string]int{}
	}
	s.m.Sent[d.Name] = max(reached, s.findings.base.Count)
	return reached - at, s.save()
}

func (d *Destination) send(ctx context.Context, is []report.Item, version string) error {
	r := report.Report{Version: version, Items: is}
	switch d.Type {
	case "splunk":
		var b bytes.Buffer
		for _, i := range is {
			var ev any = i
			kind := "trickdrill:finding"
			if d.Format == "ocsf" {
				ev, kind = report.OCSF(i, version), "trickdrill:ocsf"
			}
			line, err := json.Marshal(map[string]any{"time": float64(i.Time.UnixMilli()) / 1000, "host": i.Laptop, "source": "trickdrill", "sourcetype": kind, "event": ev})
			if err != nil {
				return err
			}
			b.Write(append(line, '\n'))
		}
		return d.post(ctx, "POST", strings.TrimRight(d.Address, "/")+"/services/collector/event", "application/json", "Splunk "+d.secret, b.Bytes(), "")
	case "syslog":
		return d.syslog(ctx, is, version)
	}
	var b bytes.Buffer
	if err := r.Write(&b, d.Format); err != nil {
		return err
	}
	k, _ := report.Named(d.Format)
	first := is[0]
	name := fmt.Sprintf("%s/findings-%09d-%09d%s", first.Received.Format("2006/01/02"), first.Number, is[len(is)-1].Number, strings.TrimPrefix(k.File, "findings"))
	return d.file(ctx, name, k.Type, b.Bytes())
}

// file hands over one file.
func (d *Destination) file(ctx context.Context, name, kind string, b []byte) error {
	switch d.Type {
	case "folder":
		p := filepath.Join(d.Address, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		return state.WriteFile(p, b)
	case "s3":
		return d.s3(ctx, name, kind, b)
	}
	auth := ""
	if d.secret != "" {
		auth = "Bearer " + d.secret
	}
	return d.post(ctx, "POST", d.Address, kind, auth, b, filepath.Base(name))
}

func (d *Destination) post(ctx context.Context, method, to, kind, auth string, b []byte, name string) error {
	req, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", kind)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if name != "" {
		req.Header.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	return d.do(req)
}

func (d *Destination) do(req *http.Request) error {
	res, err := d.client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return err
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	res.Body.Close()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("it answered %d", res.StatusCode)
	}
	return nil
}

// syslog sends RFC 5424 messages over TLS (RFC 5425). The protocol has no
// answer that says a message was stored, so a receiver that fails after taking
// them can lose some.
func (d *Destination) syslog(ctx context.Context, is []report.Item, version string) error {
	u, err := url.Parse(d.Address)
	if err != nil {
		return err
	}
	c, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: d.tls}).DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	level := map[string]int{"high": 2, "medium": 4, "low": 5, "info": 6}
	host, _ := os.Hostname()
	var b bytes.Buffer
	for _, i := range is {
		line := report.CEF(i, version)
		if d.Format != "cef" {
			var one bytes.Buffer
			if err := (report.Report{Version: version, Items: []report.Item{i}}).Write(&one, d.Format); err != nil {
				return err
			}
			line = strings.TrimSpace(one.String())
		}
		m := fmt.Sprintf("<%d>1 %s %s trickdrill - %s - \ufeff%s", 13*8+level[i.Severity], i.Time.Format("2006-01-02T15:04:05.000Z"), nilDash(host), nilDash(i.Kind), line)
		fmt.Fprintf(&b, "%d %s", len(m), m)
	}
	if _, err := c.Write(b.Bytes()); err != nil {
		return err
	}
	// Say that we are done and wait for the other side to close: that it read
	// everything is the most that can be known.
	if t, ok := c.(*tls.Conn); ok {
		if err := t.CloseWrite(); err != nil {
			return err
		}
		t.SetReadDeadline(time.Now().Add(3 * time.Second))
		var end [1]byte
		if _, err := t.Read(end[:]); err != nil && err != io.EOF {
			var n net.Error
			if !errors.As(err, &n) || !n.Timeout() {
				return err
			}
		}
	}
	return nil
}

func nilDash(s string) string {
	s = strings.Map(func(r rune) rune {
		if r > 32 && r < 127 {
			return r
		}
		return -1
	}, s)
	if s == "" {
		return "-"
	}
	return s
}

// s3 puts one object, signed the AWS way (version 4), which other storage
// services take too.
func (d *Destination) s3(ctx context.Context, name, kind string, b []byte) error {
	u, err := url.Parse(strings.TrimRight(d.Address, "/") + "/" + name)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", u.String(), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", kind)
	signS3(req, b, d.id, d.secret, d.Region, time.Now())
	return d.do(req)
}

func signS3(req *http.Request, body []byte, id, secret, region string, now time.Time) {
	now = now.UTC()
	day, at := now.Format("20060102"), now.Format("20060102T150405Z")
	sum := sha256.Sum256(body)
	hashed := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Date", at)
	req.Header.Set("X-Amz-Content-Sha256", hashed)
	names := []string{"host"}
	vals := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		k = strings.ToLower(k)
		names, vals[k] = append(names, k), strings.TrimSpace(v[0])
	}
	sort.Strings(names)
	var head strings.Builder
	for _, n := range names {
		head.WriteString(n + ":" + vals[n] + "\n")
	}
	signed := strings.Join(names, ";")
	var path strings.Builder
	for _, c := range []byte(req.URL.Path) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~/", c) >= 0 {
			path.WriteByte(c)
		} else {
			fmt.Fprintf(&path, "%%%02X", c)
		}
	}
	req.URL.RawPath = path.String()
	canon := sha256.Sum256([]byte(strings.Join([]string{req.Method, path.String(), "", head.String(), signed, hashed}, "\n")))
	scope := day + "/" + region + "/s3/aws4_request"
	k := []byte("AWS4" + secret)
	for _, p := range []string{day, region, "s3", "aws4_request", "AWS4-HMAC-SHA256\n" + at + "\n" + scope + "\n" + hex.EncodeToString(canon[:])} {
		m := hmac.New(sha256.New, k)
		m.Write([]byte(p))
		k = m.Sum(nil)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+id+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(k))
}

// period is the last one that has ended, in UTC. Weeks begin on Monday.
func period(every string, now time.Time) (from, to time.Time, ok bool) {
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	switch every {
	case "day":
		return day.AddDate(0, 0, -1), day, true
	case "week":
		to = day.AddDate(0, 0, -(int(day.Weekday())+6)%7)
		return to.AddDate(0, 0, -7), to, true
	case "month":
		to = day.AddDate(0, 0, 1-day.Day())
		return to.AddDate(0, -1, 0), to, true
	}
	return from, to, false
}

func (s *Server) scheduled(ctx context.Context, r *Scheduled) error {
	from, to, _ := period(r.Every, s.now())
	mark := to.Format("2006-01-02")
	s.Store.mu.Lock()
	done := s.m.Reported[r.Name] >= mark
	s.Store.mu.Unlock()
	if done {
		return nil
	}
	var d *Destination
	for _, x := range s.Sending.Destinations {
		if x.Name == r.To {
			d = x
		}
	}
	b, k, err := s.make(report.Filter{From: from, To: to, Arrived: true}, r.Format, r.WithoutNames, nil)
	if err != nil {
		return err
	}
	name := "reports/" + strings.ReplaceAll(r.Name, " ", "-") + "-" + from.Format("2006-01-02") + strings.TrimPrefix(k.File, "findings")
	if err := d.file(ctx, name, k.Type, b); err != nil {
		return err
	}
	s.trouble(r.Name, nil)
	s.Did("TrickDrill", "sent the report "+r.Name+" for "+from.Format("2006-01-02")+" to "+to.AddDate(0, 0, -1).Format("2006-01-02")+" to "+d.Name)
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if s.m.Reported == nil {
		s.m.Reported = map[string]string{}
	}
	s.m.Reported[r.Name] = mark
	return s.save()
}
