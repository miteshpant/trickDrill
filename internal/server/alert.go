package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/miteshpant/trickdrill/internal/state"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

func checkHook(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(raw) > 2000 {
		return errors.New("the alert address must start with https://")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !public(ip) {
		return errors.New("the alert address must be on the internet, not inside your network")
	}
	return nil
}

var notPublic = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32")}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// hookClient can only reach the internet: the check is on the address really
// used, so a name that changes its mind does not help.
func hookClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil || !public(a.Addr()) {
			return errors.New("not an internet address")
		}
		return nil
	}}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Slack gives these three a meaning.
var forSlack = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// Letter is an alert that waits in the data folder until it was accepted.
type Letter struct {
	Text  string    `json:"text"`
	Made  time.Time `json:"made"`
	Next  time.Time `json:"next"`
	Tries int       `json:"tries"`
	Less  bool      `json:"less,omitempty"` // not about a serious finding
}

const (
	maxLetters = 200
	maxLess    = 100 // of these; the other places are kept for serious ones
	andMore    = "More alerts than could be sent. Look at the page.\n"
	letterLife = 7 * 24 * time.Hour
)

// budget is what counts together for the daily limit of alerts from a laptop,
// so that no flood of one thing keeps back another.
func budget(f state.Finding) (class string, most int) {
	if state.Own[f.Kind] || state.ServerOnly[f.Kind] {
		return f.Kind, 5
	}
	if f.Severity == "high" {
		return "high", 30
	}
	return "less serious findings", 10
}

// alertText is what the rules say is worth an alert, or nothing. Call told once
// the alert is stored. urgent says that something serious is among it.
func (s *Store) alertText(l *Laptop, rs []Record, notes []string) (text string, urgent bool, told func()) {
	r := s.m.Rules
	var tell []func()
	told = func() {
		for _, f := range tell {
			f()
		}
	}
	if r.Alert == "" || r.Webhook == "" {
		return "", false, told
	}
	if day := s.now().UTC().Format("2006-01-02"); s.alerts == nil || s.alertDay != day {
		s.alerts, s.alertDay = map[string]int{}, day
	}
	open, last := map[string]bool{}, []string{} // each class counts once for a report
	may := func(class string, most int) bool {
		ok, asked := open[class]
		if !asked {
			k := l.ID + "/" + class
			s.alerts[k]++
			ok = s.alerts[k] <= most
			open[class] = ok
			if s.alerts[k] == most+1 {
				last = append(last, fmt.Sprintf("Laptop %s of %s caused more than %d alerts today (%s). More of these are only on the page.", l.Machine, l.Owner, most, class))
			}
		}
		return ok
	}
	var b strings.Builder
	linked, now := "", map[string]bool{}
	n := 0
	rs = slices.Clone(rs)
	slices.SortStableFunc(rs, func(x, y Record) int { // the serious ones are among those that are named
		return cmp.Compare(state.Rank(y.Severity), state.Rank(x.Severity))
	})
	for _, f := range rs {
		if state.Drill(f.Kind) || f.Severity != "high" && f.Agent != "TrickDrill" && (r.Alert != "medium" || f.Severity != "medium") || r.hides(f.Finding) {
			continue
		}
		in, st := s.incs[f.Incident], step(f.Finding)
		if in != nil && (in.told[st] || now[in.id+st]) { // the same step again
			continue
		}
		if !may(budget(f.Finding)) {
			continue // not told: it may still be tomorrow
		}
		if in != nil {
			now[in.id+st] = true
			tell = append(tell, func() { in.told[st] = true })
		}
		urgent = urgent || f.Severity == "high" || f.Agent == "TrickDrill"
		if n++; n <= 10 {
			fmt.Fprintf(&b, "[%s] %s (owner: %s) %s (%s)\n", strings.ToUpper(f.Severity), f.Agent, f.Owner, f.Says(), f.Basis())
			if f.Incident != "" && f.Incident != linked {
				linked = f.Incident
				fmt.Fprintf(&b, "Incident: %s/incidents/%s\n", s.link, linked)
			}
		}
	}
	if n > 10 {
		fmt.Fprintf(&b, "and %d more\n", n-10)
	}
	for _, u := range append(notes[:len(notes):len(notes)], last...) {
		b.WriteString(u + "\n")
	}
	return b.String(), urgent, told
}

// mail puts an alert in the outbox. always sends it whatever the rules say.
func (s *Store) mail(text string, always, urgent bool) {
	if s.m.Rules.Webhook == "" || s.m.Rules.Alert == "" && !always {
		return
	}
	now := s.now()
	less, last := 0, -1
	for i, x := range s.m.Outbox {
		if x.Less {
			less++
		}
		if x.Less != urgent {
			last = i
		}
	}
	text = strings.TrimRight(text, "\n") + "\n"
	if len(s.m.Outbox) >= maxLetters-1 || !urgent && less >= maxLess-1 {
		// Never dropped without a word: the last one says that there is more.
		if last >= 0 && s.m.Outbox[last].Text == andMore || len(s.m.Outbox) >= maxLetters {
			return
		}
		text = andMore
	}
	s.m.Outbox = append(s.m.Outbox, Letter{Text: text, Made: now, Next: now, Less: !urgent})
	s.dirty = true
	select {
	case s.letters <- struct{}{}:
	default:
	}
}

// AlertState says how many alerts wait, and what the last problem was.
func (s *Store) AlertState() (waiting int, problem string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m.Outbox), s.m.Problem
}

// Alerts sends what is in the outbox until ctx ends.
func (s *Server) Alerts(ctx context.Context) {
	for {
		wait := s.deliver(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.letters:
		case <-time.After(wait):
		}
	}
}

// deliver tries each letter that is due and says when to look again. An alert
// can arrive twice after a crash, but is not lost.
func (s *Server) deliver(ctx context.Context) time.Duration {
	for ctx.Err() == nil {
		s.Store.mu.Lock()
		at, now := -1, s.now()
		wait := time.Minute
		for i, l := range s.m.Outbox {
			if d := l.Next.Sub(now); d <= 0 {
				at = i
				break
			} else {
				wait = min(wait, d)
			}
		}
		if at < 0 {
			s.Store.mu.Unlock()
			return wait
		}
		l, hook := s.m.Outbox[at], s.m.Rules.Webhook
		s.Store.mu.Unlock()
		err := s.sendAlert(ctx, hook, forSlack.Replace("TrickDrill\n"+l.Text)+s.URL)
		if err != nil && ctx.Err() != nil {
			return 0
		}
		s.Store.mu.Lock()
		at = slices.IndexFunc(s.m.Outbox, func(x Letter) bool { return x.Made.Equal(l.Made) && x.Text == l.Text })
		if err == nil {
			s.m.Problem = ""
		} else {
			s.m.Problem = err.Error()
			log.Print("alert: ", err)
		}
		if at >= 0 {
			x := &s.m.Outbox[at]
			x.Tries++
			x.Next = s.now().Add(min(time.Second<<min(2*x.Tries-1, 12), time.Hour))
			if err == nil || s.now().Sub(x.Made) > letterLife {
				if err != nil {
					s.m.Problem = "an alert was given up after a week: " + err.Error()
					s.did("TrickDrill", "gave up on an alert after a week")
				}
				s.m.Outbox = slices.Delete(s.m.Outbox, at, at+1)
			}
		}
		if e := s.save(); e != nil {
			log.Print("save: ", e)
		}
		s.Store.mu.Unlock()
	}
	return 0
}

func (s *Server) sendAlert(ctx context.Context, hook, text string) error {
	if hook == "" {
		return nil
	}
	b, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequestWithContext(ctx, "POST", hook, bytes.NewReader(b))
	if err != nil {
		return errors.New("bad address")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.hook.Do(req)
	if err != nil { // without the address, which works like a password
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
