package server

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miteshpant/trickdrill/internal/state"
)

// Rules are what the company decided. They are data for the server and the
// page; no laptop ever receives them.
type Rules struct {
	// Approved agents. Empty means the company has not decided.
	Approved []string `json:"approved,omitempty"`
	// Quiet destinations: ordinary connections there are not shown. A fake key
	// is always shown, wherever it went.
	Quiet []string `json:"quiet,omitempty"`
	// Alert is the lowest severity that is sent out: high, medium or empty.
	Alert   string `json:"alert,omitempty"`
	Webhook string `json:"webhook,omitempty"`
	// Silence is after how many hours without a word a laptop is reported.
	Silence int `json:"silence,omitempty"`
}

func (r Rules) silence() int {
	if r.Silence == 0 {
		return 72 // a weekend
	}
	return r.Silence
}

// changes says what is different, without the alert address.
func (r Rules) changes(old Rules) string {
	var out []string
	add := func(name, a, b string) {
		if a != b {
			out = append(out, name)
		}
	}
	add("approved agents", strings.Join(r.Approved, "\n"), strings.Join(old.Approved, "\n"))
	add("addresses left out", strings.Join(r.Quiet, "\n"), strings.Join(old.Quiet, "\n"))
	add("alert for: "+r.Alert, r.Alert, old.Alert)
	add("alert address", r.Webhook, old.Webhook)
	add("silence: "+strconv.Itoa(r.silence())+" hours", strconv.Itoa(r.silence()), strconv.Itoa(old.silence()))
	if len(out) == 0 {
		return "nothing"
	}
	return strings.Join(out, ", ")
}

func lines(s string, max int) ([]string, error) {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if !text(l, 120) || len(out) == max {
			return nil, errors.New("use at most 200 lines of 120 characters")
		}
		out = append(out, l)
	}
	return out, nil
}

func parseRules(approved, quiet, alert, hook, silence string, old Rules) (Rules, error) {
	var r Rules
	var err error
	if r.Approved, err = lines(approved, 200); err != nil {
		return r, err
	}
	if r.Quiet, err = lines(quiet, 200); err != nil {
		return r, err
	}
	for _, q := range r.Quiet {
		if _, e1 := netip.ParsePrefix(q); e1 != nil {
			if _, e2 := netip.ParseAddr(q); e2 != nil {
				return r, errors.New(q + " is not an address like 203.0.113.7 or a range like 203.0.113.0/24")
			}
		}
	}
	if alert != "" && alert != "high" && alert != "medium" {
		return r, errors.New("choose when to alert")
	}
	r.Alert = alert
	if silence = strings.TrimSpace(silence); silence != "" {
		if r.Silence, err = strconv.Atoi(silence); err != nil || r.Silence < 1 || r.Silence > 720 {
			return r, errors.New("silence must be 1 to 720 hours")
		}
	}
	switch hook = strings.TrimSpace(hook); hook {
	case "":
		r.Webhook = old.Webhook // never shown, so an empty field means no change
	case "none":
	default:
		if err := checkHook(hook); err != nil {
			return r, err
		}
		r.Webhook = hook
	}
	if r.Alert != "" && r.Webhook == "" {
		return r, errors.New("give the address alerts go to")
	}
	return r, nil
}

// approved says whether an agent may be used here.
func (r Rules) approved(agent string) bool {
	if len(r.Approved) == 0 {
		return true
	}
	for _, a := range r.Approved {
		if strings.EqualFold(a, agent) {
			return true
		}
	}
	return false
}

func (r Rules) hides(f state.Finding) bool {
	if f.Decoy != "" || f.Destination == "" || len(r.Quiet) == 0 {
		return false
	}
	ip, err := netip.ParseAddr(f.Destination)
	if ap, e := netip.ParseAddrPort(f.Destination); e == nil {
		ip, err = ap.Addr(), nil
	}
	if err != nil {
		return false
	}
	for _, q := range r.Quiet {
		if p, err := netip.ParsePrefix(q); err == nil && p.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(q); err == nil && a == ip {
			return true
		}
	}
	return false
}

// Rules returns the current rules.
func (s *Store) Rules() Rules {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Rules
}

// SetRules saves new ones.
func (s *Store) SetRules(r Rules) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.m.Rules
	s.m.Rules = r
	if err := s.save(); err != nil {
		s.m.Rules = old
		return err
	}
	return nil
}
