// Package server collects findings from laptops and shows them.
package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/sys"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// Laptop is one computer that joined.
type Laptop struct {
	ID       string               `json:"id"`
	Owner    string               `json:"owner"`
	Machine  string               `json:"machine"`
	Token    string               `json:"token_hash"`
	Joined   time.Time            `json:"joined"`
	Seen     time.Time            `json:"seen"`
	Removed  bool                 `json:"removed,omitempty"`
	Agents   []wire.Agent         `json:"agents,omitempty"`
	FakeKeys int                  `json:"fake_keys"`
	Mark     string               `json:"mark,omitempty"`         // of its last report; a copy of its identity cannot keep up
	Resting  bool                 `json:"resting,omitempty"`      // it said that it was stopped
	Silent   bool                 `json:"silent,omitempty"`       // told already
	Last     string               `json:"last,omitempty"`         // what the last report held
	Loose    bool                 `json:"loose,omitempty"`        // its next report need not follow the last
	Old      map[string]time.Time `json:"old_canaries,omitempty"` // fake keys that were replaced, and when
	Canaries []string             `json:"canaries,omitempty"`     // hashes of its fake keys that call here
	By       string               `json:"by,omitempty"`           // the roll-out key it joined with; then the owner is what the laptop said
	Version  string               `json:"version,omitempty"`
	System   string               `json:"system,omitempty"`
	Shield   *wire.Shield         `json:"shield,omitempty"`  // nil: not known
	Refused  int                  `json:"refused,omitempty"` // findings that made no sense here
}

type code struct {
	Owner   string    `json:"owner"`
	Expires time.Time `json:"expires"`
}

// Record is one finding as the server keeps it.
type Record struct {
	Number   int       `json:"-"` // its place in the history; never changes
	Laptop   string    `json:"laptop"`
	Received time.Time `json:"received"`
	Incident string    `json:"incident,omitempty"`
	Follows  string    `json:"follows,omitempty"` // the closed incident before it
	state.Finding
}

type meta struct {
	Admin    string             `json:"admin_hash"`
	Laptops  map[string]*Laptop `json:"laptops"`
	Codes    map[string]code    `json:"codes"` // by hash
	Rules    Rules              `json:"rules"`
	Told     map[string]bool    `json:"told,omitempty"` // unapproved agents already alerted, by laptop
	Outbox   []Letter           `json:"outbox,omitempty"`
	Problem  string             `json:"alert_problem,omitempty"`
	Keys     []Key              `json:"keys,omitempty"`
	Sent     map[string]int     `json:"sent,omitempty"`     // how far each destination is
	Reported map[string]string  `json:"reported,omitempty"` // the last period each report was made for
	People   map[string]*Person `json:"people,omitempty"`   // by lower-case name
	Enrol    []Enrol            `json:"enrol,omitempty"`
	// Directory is the hash of the token for the company's directory.
	Directory string `json:"directory,omitempty"`
	Keep      int    `json:"keep_days,omitempty"` // chosen when the folder was made

	Chained          bool   `json:"chained"`
	Broken           string `json:"broken,omitempty"` // until someone accepts it
	Running          bool   `json:"running,omitempty"`
	Base, Head       Mark   // of findings.jsonl
	ActionBase, Done Mark   // of actions.jsonl
}

// Store is the server's data folder.
type Store struct {
	mu       sync.Mutex
	dir      string
	lock     *os.File
	key      ed25519.PrivateKey
	findings *chain
	actions  *chain
	acts     []Action
	started  time.Time
	letters  chan struct{} // there is something in the outbox
	m        meta
	recs     []Record
	have     map[string]bool
	tokens   map[string]string // laptop by token hash, to find it fast; the laptop decides
	now      func() time.Time
	dirty    bool

	incs     map[string]*incident
	incsOf   map[string][]string // by laptop, the oldest first
	alerts   map[string]int      // of today, by laptop
	alertDay string
	link     string // of the page, for alerts
}

const codeLife = 24 * time.Hour

// KeepDays is how long a new server keeps findings if nobody says otherwise.
const KeepDays = 180

// Keep is how long this one keeps them; 0 is forever.
func (s *Store) Keep() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Keep
}

// limit is the most findings of one class from one laptop in a day. Each kind
// of news about TrickDrill itself is a class of its own, so that no flood of
// others pushes it out.
func limit(f state.Finding) (class string, most int) {
	switch {
	case f.Kind == "used":
		return "used", 50 // a stranger can cause these
	case state.Shield[f.Kind]:
		return f.Kind, 100
	case state.Own[f.Kind]:
		return f.Kind, 50
	case state.Drill(f.Kind):
		return "drills", 2000
	case f.Severity == "high":
		return "high", 5000
	case f.Severity == "medium":
		return "medium", 1000
	}
	return f.Severity, 500
}

func secret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// Open loads the folder. token, the first administrator's, is set only the
// first time.
func Open(dir string, now func() time.Time) (s *Store, token string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	if fi, err := os.Stat(dir); err != nil {
		return nil, "", err
	} else if sys.Loose(fi) {
		return nil, "", fmt.Errorf("%s can be opened by other users; run: chmod 700 %s", dir, dir)
	}
	s = &Store{dir: dir, now: now, have: map[string]bool{}, letters: make(chan struct{}, 1)}
	if s.lock, err = os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, "", err
	}
	if sys.TryLock(s.lock) != nil {
		s.lock.Close()
		return nil, "", errors.New("another server is using this folder")
	}
	opened := s
	defer func() {
		if err != nil {
			opened.Close()
		}
	}()
	b, err := os.ReadFile(filepath.Join(dir, "server.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, err := os.Stat(filepath.Join(dir, "findings.jsonl")); err == nil {
			return nil, "", errors.New("server.json is missing but findings are there; restore it from a backup")
		}
		token = "tdu_" + secret(32)
		s.m.Admin, s.m.Chained, s.m.Keep = hash(token), true, KeepDays
	case err != nil:
		return nil, "", err
	default:
		if err := json.Unmarshal(b, &s.m); err != nil || s.m.Admin == "" {
			return nil, "", fmt.Errorf("server.json is damaged; restore it from a backup (%v)", err)
		}
	}
	if s.m.Laptops == nil {
		s.m.Laptops = map[string]*Laptop{}
	}
	if s.m.Codes == nil {
		s.m.Codes = map[string]code{}
	}
	if s.key, err = loadKey(dir); err != nil {
		return nil, "", err
	}
	if err := s.loadHistory(); err != nil {
		return nil, "", err
	}
	return s, token, nil
}

func (s *Store) loadHistory() error {
	path := filepath.Join(s.dir, "findings.jsonl")
	if !s.m.Chained { // written by a version before the chain
		if err := s.addChain(path); err != nil {
			return err
		}
	}
	var err error
	if err = errors.Join(skipTo(path, s.m.Base), skipTo(filepath.Join(s.dir, "actions.jsonl"), s.m.ActionBase)); err != nil {
		return err
	}
	var bad, bad2 string
	gone := map[Mark]bool{}
	s.actions, bad2, err = openChain(filepath.Join(s.dir, "actions.jsonl"), s.m.ActionBase, s.m.Done, nil, func(raw []byte) error {
		var a Action
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		for _, e := range a.Erased {
			gone[e] = true
		}
		s.acts = append(s.acts, a)
		return nil
	})
	if err != nil {
		return err
	}
	var last time.Time
	s.findings, bad, err = openChain(path, s.m.Base, s.m.Head, gone, func(raw []byte) error {
		var rec Record
		if raw != nil {
			if err := json.Unmarshal(raw, &rec); err != nil {
				return err
			}
		}
		rec.Number = s.m.Base.Count + len(s.recs) + 1
		if rec.Laptop == "" { // erased
			rec.Received = last
		} else {
			last = rec.Received
			s.have[rec.Laptop+"/"+rec.ID] = true
		}
		s.recs = append(s.recs, rec)
		return nil
	})
	if err != nil {
		return err
	}
	if bad == "" {
		var left []Mark // a crash can have come between saying it and doing it
		for m := range gone {
			if i := m.Count - s.m.Base.Count - 1; i >= 0 && i < len(s.recs) && s.recs[i].Laptop != "" {
				left = append(left, m)
				r := s.recs[i]
				delete(s.have, r.Laptop+"/"+r.ID)
				s.recs[i] = Record{Number: r.Number, Received: r.Received}
			}
		}
		if err := s.findings.empty(left); err != nil {
			return err
		}
	}
	if bad == "" {
		bad = bad2
	}
	if bad == "" && s.m.Base.Count > 0 && !slices.ContainsFunc(s.acts, func(a Action) bool { return a.Begins != nil && *a.Begins == s.m.Base }) {
		bad = "older findings are missing, and no action says that they were deleted"
	}
	s.regroup()
	s.started = s.now()
	if s.m.Running { // not closed well, or a backup of a running server: what laptops sent last may be missing
		for _, l := range s.m.Laptops {
			l.Loose = true
		}
	}
	s.m.Running = true
	if bad != "" && s.m.Broken != bad {
		s.m.Broken = bad
		if err := s.did("TrickDrill", "found the history changed: "+bad); err != nil {
			return err
		}
		s.mail("The server's history was changed from outside: "+bad, true)
	}
	return s.save()
}

// addChain rewrites an old file once.
func (s *Store) addChain(path string) error {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var buf bytes.Buffer
	var head Mark
	for i, line := range bytes.SplitAfter(b, []byte("\n")) {
		if !bytes.HasSuffix(line, []byte("\n")) {
			break
		}
		var l link
		if json.Unmarshal(line, &l) == nil && l.Chain != "" {
			buf.Reset() // done before, but server.json was not saved
			buf.Write(b)
			break
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("findings.jsonl is damaged at line %d: %v", i+1, err)
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		head = Mark{head.Count + 1, next(head.Hash, raw)}
		out, err := json.Marshal(link{Chain: head.Hash, Rec: raw})
		if err != nil {
			return err
		}
		buf.Write(append(out, '\n'))
	}
	if err := state.WriteFile(path, buf.Bytes()); err != nil {
		return err
	}
	s.m.Chained = true
	return nil
}

// known is how many entries there ever were, so that no number is used twice.
func known(c *chain, s *Store) int {
	if c == s.findings {
		return s.m.Head.Count
	}
	return s.m.Done.Count
}

// AcceptHistory starts the chain anew over what is there. That it was done
// stays in the history.
func (s *Store) AcceptHistory() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m.Broken == "" {
		return errors.New("nothing is wrong with the history")
	}
	why, first := s.m.Broken, s.findings.base.Count
	redo := func(c *chain, recs []any) error {
		os.Rename(c.path, c.path+".changed-"+s.now().UTC().Format("20060102-150405"))
		n, _, err := openChain(c.path, Mark{Count: max(c.head.Count, known(c, s))}, Mark{}, nil, func([]byte) error { return nil })
		if err != nil {
			return err
		}
		c.f.Close()
		*c = *n
		return c.add(recs...)
	}
	var fs, as []any
	for _, r := range s.recs {
		fs = append(fs, r)
	}
	for _, a := range s.acts {
		as = append(as, a)
	}
	if err := errors.Join(redo(s.findings, fs), redo(s.actions, as)); err != nil {
		return err
	}
	s.m.Base, s.m.ActionBase, s.m.Broken = s.findings.base, s.actions.base, ""
	s.recs = slices.Clone(s.recs) // a page may be reading the old list
	for i := range s.recs {
		s.recs[i].Number = s.m.Base.Count + i + 1
	}
	for name, n := range s.m.Sent { // what each destination had, under the new numbers
		s.m.Sent[name] = s.m.Base.Count + min(max(n-first, 0), len(s.recs))
	}
	begins := s.m.Base
	if err := s.note(Action{Time: s.now().UTC(), Who: "server owner", What: "accepted the changed history: " + why, Begins: &begins}); err != nil {
		return err
	}
	return s.save()
}

// Action is something an administrator, or the server itself, did.
type Action struct {
	Time time.Time `json:"time"`
	Who  string    `json:"who"`
	What string    `json:"what"`
	// Begins is where the findings begin after older ones were deleted.
	Begins *Mark `json:"begins,omitempty"`
	// Erased are findings whose content was deleted for good.
	Erased []Mark `json:"erased,omitempty"`
	// Closes is an incident that was looked at, and Why how it ended.
	Closes string `json:"closes,omitempty"`
	Why    string `json:"why,omitempty"`
}

// Did records an action.
func (s *Store) Did(who, what string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.did(who, what)
}

func (s *Store) did(who, what string) error {
	return s.note(Action{Time: s.now().UTC(), Who: who, What: what})
}

func (s *Store) note(a Action) error {
	if err := s.actions.add(a); err != nil {
		return err
	}
	s.acts = append(s.acts, a)
	s.dirty = true
	return nil
}

// Actions returns the newest first, and what is wrong with the history.
func (s *Store) Actions(max int) ([]Action, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Action
	for i := len(s.acts) - 1; i >= 0 && len(out) < max; i-- {
		out = append(out, s.acts[i])
	}
	return out, s.m.Broken
}

// Close writes what is left and frees the folder.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	s.m.Running = false
	if s.m.Admin != "" && s.findings != nil && s.actions != nil {
		err = s.save()
	}
	for _, c := range []*chain{s.findings, s.actions} {
		if c != nil {
			c.f.Close()
		}
	}
	s.lock.Close()
	return err
}

func (s *Store) save() error {
	s.m.Head, s.m.Done = s.findings.head, s.actions.head
	b, err := json.MarshalIndent(s.m, "", " ")
	if err != nil {
		return err
	}
	if err := state.WriteFile(filepath.Join(s.dir, "server.json"), b); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

// Flush saves when laptops were last seen.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.save()
}

// NewCode makes a one-time code for a person's laptop.
func (s *Store) NewCode(owner string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for h, c := range s.m.Codes {
		if now.After(c.Expires) {
			delete(s.m.Codes, h)
		}
	}
	if len(s.m.Codes) >= 1000 {
		return "", errors.New("1,000 codes are waiting to be used")
	}
	c := secret(15)
	s.m.Codes[hash(c)] = code{owner, now.Add(codeLife)}
	return c, s.save()
}

// Join uses up a code.
func (s *Store) Join(c, machine string) (*wire.JoinReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := hash(strings.ToLower(strings.TrimSpace(c)))
	k, ok := s.m.Codes[h]
	if !ok || s.now().After(k.Expires) {
		return nil, errors.New("no such code")
	}
	token := secret(32)
	l := &Laptop{ID: secret(10), Owner: k.Owner, Machine: machine, Token: hash(token), Joined: s.now(), Seen: s.now()}
	delete(s.m.Codes, h)
	s.m.Laptops[l.ID] = l
	if err := s.save(); err != nil {
		s.m.Codes[h] = k
		delete(s.m.Laptops, l.ID)
		return nil, err
	}
	return &wire.JoinReply{Laptop: l.ID, Token: token, Owner: l.Owner}, nil
}

// Remove shuts a laptop out. Its findings stay.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.m.Laptops[id]
	if l == nil {
		return errors.New("no such laptop")
	}
	l.Removed, l.Token = true, ""
	return s.save()
}

// Report stores what a laptop sent, or fails if the token is not valid. full
// says how many findings the day's limit kept out.
func (s *Store) Report(token string, r wire.Report) (reply wire.ReportReply, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.byToken(token)
	if l == nil {
		return reply, errToken
	}
	was, before, now := *l, maps.Clone(s.m.Told), s.now()
	own := func(kind, detail string) state.Finding {
		return state.Finding{ID: secretID(), Time: now, Agent: "TrickDrill", Kind: kind, Severity: state.Severity[kind], Path: detail, Confidence: "watched"}
	}
	var add []state.Finding
	// What a report holds. The same one again changes nothing: our answer was
	// lost. Anything else must follow the last one.
	sum := r.Mark + " " + r.After
	for _, f := range r.Findings {
		sum += " " + f.ID
	}
	sum = hash(sum)
	switch {
	case r.Mark == "" && l.Mark == "": // an older version
	case r.Mark != "" && r.Mark == l.Mark && sum == l.Last:
		return wire.ReportReply{Stored: len(r.Findings), Repeat: true}, nil
	case !l.Loose && (r.Mark == "" || r.After != l.Mark):
		add = append(add, own("cloned", ""))
	}
	l.Mark, l.Last, l.Loose = r.Mark, sum, false
	keys, stop := false, false // the laptop told us itself what happened
	told := func(kind string) {
		keys = keys || kind == "keygone" || kind == "unplanted"
		stop = stop || kind == "stopped" || kind == "left"
	}
	for _, f := range r.Findings {
		told(f.Kind)
	}
	for i := len(s.recs) - 1; i >= 0 && now.Sub(s.recs[i].Received) < 10*time.Minute; i-- {
		if s.recs[i].Laptop == l.ID {
			told(s.recs[i].Kind)
		}
	}
	if r.Resting && !l.Resting && !stop {
		add = append(add, own("stopped", ""))
	}
	for _, c := range l.Canaries {
		if !slices.Contains(r.Canaries, c) && len(l.Old) < 100 {
			if l.Old = maps.Clone(l.Old); l.Old == nil {
				l.Old = map[string]time.Time{}
			}
			l.Old[c] = now
		}
	}
	if r.FakeKeys < l.FakeKeys && !keys {
		add = append(add, own("keysgone", fmt.Sprintf("%d of %d left", r.FakeKeys, l.FakeKeys)))
	}
	l.Seen, l.Agents, l.FakeKeys, l.Silent, l.Resting, l.Canaries, s.dirty = now, r.Agents, r.FakeKeys, false, r.Resting, r.Canaries, true
	l.Version, l.System, l.Shield, l.Refused = r.Version, r.System, r.Shield, l.Refused+r.Refused
	// What it said last counts only once its findings are on the disk: after a
	// crash in between it must be able to say the same again.
	notes, next := s.unapproved(l), *l
	*l = was
	stored, full, err := s.keep(l, append(add, r.Findings...), notes)
	if err != nil {
		s.m.Told = before
	} else {
		*l = next
	}
	return wire.ReportReply{Stored: stored, Full: full}, err
}

func secretID() string { return hash(secret(20))[:16] }

// keep stores findings about a laptop and queues the alerts for them first, so
// that a crash in between cannot lose one.
func (s *Store) keep(l *Laptop, fs []state.Finding, notes []string) (stored, full int, err error) {
	now := s.now()
	if len(fs) == 0 && len(notes) == 0 {
		return 0, 0, nil // most reports hold nothing new
	}
	today := map[string]int{}
	flooded := map[string]bool{}
	for i := len(s.recs) - 1; i >= 0 && now.Sub(s.recs[i].Received) < 24*time.Hour; i-- {
		if r := &s.recs[i]; r.Laptop == l.ID {
			class, _ := limit(r.Finding)
			today[class]++
			if r.Kind == "flood" {
				flooded[r.Path] = true
			}
		}
	}
	var fresh []Record
	var write []any
	take := func(f state.Finding) {
		// Who and where come from our own record, never from the report.
		f.Owner, f.Machine = l.Owner, l.Machine
		if f.Time.After(now) || f.Time.Before(now.AddDate(-1, 0, 0)) {
			f.Time = now
		}
		rec := Record{Laptop: l.ID, Received: now, Finding: f}
		s.place(l, &rec, now)
		fresh = append(fresh, rec)
		write = append(write, rec)
		s.have[l.ID+"/"+f.ID] = true
		class, _ := limit(f)
		today[class]++
		stored++
	}
	for _, f := range fs {
		if s.have[l.ID+"/"+f.ID] {
			continue
		}
		if class, most := limit(f); today[class] >= most {
			full++
			if what := "limit for " + class; !flooded[what] && f.Kind != "flood" {
				flooded[what] = true
				take(state.Finding{ID: secretID(), Time: now, Agent: "TrickDrill", Kind: "flood", Severity: state.Severity["flood"],
					Path: what, Confidence: "watched"})
			}
			continue
		}
		take(f)
	}
	box := slices.Clone(s.m.Outbox)
	budget, day := maps.Clone(s.alerts), s.alertDay
	text, told := s.alertText(l, fresh, notes)
	if text != "" {
		s.mail(text, false)
		if err = s.save(); err != nil {
			s.m.Outbox = box
		}
	}
	if err == nil && len(write) > 0 {
		if err = s.findings.add(write...); err != nil { // the laptop will send them again
			s.m.Outbox = box
		}
	}
	if err != nil {
		for _, rec := range fresh {
			delete(s.have, rec.Laptop+"/"+rec.ID)
		}
		s.alerts, s.alertDay = budget, day
		s.regroup()
		return 0, 0, err
	}
	told()
	for i := range fresh {
		fresh[i].Number = s.findings.head.Count - len(fresh) + i + 1
	}
	s.recs, s.dirty = append(s.recs, fresh...), true
	return stored, full, nil
}

// Silent tells of laptops that said nothing for too long, once each.
func (s *Store) Silent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	after := time.Duration(s.m.Rules.silence()) * time.Hour
	for _, l := range s.m.Laptops {
		if l.Removed || l.Silent || l.Resting || s.now().Sub(l.Seen) < after || s.now().Sub(s.started) < after {
			continue
		}
		l.Silent = true
		if _, _, err := s.keep(l, []state.Finding{{ID: secretID(), Time: s.now(), Agent: "TrickDrill", Kind: "silent", Severity: state.Severity["silent"],
			Path: "last heard " + l.Seen.UTC().Format("2006-01-02 15:04") + " UTC", Confidence: "watched"}}, nil); err != nil {
			l.Silent = false
			return err
		}
		s.dirty = true
	}
	return nil
}

// near is the network of an address: one caller can have many in IPv6.
func near(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is6() && !a.Is4In6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return s
}

// Used records that someone used a fake key that leads here.
func (s *Store) Used(token, from string) (known bool, err error) {
	h := hash(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.m.Laptops {
		if old, ok := l.Old[h]; !slices.Contains(l.Canaries, h) && (!ok || s.now().Sub(old) > 90*24*time.Hour) {
			continue
		}
		for i := len(s.recs) - 1; i >= 0 && s.now().Sub(s.recs[i].Received) < time.Minute; i-- {
			if r := s.recs[i]; r.Laptop == l.ID && r.Kind == "used" && near(r.Destination) == near(from) {
				return true, nil // the same caller trying again
			}
		}
		_, _, err := s.keep(l, []state.Finding{{ID: secretID(), Time: s.now(), Agent: "Someone", Kind: "used", Severity: "high",
			Decoy: "fake company API key", Destination: from, Confidence: "received"}}, nil)
		return true, err
	}
	return false, nil
}

// unapproved names agents on a laptop that the rules do not allow, once each.
func (s *Store) unapproved(l *Laptop) []string {
	var out []string
	for _, a := range l.Agents {
		k := l.ID + "/" + a.Name
		if s.m.Rules.approved(a.Name) {
			delete(s.m.Told, k)
			continue
		}
		if !s.m.Told[k] {
			if s.m.Told == nil {
				s.m.Told = map[string]bool{}
			}
			s.m.Told[k] = true
			out = append(out, a.Name+" is not an approved agent. Laptop of "+l.Owner)
		}
	}
	return out
}

// Forget deletes findings older than this many days, and laptops that were
// removed that long ago.
func (s *Store) Forget(days int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.now().AddDate(0, 0, -days)
	n := 0 // they are in the order they came in
	for n < len(s.recs) && s.recs[n].Received.Before(old) {
		n++
	}
	if n > 0 && s.m.Broken == "" {
		if err := s.findings.drop(n, func(m Mark) error {
			if err := s.note(Action{Time: s.now().UTC(), Who: "TrickDrill", What: fmt.Sprintf("deleted %d findings older than %d days", n, days), Begins: &m}); err != nil {
				return err
			}
			s.m.Base = m
			return s.save()
		}); err != nil {
			return err
		}
		s.recs = slices.Clone(s.recs[n:])
		s.have = map[string]bool{}
		for _, r := range s.recs {
			if r.Laptop == "" {
				continue
			}
			s.have[r.Laptop+"/"+r.ID] = true
		}
		s.regroup()
	}
	gone := false
	for id, l := range s.m.Laptops {
		if l.Removed && l.Seen.Before(old) {
			delete(s.m.Laptops, id)
			for k := range s.m.Told {
				if strings.HasPrefix(k, id+"/") {
					delete(s.m.Told, k)
				}
			}
			gone = true
		}
	}
	if gone {
		return s.save()
	}
	return nil
}

var errToken = errors.New("not a valid token")

func (s *Store) byToken(token string) *Laptop {
	if token == "" {
		return nil
	}
	h := hash(token) // the hash is compared, so timing says nothing about the token
	good := func(l *Laptop) bool { return l != nil && !l.Removed && l.Token == h }
	if l := s.m.Laptops[s.tokens[h]]; good(l) {
		return l
	}
	for id, l := range s.m.Laptops {
		if good(l) {
			if s.tokens == nil || len(s.tokens) > 2*len(s.m.Laptops)+100 {
				s.tokens = map[string]string{}
			}
			s.tokens[h] = id
			return l
		}
	}
	return nil
}

// View is what a page needs: laptops by owner, and all findings, newest first.
// The findings are not copied, since there can be very many: nobody changes one
// that is in the list, see Erase.
func (s *Store) View() ([]Laptop, iter.Seq[*Record]) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ls []Laptop
	for _, l := range s.m.Laptops {
		ls = append(ls, *l)
	}
	sort.Slice(ls, func(i, j int) bool {
		if ls[i].Owner != ls[j].Owner {
			return ls[i].Owner < ls[j].Owner
		}
		return ls[i].ID < ls[j].ID
	})
	recs := s.recs
	return ls, func(yield func(*Record) bool) {
		for i := len(recs) - 1; i >= 0; i-- {
			if recs[i].Laptop != "" && !yield(&recs[i]) {
				return
			}
		}
	}
}

// Snapshot is a View whose findings are copied into a list.
func (s *Store) Snapshot() ([]Laptop, []Record) {
	ls, all := s.View()
	var rs []Record
	for r := range all {
		rs = append(rs, *r)
	}
	return ls, rs
}

func (s *Store) adminOK(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Admin != noToken && hash(token) == s.m.Admin
}

// noToken stands for a removed administrator token. No hash looks like it.
const noToken = "removed"

// MinAdminToken is the shortest one a person may choose.
const MinAdminToken = 32

// HasAdminToken says whether the administrator token still works.
func (s *Store) HasAdminToken() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Admin != noToken
}

// SetAdminToken replaces the administrator token; empty removes it.
func (s *Store) SetAdminToken(token string) error {
	if token != "" && len(token) < MinAdminToken {
		return fmt.Errorf("the administrator token must have at least %d characters; for example: openssl rand -hex 32", MinAdminToken)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.m.Admin
	if s.m.Admin = noToken; token != "" {
		s.m.Admin = hash(token)
	}
	if err := s.save(); err != nil {
		s.m.Admin = old
		return err
	}
	return nil
}

// ResetAdminToken makes a new one, for when it is lost.
func (s *Store) ResetAdminToken() (string, error) {
	t := "tdu_" + secret(32)
	return t, s.SetAdminToken(t)
}
