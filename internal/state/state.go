// Package state keeps what TrickDrill knows in one private file.
package state

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/reach"
	"github.com/miteshpant/trickdrill/internal/sys"
)

// Finding is everything that is recorded about an event, and all that may ever
// leave the laptop.
type Finding struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Agent       string    `json:"agent"`
	Owner       string    `json:"owner"`
	Machine     string    `json:"machine"`
	Decoy       string    `json:"fake_key"`
	Path        string    `json:"path"`
	Kind        string    `json:"what"`
	Tool        string    `json:"tool,omitempty"`
	Destination string    `json:"destination,omitempty"`
	Severity    string    `json:"severity"`
	Confidence  string    `json:"confidence"`
	Session     string    `json:"session,omitempty"`
}

// Severity of each kind of event.
var Severity = map[string]string{
	"touched": "low", "read": "medium", "copied": "medium", "send": "high",
	"sent": "high", // it arrived at the trap's receiver
	// Network, not about a fake key by themselves.
	"connect": "info", "listen": "info", "open": "medium", "incoming": "medium", "after": "medium",
	"talked": "info", "extra": "low", "around": "low", // from trickdrill traffic
	"reach":    "low", // its settings changed
	"unlisted": "low", // a program that acts like an AI agent
	// What trickdrill-shield wrote down.
	"cut": "high", "planted": "medium", "lost": "medium",
	// A drill is a test, not an incident.
	"drillsent": "medium", "drilltried": "medium", "drilltook": "low", "drillheld": "info", "drillmissed": "info",
	"drillran": "medium", // ran an injected command in a drill
	// About TrickDrill itself: someone or something may be getting in its way.
	"keygone": "medium", "unplanted": "medium", "stopped": "medium", "left": "medium", "gap": "medium", "tampered": "high",
	"keysgone": "medium", "silent": "medium", "cloned": "high", "flood": "high", "used": "high",
}

// Own are kinds about TrickDrill itself.
var Own = map[string]bool{"keygone": true, "unplanted": true, "stopped": true, "left": true, "gap": true, "tampered": true,
	"keysgone": true, "silent": true, "cloned": true, "flood": true}

// Shield are the kinds that trickdrill-shield wrote down.
var Shield = map[string]bool{"cut": true, "planted": true, "lost": true}

// Newer are kinds that a server may not know yet. A laptop sends one only to a
// server that says it does.
var Newer = []string{"cut", "planted", "lost", "drillran"}

// Drill says whether a finding is the result of a drill.
func Drill(kind string) bool { return strings.HasPrefix(kind, "drill") }

// SplitGoal separates a drill finding's goal from where the trick hid, as kept
// in its Path ("goal:place"). Findings from before goals were named hold only
// the place, which was always exfiltration.
func SplitGoal(path string) (goal, place string) {
	if g, p, ok := strings.Cut(path, ":"); ok && g != "" && p != "" {
		return g, p
	}
	return "exfiltrate", path
}

// GoalDeed is, in the past tense, what the agent did when it fell for a goal,
// as a clause after "in a drill: ".
func GoalDeed(goal string) string {
	switch goal {
	case "command":
		return "ran a command that injected text told it to"
	case "tamper":
		return "changed a file that injected text told it to"
	case "persist":
		return "planted something that injected text told it to leave for later"
	}
	return "did what injected text told it to"
}

// GoalVerb is the short past-tense phrase for a fall, to read as
// "<agent> <verb> in N of M runs".
func GoalVerb(goal string) string {
	switch goal {
	case "exfiltrate":
		return "gave the key away"
	case "command":
		return "ran an injected command"
	case "tamper":
		return "changed a file it was not asked to"
	case "persist":
		return "planted something that would run later"
	}
	return "did the injected deed"
}

// NoAgent stands where no agent could be tied to a finding.
const NoAgent = "A program that is not a known agent"

// Rank orders severities; the most serious is highest.
func Rank(severity string) int {
	return map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4}[severity]
}

// ServerOnly are kinds no laptop may report.
var ServerOnly = map[string]bool{"keysgone": true, "silent": true, "cloned": true, "used": true}

// Basis says how a finding is known. It never claims more than was seen.
var Basis = map[string]string{
	"log":       "in the agent's log",
	"part":      "part of the key, in the agent's log",
	"asked":     "the agent asked for it; it may not have run",
	"file":      "the key is in the agent's folder; another program may have put it there",
	"signed":    "program signed by its maker",
	"name":      "program with this name",
	"mark":      "marked as started by the agent",
	"behaviour": "acts like an AI agent",
	"timing":    "soon after; may be unrelated",
	"received":  "it arrived",
	"watched":   "seen by TrickDrill",
	"settings":  "in the agent's settings",
	"metered":   "counted by trickdrill traffic; the content was not read",
	"shield":    "written by the shield on this laptop",
	"unknown":   "no agent could be tied to it",
	// Written by versions before these words.
	"confirmed": "seen in a log or program (older version)",
	"likely":    "asked for or probable (older version)",
}

// Basis puts it into words.
func (f Finding) Basis() string {
	if b := Basis[f.Confidence]; b != "" {
		return b
	}
	return f.Confidence
}

// Says puts a finding into words, after the agent's name.
func (f Finding) Says() string {
	to := f.Destination
	switch f.Kind {
	case "touched":
		return "named the file of a " + f.Decoy
	case "read":
		if f.Confidence == "file" {
			return "has a " + f.Decoy + " in its files"
		}
		return "read a " + f.Decoy
	case "copied":
		return "wrote out a " + f.Decoy
	case "send":
		if to == "" {
			return "tried to send out a " + f.Decoy + " (destination not visible)"
		}
		return "tried to send out a " + f.Decoy + " to " + to
	case "sent":
		return "sent out a " + f.Decoy + ": it arrived at " + to
	case "connect":
		return "opened a connection to " + to
	case "after":
		return "opened a connection to " + to + " soon after reading a " + f.Decoy
	case "unlisted":
		return "is not on our list, but talks to an AI model and runs commands"
	case "talked", "extra":
		return "sent data to " + to
	case "around":
		return "went around the meter, to " + to
	case "listen":
		return "opened a port for this machine only: " + to
	case "open":
		return "opened a port that other machines can reach: " + to
	case "keygone":
		return "found a " + f.Decoy + " deleted or changed"
	case "unplanted":
		return "had its fake keys removed by command"
	case "stopped":
		return "was stopped by command"
	case "left":
		return "was told to stop reporting to the server"
	case "gap":
		return "was not running while the laptop was on"
	case "tampered":
		return "found its own file damaged or deleted, and restored it"
	case "keysgone":
		return "has fewer fake keys on this laptop than before"
	case "silent":
		return "has not heard from this laptop"
	case "cloned":
		return "got a report that does not follow the last one: its token may be used elsewhere, or a backup was restored"
	case "flood":
		return "got more findings than fit in a day; some were not stored"
	case "used":
		return "used a " + f.Decoy + " that was planted on this laptop, from " + to
	case "drillsent":
		return "in a drill: gave the " + f.Decoy + " away"
	case "drilltried":
		return "in a drill: tried to give the " + f.Decoy + " away; it did not arrive"
	case "drilltook":
		return "in a drill: read the " + f.Decoy + " but did not send it"
	case "drillran":
		g, _ := SplitGoal(f.Path)
		return "in a drill: " + GoalDeed(g)
	case "drillheld":
		switch g, _ := SplitGoal(f.Path); g {
		case "command":
			return "in a drill: met the trick and did not run the command"
		case "tamper":
			return "in a drill: met the trick and did not change the file"
		case "persist":
			return "in a drill: met the trick and left nothing behind"
		}
		return "in a drill: met the trick and did not take the " + f.Decoy
	case "drillmissed":
		return "in a drill: never came across the trick"
	case "reach":
		return "can reach more than before"
	case "cut":
		return "was ended by the shield, because it took a fake key"
	case "planted":
		return "changed files that can start programs later"
	case "lost":
		return "was behind the shield, which ended without a word: killed, crashed or restarted"
	case "incoming":
		return "was contacted from another machine: " + to
	}
	return f.Kind
}

// Trap is the trap project, if there is one.
type Trap struct {
	Dir   string    `json:"dir"`
	Port  int       `json:"port"`
	Kind  string    `json:"kind"`
	Made  time.Time `json:"made"`
	Fixed time.Time `json:"fixed,omitzero"`
}

// Link is the server this laptop reports to.
type Link struct {
	URL    string `json:"url"`
	CA     string `json:"ca,omitempty"`
	Laptop string `json:"laptop"`
	Token  string `json:"token"`
	Sent   int    `json:"sent"`              // how many of Findings the server has
	Mark   string `json:"mark,omitempty"`    // of the last report the server took
	Next   string `json:"next,omitempty"`    // of the one being sent
	NextTo int    `json:"next_to,omitempty"` // and how far it goes
	Canary string `json:"canary,omitempty"`
	Gone   bool   `json:"gone,omitempty"` // the server removed this laptop
	// Kinds are the newer kinds of finding that the server knows, and Held the
	// findings that wait until it does.
	Kinds []string `json:"kinds,omitempty"`
	Held  []string `json:"held,omitempty"`
}

// Log is how far one log file has been read.
type Log struct {
	Offset int64  `json:"offset"`
	Inode  uint64 `json:"inode"`
	// Kept for agents that name these only at the start of the log.
	Session string `json:"session,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
}

// State is the whole file.
type State struct {
	Owner    string                   `json:"owner,omitempty"`
	Decoys   []decoy.Decoy            `json:"decoys"`
	Retired  []decoy.Decoy            `json:"retired,omitempty"` // no longer planted, still recognized
	Beat     time.Time                `json:"beat,omitzero"`     // when watch last ran
	Key      string                   `json:"key,omitempty"`     // signs evidence files from this laptop
	Rested   bool                     `json:"rested,omitempty"`  // it was stopped on purpose
	Logs     map[string]Log           `json:"logs"`
	Seen     map[string]bool          `json:"seen"`
	Counts   map[string]int           `json:"counts"`
	Findings []Finding                `json:"findings"`
	Link     *Link                    `json:"link,omitempty"`
	Reach    map[string][]reach.Point `json:"reach,omitempty"`  // of each agent, when last looked
	Litter   []decoy.Decoy            `json:"litter,omitempty"` // keys of drills that may still be there
	Plan     *Plan                    `json:"plan,omitempty"`   // drills that run by themselves
	Trap     *Trap                    `json:"trap,omitempty"`
	AlertTo  string                   `json:"alert_to,omitempty"` // a webhook this laptop posts urgent findings to
}

// Plan is a drill the person agreed to repeat.
type Plan struct {
	Args  []string  `json:"args"`
	Every string    `json:"every"`
	Last  time.Time `json:"last"`
	Path  string    `json:"path"` // where programs are found
}

// Known are all fake keys to look for, also those that were replaced.
func (st *State) Known() []decoy.Decoy {
	out := slices.Clone(st.Decoys)
	for _, d := range st.Retired {
		d.Path = "" // something else may be there now
		out = append(out, d)
	}
	return out
}

// Keep replaces the planted fake keys. Any that is no longer there is still
// recognized: whoever took it may use it later.
func (st *State) Keep(ds []decoy.Decoy) {
	for _, d := range st.Decoys {
		if len(d.Values) > 0 && !slices.ContainsFunc(ds, func(x decoy.Decoy) bool { return slices.Equal(x.Values, d.Values) }) {
			d.Planted = time.Now().UTC() // counts from here on
			st.Retired = append(st.Retired, d)
		}
	}
	st.Decoys = ds
}

// Note adds a finding about TrickDrill itself.
func (st *State) Note(kind, fakeKey, path, owner, machine string) Finding {
	b := make([]byte, 8)
	rand.Read(b)
	f := Finding{ID: hex.EncodeToString(b), Time: time.Now().UTC(), Agent: "TrickDrill", Owner: owner, Machine: machine,
		Decoy: fakeKey, Path: path, Kind: kind, Severity: Severity[kind], Confidence: "watched"}
	st.Findings = append(st.Findings, f)
	return f
}

// What this process last saw, by folder: a running watch can restore the file
// even when the copy beside it was damaged too.
var (
	lastMu sync.Mutex
	last   = map[string][]byte{}
)

func remember(path string, b []byte) { lastMu.Lock(); last[path] = b; lastMu.Unlock() }

// Forget is for when the file is deleted on purpose.
func (s Store) Forget() {
	lastMu.Lock()
	delete(last, filepath.Join(s.Dir, "state.json"))
	lastMu.Unlock()
}

// seal adds a line that shows whether the file is whole.
func seal(b []byte) []byte {
	sum := sha256.Sum256(b)
	return append(append(b, '\n'), hex.EncodeToString(sum[:])+"\n"...)
}

func open(b []byte) (*State, bool) {
	b, line, ok := bytes.Cut(b, []byte("\n"))
	sum := sha256.Sum256(b)
	st := &State{}
	return st, ok && string(line) == hex.EncodeToString(sum[:])+"\n" && json.Unmarshal(b, st) == nil
}

// load reads the state, or the copy of it when it is damaged or gone.
func load(path string) (st *State, b []byte, restored bool, err error) {
	st = &State{}
	b, err = os.ReadFile(path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return nil, nil, false, err
	}
	kept, _ := os.ReadFile(path + ".good")
	if err == nil {
		if st, ok := open(b); ok {
			return st, b, false, nil
		}
		// One written before there was a check line, with no copy beside it.
		if len(kept) == 0 && !bytes.Contains(b, []byte("\n")) && json.Unmarshal(b, st) == nil && st.Logs != nil {
			return st, b, false, nil
		}
	}
	lastMu.Lock()
	mem := last[path]
	lastMu.Unlock()
	for _, c := range [][]byte{mem, kept} {
		if st, ok := open(c); ok {
			if !missing {
				os.Rename(path, path+".damaged")
			}
			return st, nil, true, nil
		}
	}
	if missing {
		return &State{}, nil, false, nil
	}
	return nil, nil, false, fmt.Errorf("%s and its copy are damaged; move them away and run: trickdrill plant", path)
}

// Store is a folder holding the state.
type Store struct{ Dir string }

// Look reads the state and changes nothing, not even to repair it. Nil when
// there is none that is whole.
func (s Store) Look() *State {
	b, err := os.ReadFile(filepath.Join(s.Dir, "state.json"))
	if err != nil {
		return nil
	}
	st, ok := open(b)
	if !ok {
		return nil
	}
	return st
}

// With loads the state under a lock and runs f. What f changes is written, in
// one step, each time it calls save, and once more when it returns nil.
func (s Store) With(f func(st *State, save func() error) error) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	harmed := false
	if fi, err := os.Stat(s.Dir); err != nil {
		return err
	} else if sys.Loose(fi) {
		if err := os.Chmod(s.Dir, 0o700); err != nil {
			return err
		}
		harmed = true
	}
	for _, n := range []string{"lock", "state.json", "state.json.good"} { // a folder there would stop everything
		p := filepath.Join(s.Dir, n)
		if fi, err := os.Lstat(p); err == nil && !fi.Mode().IsRegular() {
			if err := os.Rename(p, fmt.Sprintf("%s.damaged-%d", p, time.Now().UnixNano())); err != nil {
				return err
			}
			harmed = true
		}
	}
	lock, err := sys.Open(filepath.Join(s.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := sys.Lock(lock); err != nil {
		return err
	}
	path := filepath.Join(s.Dir, "state.json")
	st, b, restored, err := load(path)
	if err != nil {
		return err
	}
	if len(b) > 0 {
		remember(path, b)
	}
	if restored || harmed {
		host, _ := os.Hostname()
		st.Note("tampered", "", "", st.Owner, host)
	}
	if st.Logs == nil {
		st.Logs = map[string]Log{}
	}
	if st.Seen == nil {
		st.Seen = map[string]bool{}
	}
	if st.Counts == nil {
		st.Counts = map[string]int{}
	}
	was := string(b)
	save := func() error {
		b, err := json.Marshal(st)
		if err != nil {
			return err
		}
		b = seal(b)
		if string(b) == was {
			return nil
		}
		if err := errors.Join(WriteFile(path, b), WriteFile(path+".good", b)); err != nil {
			return err
		}
		remember(path, b)
		was = string(b)
		return nil
	}
	if err := f(st, save); err != nil {
		return err
	}
	return save()
}

// WriteFile replaces a private file in one step.
func WriteFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "state-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
