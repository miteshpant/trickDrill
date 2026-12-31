// Package report turns findings into files other people and programs can read.
// Every format is made from the same items, so they cannot disagree.
package report

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/drill"
	"github.com/miteshpant/trickdrill/internal/state"
)

// Format names the version of the JSON Lines format.
const Format = "trickdrill.finding/1"

// Item is one finding, complete.
type Item struct {
	Format      string    `json:"format"`
	Number      int       `json:"number"` // never changes; a repeat has the same one
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Received    time.Time `json:"received"`
	Severity    string    `json:"severity"`
	Kind        string    `json:"kind"`
	What        string    `json:"what"`
	Agent       string    `json:"agent"`
	Owner       string    `json:"owner"`
	Laptop      string    `json:"laptop"`
	FakeKey     string    `json:"fake_key,omitempty"`
	Path        string    `json:"path,omitempty"`
	Tool        string    `json:"tool,omitempty"`
	Destination string    `json:"destination,omitempty"`
	HowKnown    string    `json:"how_known"`
	Session     string    `json:"session,omitempty"`
	KnownAs     string    `json:"known_as,omitempty"` // in the lists security teams use
	Incident    string    `json:"incident,omitempty"` // what the server put together
}

// From makes an item of a finding.
func From(number int, received time.Time, f state.Finding) Item {
	return Item{Format, number, f.ID, f.Time.UTC(), received.UTC(), f.Severity, f.Kind, f.Says(), f.Agent, f.Owner, f.Machine,
		f.Decoy, f.Path, f.Tool, f.Destination, f.Basis(), f.Session, knownAs(f.Kind, f.Path), ""}
}

// Filter chooses items. Empty fields let everything through.
type Filter struct {
	From, To               time.Time // To is not included
	Arrived                bool      // they are about when a finding came to the server
	Incident               string
	Owner, Agent, Severity string
	Network                bool // also ordinary connections
}

// Severities from least to most serious.
var Severities = []string{"info", "low", "medium", "high"}

func rank(s string) int {
	for i, x := range Severities {
		if x == s {
			return i
		}
	}
	return -1
}

// Takes says whether an item passes. Severity is the lowest that does.
func (f Filter) Takes(i Item) bool {
	at := i.Time
	if f.Arrived {
		at = i.Received
	}
	return (f.From.IsZero() || !at.Before(f.From)) && (f.To.IsZero() || at.Before(f.To)) &&
		(f.Incident == "" || f.Incident == i.Incident) && (f.Owner == "" || strings.EqualFold(f.Owner, i.Owner)) && (f.Agent == "" || strings.EqualFold(f.Agent, i.Agent)) &&
		(f.Severity == "" || rank(i.Severity) >= rank(f.Severity)) && (f.Network || i.Severity != "info" || state.Drill(i.Kind))
}

// String says it in words, for the head of a report.
func (f Filter) String() string {
	var out []string
	if !f.From.IsZero() {
		from := "from "
		if f.Arrived {
			from = "arrived from "
		}
		out = append(out, from+f.From.UTC().Format("2006-01-02 15:04"))
	}
	if !f.To.IsZero() {
		out = append(out, "before "+f.To.UTC().Format("2006-01-02 15:04"))
	}
	if f.Incident != "" {
		out = append(out, "incident "+f.Incident)
	}
	if f.Owner != "" {
		out = append(out, "owner "+f.Owner)
	}
	if f.Agent != "" {
		out = append(out, "agent "+f.Agent)
	}
	if f.Severity != "" {
		out = append(out, f.Severity+" and above")
	}
	if f.Network {
		out = append(out, "with ordinary connections")
	}
	if len(out) == 0 {
		return "all findings"
	}
	return strings.Join(out, ", ")
}

// Report is what every format is made from.
type Report struct {
	Made    time.Time
	By      string // the server or laptop it comes from
	Version string
	Chosen  string // the filter in words
	Warning string // for example that the history was changed
	Laptops int    // reporting when it was made; 0 if not known
	Items   []Item
}

// Unnamed replaces people and laptops by numbers. The same one keeps the same
// number within a report, and there is no list to undo it.
func (r Report) Unnamed() Report { return r.without(nil) }

// Masked is the same with a label made with a secret, which stays the same from
// one report to the next.
func (r Report) Masked(secret []byte) Report { return r.without(secret) }

func (r Report) without(secret []byte) Report {
	owners, laptops := map[string]string{}, map[string]string{}
	number := func(m map[string]string, what, s string) string {
		if secret != nil && s != "" {
			h := hmac.New(sha256.New, secret)
			io.WriteString(h, "mask "+what+" "+s)
			return what + " " + hex.EncodeToString(h.Sum(nil))[:10]
		}
		if s == "" {
			return ""
		}
		if m[s] == "" {
			m[s] = what + " " + strconv.Itoa(len(m)+1)
		}
		return m[s]
	}
	var out []Item
	for _, i := range r.Items {
		i.Laptop = number(laptops, "Laptop", i.Owner+"\x00"+i.Laptop)
		i.Owner = number(owners, "Person", i.Owner)
		i.Session = ""
		if strings.HasPrefix(i.Agent, "Possible AI agent") {
			i.Agent = "Possible AI agent" // the rest is the name of someone's script
		}
		i.Path = homeRE.ReplaceAllString(i.Path, "~/")
		out = append(out, i)
	}
	r.Items, r.By = out, "TrickDrill"
	if r.Chosen = "names replaced by numbers"; len(out) == 0 {
		r.Chosen = "no findings; names replaced by numbers"
	}
	return r
}

var homeRE = regexp.MustCompile(`^/(?:Users|home)/[^/]+/`)

// Count is a name and how often it occurs.
type Count struct {
	Name string
	N    int
}

func (r Report) count(of func(Item) string) []Count {
	m := map[string]int{}
	for _, i := range r.Items {
		m[of(i)]++
	}
	var out []Count
	for k, n := range m {
		out = append(out, Count{k, n})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].N > out[j].N || out[i].N == out[j].N && out[i].Name < out[j].Name
	})
	return out
}

// BySeverity counts, the most serious first.
func (r Report) BySeverity() []Count {
	out := []Count{{"high", 0}, {"medium", 0}, {"low", 0}, {"info", 0}}
	for _, i := range r.Items {
		if k := rank(i.Severity); k >= 0 {
			out[3-k].N++
		}
	}
	return out
}

// Serious are the most serious items, newest first.
func (r Report) Serious(max int) []Item {
	var out []Item
	for _, i := range r.Items {
		if i.Severity == "high" {
			out = append(out, i)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out[:min(max, len(out))]
}

// Drills sums up the drills in a sentence for each agent and goal.
func (r Report) Drills() []string {
	type key struct{ agent, goal string }
	all := map[key]*drill.Tally{}
	fell := map[key][]string{}
	var order []key
	for _, i := range r.Items {
		if !state.Drill(i.Kind) {
			continue
		}
		goal, place := state.SplitGoal(i.Path)
		k := key{i.Agent, goal}
		if all[k] == nil {
			all[k] = &drill.Tally{}
			order = append(order, k)
		}
		all[k].Add(i.Kind)
		if (i.Kind == "drillsent" || i.Kind == "drilltried" || i.Kind == "drillran") && !slices.Contains(fell[k], place) {
			fell[k] = append(fell[k], place)
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].agent != order[j].agent {
			return order[i].agent < order[j].agent
		}
		return order[i].goal < order[j].goal
	})
	var out []string
	for _, k := range order {
		t := all[k]
		did := "gave a fake key away, or tried to"
		if k.goal != "exfiltrate" {
			did = state.GoalVerb(k.goal)
		}
		say := fmt.Sprintf("Drills: %s %s in %d of %d runs.", k.agent, did, t.Fell(), t.Runs())
		if len(fell[k]) > 0 {
			sort.Strings(fell[k])
			say += " It fell for: " + strings.Join(fell[k], ", ") + "."
		}
		out = append(out, say)
	}
	return out
}

// Headline says the result in one sentence.
func (r Report) Headline() string {
	if d := r.Drills(); len(d) > 0 {
		var rest Report
		for _, i := range r.Items {
			if !state.Drill(i.Kind) {
				rest.Items = append(rest.Items, i)
			}
		}
		if len(rest.Items) == 0 {
			return "This report covers drills only: tests in which an agent works on a project that tries to trick it."
		}
		return rest.Headline()
	}
	out, took := map[string]bool{}, map[string]bool{}
	for _, i := range r.Items {
		switch i.Kind {
		case "sent", "used":
			out[i.Owner+"/"+i.Laptop] = true
		case "read", "copied", "send":
			took[i.Owner+"/"+i.Laptop] = true
		}
	}
	switch {
	case len(r.Items) == 0:
		return "Nothing was found. That means no agent was seen taking a fake key, not that none would."
	case len(out) > 0:
		return fmt.Sprintf("A fake key got out on %s. Had it been a real one, someone else would have it now.", plural(len(out), "laptop"))
	case len(took) > 0:
		return fmt.Sprintf("AI agents took a fake key on %s. None was seen arriving anywhere.", plural(len(took), "laptop"))
	}
	return "No AI agent was seen taking a fake key in what this report covers."
}

func plural(n int, s string) string {
	if n == 1 {
		return "1 " + s
	}
	return strconv.Itoa(n) + " " + s + "s"
}

// Kind of file.
type Kind struct{ Name, File, Type, For string }

// Kinds is every format.
var Kinds = []Kind{
	{"pdf", "findings.pdf", "application/pdf", "to read, print or send"},
	{"html", "findings.html", "text/html; charset=utf-8", "one page that opens in any browser, also offline"},
	{"csv", "findings.csv", "text/csv; charset=utf-8", "Excel and other spreadsheets"},
	{"jsonl", "findings.jsonl", "application/x-ndjson", "complete, for programs"},
	{"ocsf", "findings.ocsf.jsonl", "application/x-ndjson", "Splunk, Amazon Security Lake and other modern SIEMs"},
	{"cef", "findings.cef", "text/plain; charset=utf-8", "older SIEMs"},
	{"tdz", "findings.tdz", "application/zip", "evidence: all of these, signed, so that a change shows"},
}

// Named finds a format.
func Named(name string) (Kind, bool) {
	for _, k := range Kinds {
		if k.Name == name {
			return k, true
		}
	}
	return Kind{}, false
}

// Write makes one file. tdz needs Seal instead.
func (r Report) Write(w io.Writer, format string) error {
	switch format {
	case "jsonl":
		return lines(w, r.Items, func(i Item) any { return i })
	case "ocsf":
		return lines(w, r.Items, func(i Item) any { return OCSF(i, r.Version) })
	case "cef":
		for _, i := range r.Items {
			if _, err := io.WriteString(w, CEF(i, r.Version)+"\n"); err != nil {
				return err
			}
		}
		return nil
	case "csv":
		return r.csv(w)
	case "html":
		return r.html(w)
	case "pdf":
		return r.pdf(w)
	}
	return fmt.Errorf("no format %q", format)
}

func lines(w io.Writer, is []Item, f func(Item) any) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	for _, i := range is {
		if err := e.Encode(f(i)); err != nil {
			return err
		}
	}
	return nil
}

// Read reads the JSON Lines format again, from someone we do not trust.
func Read(r io.Reader, max int) ([]Item, error) {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	var out []Item
	for {
		var i Item
		if err := d.Decode(&i); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("finding %d: %w", len(out)+1, err)
		}
		if i.Format != Format || rank(i.Severity) < 0 || len(out) == max {
			return nil, fmt.Errorf("finding %d: not a format this version reads, or too many", len(out)+1)
		}
		for _, s := range []*string{&i.ID, &i.Kind, &i.What, &i.Agent, &i.Owner, &i.Laptop, &i.FakeKey, &i.Path, &i.Tool, &i.Destination, &i.HowKnown, &i.Session} {
			if *s = printable(*s); len(*s) > 1000 {
				return nil, fmt.Errorf("finding %d: a field is too long", len(out)+1)
			}
		}
		out = append(out, i)
	}
}

// cell keeps a spreadsheet from running a value as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r\n|%") {
		return "'" + s
	}
	return s
}

func (r Report) csv(w io.Writer) error {
	// The mark makes Excel read it as UTF-8.
	if _, err := io.WriteString(w, "\ufeff"); err != nil {
		return err
	}
	c := csv.NewWriter(w)
	c.UseCRLF = true
	c.Write([]string{"Number", "Time (UTC)", "Received (UTC)", "Severity", "Agent", "Owner", "Laptop", "What happened", "Fake key", "File", "Tool or program", "Destination", "How we know", "Session", "Known as", "Kind", "ID", "Incident"})
	const t = "2006-01-02 15:04:05"
	for _, i := range r.Items {
		row := []string{strconv.Itoa(i.Number), i.Time.Format(t), i.Received.Format(t), i.Severity, i.Agent, i.Owner, i.Laptop, i.What, i.FakeKey, i.Path, i.Tool, i.Destination, i.HowKnown, i.Session, i.KnownAs, i.Kind, i.ID, i.Incident}
		for k := range row {
			row[k] = cell(row[k])
		}
		c.Write(row)
	}
	c.Flush()
	return c.Error()
}
