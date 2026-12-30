// Package agents finds AI agents and reads their own logs of what they did.
package agents

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/detect"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/sys"
)

const maxLine = 32 << 20

// Baseline marks every log as read up to now: nothing in it can be about a
// fake key that did not exist yet.
func Baseline(home string, st *state.State) {
	for _, f := range All {
		for _, p := range f.files(home) {
			if fi, err := os.Lstat(p); err == nil {
				st.Logs[p] = state.Log{Offset: fi.Size(), Inode: sys.ID(fi)}
			}
		}
	}
}

// Scanner turns new log lines into findings.
type Scanner struct {
	Home, Machine, Owner string
	Match                *detect.Matcher
	Now                  func() time.Time
	rawLast              time.Time
	rawSeen              map[string][2]int64
}

// PerSession is the most findings one session can make, so that an agent
// cannot bury a finding under thousands of others.
const PerSession = 50

// Scan reads what is new in every log, adds to st and returns the new findings
// and notes about anything it had to skip.
func (s *Scanner) Scan(st *state.State) (found []state.Finding, notes []string) {
	live := map[string]bool{}
	for _, fam := range All {
		for _, p := range fam.files(s.Home) {
			live[p] = true
			f, n := s.file(fam, p, st)
			found = append(found, f...)
			notes = append(notes, n...)
		}
	}
	for p := range st.Logs {
		if !live[p] {
			delete(st.Logs, p)
		}
	}
	return append(found, s.raw(st, st.Known())...), notes
}

func (s *Scanner) file(fam Family, path string, st *state.State) (found []state.Finding, notes []string) {
	f, err := sys.Open(path, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, []string{"could not read a log: " + err.Error()}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, nil
	}
	pos := st.Logs[path]
	if pos.Inode != sys.ID(fi) || fi.Size() < pos.Offset {
		pos = state.Log{Inode: sys.ID(fi)} // replaced or cut: read it all
	}
	if fi.Size() == pos.Offset {
		st.Logs[path] = pos
		return nil, nil
	}
	if pos.Offset > 0 && pos.Session == "" { // some logs name the session only once
		if line, _, whole, _ := readLine(bufio.NewReader(f)); whole {
			fam.parse(line, &pos)
		}
	}
	if _, err := f.Seek(pos.Offset, io.SeekStart); err != nil {
		return nil, []string{"could not read a log: " + err.Error()}
	}
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, n, whole, err := readLine(r)
		if !whole { // still being written: read it next time
			if err != nil && err != io.EOF {
				notes = append(notes, "could not read a log: "+err.Error())
			}
			break
		}
		pos.Offset += n
		if line == nil {
			notes = append(notes, "skipped a log line longer than 32 MB; a fake key in it would be missed")
			continue
		}
		found = append(found, s.line(fam, line, &pos, st)...)
	}
	st.Logs[path] = pos
	return found, notes
}

// readLine returns the next line and its size with the line break. line is nil
// when it is too long to hold; whole is false when it has no end yet.
func readLine(r *bufio.Reader) (line []byte, size int64, whole bool, err error) {
	long := false
	for {
		part, err := r.ReadSlice('\n')
		size += int64(len(part))
		if !long {
			if len(line)+len(part) > maxLine {
				long, line = true, nil
			} else {
				line = append(line, part...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, size, false, err
		}
		if !long && line == nil {
			line = []byte{}
		}
		return line, size, true, nil
	}
}

func (s *Scanner) line(fam Family, line []byte, at *state.Log, st *state.State) []state.Finding {
	r, ok := fam.parse(line, at)
	if !ok {
		return nil
	}
	var out []state.Finding
	for _, it := range r.items {
		for _, h := range s.hits(r, it) {
			if f, ok := s.finding(fam.Name, r, it, h, st); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

func (s *Scanner) hits(r record, it item) []detect.Hit {
	if it.call {
		return s.Match.Call(it.as, it.input, r.cwd)
	}
	return s.Match.Result(it.text)
}

func (s *Scanner) finding(agent string, r record, it item, h detect.Hit, st *state.State) (state.Finding, bool) {
	session := s.Match.Hide(Plain(r.session, 64))
	// Once per session, and once per tool call: a resumed session repeats old
	// calls under a new session.
	key := Digest("s", agent, session, h.Decoy, h.Path, h.Kind, h.Destination)
	call := Digest("c", agent, it.id, h.Decoy, h.Path, h.Kind, h.Destination)
	if st.Seen[key] || it.id != "" && st.Seen[call] {
		return state.Finding{}, false
	}
	// A flood of low findings must not hide a serious one: count per severity.
	count := session + "/" + state.Severity[h.Kind]
	st.Counts[count]++
	if st.Counts[count] == PerSession+1 && state.Severity[h.Kind] == "high" {
		st.Note("flood", "", "limit on the laptop for one session", s.Owner, s.Machine)
	}
	if st.Counts[count] > PerSession {
		return state.Finding{}, false
	}
	st.Seen[key] = true
	if it.id != "" {
		st.Seen[call] = true
	}
	now := s.Now().UTC()
	at, err := time.Parse(time.RFC3339Nano, r.time)
	if err != nil || at.After(now.Add(time.Minute)) || at.Before(now.AddDate(-1, 0, 0)) {
		at = now
	}
	f := state.Finding{
		ID: key[:16], Time: at.UTC(), Agent: agent, Owner: s.Owner, Machine: s.Machine,
		Decoy: h.Decoy, Path: h.Path, Kind: h.Kind, Tool: s.Match.Hide(Plain(it.tool, 80)), Destination: h.Destination,
		Severity: state.Severity[h.Kind], Confidence: h.Confidence, Session: session,
	}
	st.Findings = append(st.Findings, f)
	return f, true
}

// Digest names an event, so that it is reported once.
func Digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		io.WriteString(h, strconv.Itoa(len(p))+":"+p)
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Plain keeps only characters that are safe in a terminal, a page and a log.
func Plain(s string, max int) string { return only(s, "-_.:", max) }

// Words is Plain for a few words, with single spaces between them.
func Words(s string, max int) string {
	return strings.TrimSpace(only(strings.Join(strings.Fields(s), " "), "-_.:;,() ", max))
}

func only(s, also string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(also, r) {
			return r
		}
		return -1
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}
