package server

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
)

// Mark is a place in a chain: after how many lines, and the hash there.
type Mark struct {
	Count int    `json:"count"`
	Hash  string `json:"hash"`
}

type link struct {
	Chain string          `json:"chain"`
	Rec   json.RawMessage `json:"rec,omitempty"`
	Gone  bool            `json:"gone,omitempty"` // erased; an action says so
}

func next(prev string, rec []byte) string {
	h := sha256.New()
	io.WriteString(h, prev+"\n")
	h.Write(rec)
	return hex.EncodeToString(h.Sum(nil))
}

// chain is a file in which each line is tied to the one before, so that a
// line cannot be changed, removed or added in between unnoticed.
type chain struct {
	f    *os.File
	path string
	base Mark // where the file begins, after old lines were deleted
	head Mark
}

// openChain reads the file and hands each record over. broken says what does
// not fit; the records are handed over all the same, so nothing is hidden.
// known is a place the file must at least reach. gone holds the places that
// were erased on purpose; for these each gets nil.
func openChain(path string, base, known Mark, gone map[Mark]bool, each func(raw []byte) error) (c *chain, broken string, err error) {
	c = &chain{path: path, base: base, head: base}
	if c.f, err = os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, "", err
	}
	defer func() {
		if err != nil {
			c.f.Close()
		}
	}()
	say := func(s string) {
		if broken == "" {
			broken = fmt.Sprintf("%s, line %d: %s", filepath.Base(path), c.head.Count-base.Count+1, s)
		}
	}
	r := bufio.NewReader(c.f)
	var good int64
	passed := known.Count <= base.Count
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			break // a last line without an end was never acknowledged
		}
		if err != nil {
			return nil, "", err
		}
		good += int64(len(line))
		var l link
		if json.Unmarshal(line, &l) != nil || len(l.Rec) == 0 && !l.Gone {
			say("it cannot be read")
			continue
		}
		if l.Gone {
			l.Rec = nil
			if !gone[Mark{c.head.Count + 1, l.Chain}] {
				say("it was emptied, and no action says so")
			}
		} else if next(c.head.Hash, l.Rec) != l.Chain {
			say("it does not follow from the line before")
		}
		if err := each(l.Rec); err != nil {
			say("it cannot be read")
			continue
		}
		c.head = Mark{c.head.Count + 1, l.Chain}
		if c.head.Count == known.Count {
			passed = true
			if c.head.Hash != known.Hash {
				say("it is not the line that was there before")
			}
		}
	}
	if !passed {
		say(fmt.Sprintf("the end is missing: there were %d entries", known.Count-base.Count))
	}
	if err := c.f.Truncate(good); err != nil {
		return nil, "", err
	}
	_, err = c.f.Seek(good, io.SeekStart)
	return c, broken, err
}

// add writes all records or none.
func (c *chain) add(recs ...any) error {
	var buf bytes.Buffer
	head := c.head
	for _, r := range recs {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		head = Mark{head.Count + 1, next(head.Hash, raw)}
		b, err := json.Marshal(link{Chain: head.Hash, Rec: raw})
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	end, err := c.f.Seek(0, io.SeekEnd)
	if err == nil {
		if _, err = c.f.Write(buf.Bytes()); err == nil {
			err = c.f.Sync()
		}
		if err != nil {
			c.f.Truncate(end)
			c.f.Seek(end, io.SeekStart)
		}
	}
	if err == nil {
		c.head = head
	}
	return err
}

// eachLine reads a file line by line, without the ends.
func eachLine(path string, do func(line []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<16)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			return nil // one without an end was never acknowledged
		}
		if err != nil {
			return err
		}
		if err := do(line[:len(line)-1]); err != nil {
			return err
		}
	}
}

// marks finds the places of some entries.
func (c *chain) marks(chosen map[int]bool) ([]Mark, error) {
	if len(chosen) == 0 {
		return nil, nil
	}
	var out []Mark
	n := c.base.Count
	err := eachLine(c.path, func(line []byte) error {
		if n++; !chosen[n] {
			return nil
		}
		var l link
		if err := json.Unmarshal(line, &l); err != nil {
			return err
		}
		out = append(out, Mark{n, l.Chain})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) != len(chosen) {
		return nil, errors.New("not every entry is in the file")
	}
	return out, nil
}

// empty takes the content out of some lines. Their hashes stay, so what comes
// after still follows.
func (c *chain) empty(marks []Mark) error {
	if len(marks) == 0 {
		return nil
	}
	at := map[int]string{}
	for _, m := range marks {
		at[m.Count] = m.Hash
	}
	n := c.base.Count
	t, err := rewrite(c.path, func(line []byte) []byte {
		if n++; at[n] != "" {
			return []byte(`{"chain":"` + at[n] + `","gone":true}`)
		}
		return line
	})
	if err != nil {
		return err
	}
	return c.take(t)
}

// rewrite copies a file line by line into a new one beside it.
func rewrite(path string, change func([]byte) []byte) (*os.File, error) {
	t, err := os.CreateTemp(filepath.Dir(path), "state-*") // mode 0600
	if err != nil {
		return nil, err
	}
	w := bufio.NewWriterSize(t, 1<<16)
	err = eachLine(path, func(line []byte) error {
		w.Write(change(line))
		return w.WriteByte('\n')
	})
	if err = errors.Join(err, w.Flush()); err != nil {
		discard(t)
		return nil, err
	}
	return t, nil
}

func discard(t *os.File) {
	t.Close()
	os.Remove(t.Name())
}

// take puts a new file in the place of the chain's.
func (c *chain) take(t *os.File) error {
	if err := errors.Join(t.Sync(), t.Close()); err != nil {
		os.Remove(t.Name())
		return err
	}
	c.f.Close() // Windows replaces no open file
	failed := os.Rename(t.Name(), c.path)
	if failed != nil {
		os.Remove(t.Name())
	}
	f, err := os.OpenFile(c.path, os.O_RDWR, 0o600) // the old one, if that failed
	if err != nil {
		return errors.Join(failed, err)
	}
	c.f = f
	_, err = f.Seek(0, io.SeekEnd)
	return errors.Join(failed, err)
}

// shorter is a copy of a chain's file without its first lines.
type shorter struct {
	of   *os.File // the file that was copied
	t    *os.File
	base Mark  // where the copy begins
	upTo int64 // how much of the file was copied
}

// without makes such a copy. This takes long with many findings, so it needs no
// lock: lines are only ever added, and a file that was replaced is another one.
// size is how long the file was under the lock; what comes after may be half written.
func without(path string, of *os.File, base Mark, n int, size int64) (s shorter, err error) {
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	s = shorter{of: of, base: base}
	r := bufio.NewReaderSize(f, 1<<16)
	for range n {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return s, errors.New("fewer lines than expected")
		}
		var l link
		if err := json.Unmarshal(line, &l); err != nil {
			return s, err
		}
		s.base, s.upTo = Mark{s.base.Count + 1, l.Chain}, s.upTo+int64(len(line))
	}
	if s.t, err = os.CreateTemp(filepath.Dir(path), "state-*"); err != nil {
		return s, err
	}
	_, err = f.Seek(s.upTo, io.SeekStart)
	if err == nil {
		_, err = io.CopyN(s.t, f, size-s.upTo)
	}
	if err == nil {
		err = s.t.Sync() // what is left for later is little
	}
	if s.upTo = size; err != nil {
		discard(s.t)
	}
	return s, err
}

var errReplaced = errors.New("the file was replaced meanwhile")

// drop puts the copy in the place of the file, with what was added since. save
// must record where it then begins before the file changes.
func (c *chain) drop(s shorter, save func(Mark) error) error {
	fail := func(err error) error { discard(s.t); return err }
	if c.f != s.of {
		return fail(errReplaced)
	}
	f, err := os.Open(c.path)
	if err != nil {
		return fail(err)
	}
	_, err = f.Seek(s.upTo, io.SeekStart)
	if err == nil {
		_, err = io.Copy(s.t, f)
	}
	f.Close()
	if err == nil {
		err = save(s.base)
	}
	if err != nil {
		return fail(err)
	}
	if err := c.take(s.t); err != nil {
		return err
	}
	c.base = s.base
	return nil
}

// skipTo finishes a drop that a crash cut in two: the start was recorded but
// the file still holds the older lines.
func skipTo(path string, base Mark) error {
	if base.Count == 0 {
		return nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if n := from(b, base); n > 0 {
		return state.WriteFile(path, b[n:])
	}
	return nil
}

// Checkpoint is signed by the server. Kept somewhere else, it shows later
// whether the history before it was changed.
type Checkpoint struct {
	Time     time.Time `json:"time"`
	Findings Mark      `json:"findings"`
	Actions  Mark      `json:"actions"`
	Key      string    `json:"key"`
	Sig      string    `json:"signature,omitempty"`
}

func (c Checkpoint) bytes() []byte { c.Sig = ""; b, _ := json.Marshal(c); return b }

func loadKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, "signing.key")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		return k, state.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(k.Seed())+"\n"))
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing.key is damaged; restore it from a backup")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicKey names the server in what it signs.
func (s *Store) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

// Checkpoint signs where both histories are now.
func (s *Store) Checkpoint() Checkpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := Checkpoint{Time: s.now().UTC(), Findings: s.findings.head, Actions: s.actions.head, Key: s.PublicKey()}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, c.bytes()))
	return c
}

// CheckHistory compares a data folder with a checkpoint kept elsewhere. It
// changes nothing and works while the server runs.
func CheckHistory(dir string, c *Checkpoint) (out string, err error) {
	for range 5 {
		var m, after meta
		if m, err = readMeta(dir); err != nil {
			return "", err
		}
		out, err = checkHistory(dir, m, c)
		if err == nil {
			return out, nil
		}
		// The server may have been deleting old findings just now.
		if after, _ = readMeta(dir); after.Base == m.Base {
			return "", err
		}
	}
	return "", err
}

func readMeta(dir string) (m meta, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "server.json"))
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	return m, err
}

// follow checks one file from its base and hands over each record. It must
// pass every place in known.
func follow(dir, name string, base Mark, known []Mark, gone map[Mark]bool, each func([]byte)) (Mark, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return base, err
	}
	b = b[from(b, base):]
	head := base
	met := map[int]bool{}
	pass := func() error {
		for _, k := range known {
			if k.Count == head.Count {
				if met[k.Count] = true; k.Hash != head.Hash {
					return fmt.Errorf("%s: entry %d is not the one that was there: the history was rewritten", name, k.Count)
				}
			}
		}
		return nil
	}
	if err := pass(); err != nil {
		return head, err
	}
	for i := 1; ; i++ {
		line, rest, whole := bytes.Cut(b, []byte("\n"))
		if !whole {
			break // still being written
		}
		b = rest
		var l link
		err := json.Unmarshal(line, &l)
		if err == nil && l.Gone {
			if !gone[Mark{head.Count + 1, l.Chain}] {
				return head, fmt.Errorf("%s: line %d was emptied, and no action says so", name, i)
			}
		} else if err != nil || next(head.Hash, l.Rec) != l.Chain {
			return head, fmt.Errorf("%s: line %d was changed, or one before it was removed", name, i)
		}
		head = Mark{head.Count + 1, l.Chain}
		if err := pass(); err != nil {
			return head, err
		}
		if !l.Gone {
			each(l.Rec)
		}
	}
	for _, k := range known {
		if k.Count > base.Count && !met[k.Count] {
			return head, fmt.Errorf("%s: entries at the end are missing: there were %d", name, k.Count)
		}
	}
	return head, nil
}

func checkHistory(dir string, m meta, c *Checkpoint) (string, error) {
	if m.Broken != "" {
		return "", errors.New("the server itself found the history changed: " + m.Broken)
	}
	fs, as := []Mark{m.Head}, []Mark{m.Done}
	if c != nil {
		key, e1 := base64.StdEncoding.DecodeString(c.Key)
		sig, e2 := base64.StdEncoding.DecodeString(c.Sig)
		if e1 != nil || e2 != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, c.bytes(), sig) {
			return "", errors.New("the checkpoint's signature is wrong")
		}
		fs, as = append(fs, c.Findings), append(as, c.Actions)
	}
	var why *Action
	gone := map[Mark]bool{}
	actions, err := follow(dir, "actions.jsonl", m.ActionBase, as, nil, func(b []byte) {
		var a Action
		if json.Unmarshal(b, &a) != nil {
			return
		}
		for _, e := range a.Erased {
			gone[e] = true
		}
		if a.Begins != nil && *a.Begins == m.Base {
			why = &a
		}
	})
	if err != nil {
		return "", err
	}
	findings, err := follow(dir, "findings.jsonl", m.Base, fs, gone, func([]byte) {})
	if err != nil {
		return "", err
	}
	if m.Base.Count > 0 && why == nil {
		return "", errors.New("findings.jsonl: older findings are missing, and no action says that they were deleted")
	}
	out := fmt.Sprintf("%d findings, unbroken\n%d administrator actions, unbroken\n", findings.Count-m.Base.Count, actions.Count-m.ActionBase.Count)
	if len(gone) > 0 {
		out += fmt.Sprintf("%d findings were erased at someone's request; the actions say when and by whom.\n", len(gone))
	}
	if why != nil {
		out += fmt.Sprintf("Older findings are gone: %s UTC, %s %s.\n", why.Time.Format("2006-01-02 15:04"), why.Who, why.What)
	}
	switch {
	case c == nil:
		return out + "Without a checkpoint kept elsewhere, this does not rule out that everything was rewritten.\n", nil
	case c.Findings.Count < m.Base.Count || c.Actions.Count < m.ActionBase.Count:
		out += "THE CHECKPOINT CANNOT BE COMPARED: everything it covers was deleted since. Is the deletion above one you expect?\n"
	default:
		out += "They continue the checkpoint of " + c.Time.Format("2006-01-02 15:04:05") + " UTC.\n"
	}
	return out + "The checkpoint's key: " + c.Key + "\nCompare it with the one you noted.\n", nil
}

// from is where in the file the chain begins: a crash can leave older lines.
func from(b []byte, base Mark) int {
	if base.Count == 0 {
		return 0
	}
	want, at := []byte(`{"chain":"`+base.Hash+`",`), 0
	if !bytes.HasPrefix(b, want) {
		i := bytes.Index(b, append([]byte("\n"), want...))
		if i < 0 {
			return 0
		}
		at = i + 1
	}
	i := bytes.IndexByte(b[at:], '\n')
	if i < 0 {
		return 0
	}
	return at + i + 1
}
