// Package runs is what trickdrill-shield writes down about each agent it held,
// and how trickdrill reads it. It holds back nothing itself. Any program of the
// same person can write here too, so what is read is checked, and is never more
// than "written by the shield on this laptop". It holds numbers only: no folder,
// no address and nothing the agent said.
package runs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/sys"
)

// Keep is how many runs stay on the laptop.
const Keep = 200

// Week is how far back anyone looks.
const Week = 7 * 24 * time.Hour

const most = 1_000_000 // of anything that is counted

// Run is one agent behind the guard.
type Run struct {
	ID      string    `json:"id"`
	Agent   string    `json:"agent"`
	Version string    `json:"version"`
	Policy  bool      `json:"policy,omitempty"` // the company's counted
	Start   time.Time `json:"start"`
	End     time.Time `json:"end,omitzero"`
	Blocked int       `json:"blocked,omitempty"` // tries at addresses that were not allowed
	Cut     bool      `json:"cut,omitempty"`     // ended because it took a fake key
	Planted int       `json:"planted,omitempty"` // changed files that can start programs later

	Lost bool `json:"-"` // it has no end, and the shield is gone
}

// Dir is where they are.
func Dir(home string) string { return filepath.Join(home, ".local", "state", "trickdrill-shield") }

var idRE = regexp.MustCompile(`^[a-f0-9]{32}$`)

func path(home, id, kind string) string { return filepath.Join(Dir(home), "runs", id+kind) }

func write(home string, r Run) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Join(Dir(home), "runs"), "new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path(home, r.ID, ".json"))
}

// Live is a run that has not ended. While it lasts, a file stays locked, which
// the system undoes however the shield ends.
type Live struct {
	home string
	run  Run
	lock *os.File
}

// Begin writes that a run starts, and drops the oldest.
func Begin(home, agent, version string, policy bool, now time.Time) (*Live, error) {
	dir := filepath.Join(Dir(home), "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	l := &Live{home: home, run: Run{ID: hex.EncodeToString(b), Agent: agent, Version: version, Policy: policy, Start: now.UTC()}}
	f, err := os.CreateTemp(dir, "new-") // locked before anyone knows its name
	if err != nil {
		return nil, err
	}
	l.lock = f
	if err = sys.TryLock(f); err == nil {
		if err = os.Rename(f.Name(), path(home, l.run.ID, ".live")); err == nil {
			err = write(home, l.run)
		}
	}
	if err != nil {
		os.Remove(f.Name())
		l.Drop()
		return nil, err
	}
	fs, _ := files(dir)
	for _, x := range fs[min(len(fs), Keep):] {
		id := strings.TrimSuffix(x.name, ".json")
		if !lives(home, id) {
			os.Remove(path(home, id, ".json"))
			os.Remove(path(home, id, ".live"))
		}
	}
	return l, nil
}

// End writes how it ended, and can be called again when more is known. A nil Live writes nothing.
func (l *Live) End(now time.Time, blocked, planted int, cut bool) error {
	if l == nil {
		return nil
	}
	l.run.End, l.run.Blocked, l.run.Planted, l.run.Cut = now.UTC(), min(blocked, most), min(planted, most), cut
	err := write(l.home, l.run)
	os.Remove(path(l.home, l.run.ID, ".live"))
	l.lock.Close()
	return err
}

// Drop forgets a run that never started.
func (l *Live) Drop() {
	if l == nil {
		return
	}
	os.Remove(path(l.home, l.run.ID, ".json"))
	os.Remove(path(l.home, l.run.ID, ".live"))
	l.lock.Close()
}

// lives says whether the shield of a run is still there.
func lives(home, id string) bool {
	f, err := sys.Open(path(home, id, ".live"), os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	return err == nil && fi.Mode().IsRegular() && sys.TryLock(f) != nil
}

type file struct {
	name string
	at   time.Time
}

// files gives the newest first.
func files(dir string) ([]file, error) {
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return nil, errors.New("no folder")
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(20 * Keep) // more were not made by the shield
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var out []file
	for _, n := range names {
		if id, ok := strings.CutSuffix(n, ".json"); ok && idRE.MatchString(id) {
			if fi, err := os.Lstat(filepath.Join(dir, n)); err == nil && fi.Mode().IsRegular() {
				out = append(out, file{n, fi.ModTime()})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at.After(out[j].at) })
	return out, nil
}

func read(name string, r *Run) bool {
	const size = 4 << 10
	f, err := sys.Open(name, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > size || runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, size))
	return err == nil && json.Unmarshal(b, r) == nil
}

// List gives the runs that ended in the last week, or have no end, the oldest first. What makes no sense
// is left out.
func List(home string, now time.Time) []Run {
	dir := filepath.Join(Dir(home), "runs")
	fs, err := files(dir)
	if err != nil {
		return nil
	}
	var out []Run
	for _, f := range fs[:min(len(fs), Keep)] {
		id := strings.TrimSuffix(f.name, ".json")
		alive := lives(home, id) // asked first: the shield writes the end, then lets go
		var r Run
		if !read(filepath.Join(dir, f.name), &r) || r.ID != id || r.Blocked < 0 || r.Blocked > most || r.Planted < 0 || r.Planted > most || len(r.Version) > 40 {
			continue
		}
		// Its end counts, not its start: an agent can run for weeks, and a clock
		// can be set back meanwhile.
		switch {
		case !r.End.IsZero():
			if r.End.After(now.Add(time.Minute)) || r.End.Before(now.Add(-Week)) || r.Start.After(now.Add(24*time.Hour)) {
				continue
			}
		case r.Start.After(now.Add(time.Minute)) || r.Start.Before(now.Add(-90*24*time.Hour)):
			continue
		default:
			r.Lost = !alive
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}
