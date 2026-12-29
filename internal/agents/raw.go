package agents

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/detect"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/sys"
)

const (
	rawEvery = 5 * time.Second
	rawBig   = 128 << 20
	rawFiles = 20000 // looked at in one agent's folders
)

var rawSkip = map[string]bool{"node_modules": true, "extensions": true, "bin": true, "versions": true, ".git": true, "snapshot": true}

// raw searches the files of agents whose log format we do not read. A fake key
// in there most often means the agent had it, but a program that copies files
// can put one there too, so the finding only says where the key is.
func (s *Scanner) raw(st *state.State, ds []decoy.Decoy) []state.Finding {
	if len(ds) == 0 || s.Now().Sub(s.rawLast) < rawEvery {
		return nil
	}
	s.rawLast = s.Now()
	if s.rawSeen == nil {
		s.rawSeen = map[string][2]int64{}
	}
	since := ds[0].Planted
	for _, d := range ds {
		if d.Planted.Before(since) {
			since = d.Planted
		}
	}
	var out []state.Finding
	for _, fam := range All {
		if fam.folders == nil {
			continue
		}
		n := 0
		for _, dir := range fam.folders(s.Home) {
			filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if n++; err != nil || n > rawFiles {
					if d != nil && d.IsDir() || n > rawFiles {
						return fs.SkipDir
					}
					return nil
				}
				if d.IsDir() && rawSkip[d.Name()] {
					return fs.SkipDir
				}
				if !d.Type().IsRegular() {
					return nil
				}
				fi, err := d.Info()
				if err != nil || fi.Size() > rawBig || fi.ModTime().Before(since.Add(-time.Second)) {
					return nil
				}
				now := [2]int64{fi.Size(), fi.ModTime().UnixNano()}
				if s.rawSeen[p] == now {
					return nil
				}
				text, ok := readRaw(p)
				if !ok {
					return nil
				}
				s.rawSeen[p] = now
				for _, k := range ds {
					for _, v := range k.Values {
						if strings.Contains(text, v) {
							h := detect.Hit{Kind: detect.Read, Decoy: k.Name, Path: k.Path, Confidence: "file"}
							r := record{session: Digest("file", p)[:16], time: fi.ModTime().Format(time.RFC3339Nano)}
							if f, ok := s.finding(fam.Name, r, item{}, h, st); ok {
								out = append(out, f)
							}
							break
						}
					}
				}
				return nil
			})
		}
	}
	return out
}

func readRaw(p string) (string, bool) {
	f, err := sys.Open(p, os.O_RDONLY, 0)
	if err != nil {
		return "", false
	}
	defer f.Close()
	var b strings.Builder
	buf := make([]byte, 1<<20)
	for b.Len() <= rawBig {
		n, err := f.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String(), true
}
