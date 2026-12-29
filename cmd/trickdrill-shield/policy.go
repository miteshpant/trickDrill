package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/miteshpant/trickdrill/internal/shield"
	"github.com/miteshpant/trickdrill/internal/sys"
)

// policy is what the company decided. Its software for managing laptops puts
// the file there; no server of ours sends it.
type policy struct {
	Agents []string `json:"agents,omitempty"` // that may run; empty means any
	Allow  []string `json:"allow,omitempty"`
	Forbid []string `json:"forbid,omitempty"`
	Hide   []string `json:"hide,omitempty"` // full paths, or from ~/
	// PeopleMayAdd lets people allow and show more than this.
	PeopleMayAdd bool `json:"people_may_add,omitempty"`
}

func policyFile() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/TrickDrill Shield/policy.json"
	}
	return "/etc/trickdrill-shield/policy.json"
}

// readPolicy gives nil if there is none. One that is there but that others than
// the administrator could have written, or that is not fully understood, is an
// error: then no agent starts. Every folder below top must be as safe.
func readPolicy(top, file string, owner uint32) (*policy, error) {
	bad := func(p, why string) error { return fmt.Errorf("your company's policy %s: %s %s", file, p, why) }
	safe := func(p string, fi fs.FileInfo) error {
		who, ok := sys.Owner(fi)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return bad(p, "is a link")
		case !ok || who != owner:
			return bad(p, "does not belong to the administrator")
		case fi.Mode().Perm()&0o022 != 0:
			return bad(p, "can be changed by others")
		}
		return nil
	}
	if _, err := os.Lstat(file); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	for d := filepath.Dir(file); d != top; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		if err != nil {
			return nil, bad(d, "cannot be read: "+err.Error())
		}
		if err := safe(d, fi); err != nil {
			return nil, err
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	f, err := sys.Open(file, os.O_RDONLY, 0)
	if err != nil {
		return nil, bad("it", "cannot be read: "+err.Error())
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil, bad("it", "is not an ordinary file")
	}
	if err := safe("it", fi); err != nil {
		return nil, err
	}
	var p policy
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, bad("it", "cannot be read: "+err.Error())
	}
	b = bytes.TrimPrefix(b, []byte("\ufeff")) // some editors put it there
	if k := twice(b); k != "" {
		return nil, bad(fmt.Sprintf("%q", k), "is there twice")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return nil, bad("it", "cannot be understood: "+err.Error())
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, bad("it", "has more after its end")
	}
	if p.Agents != nil && len(p.Agents) == 0 {
		return nil, bad("agents", "is empty; leave it out to let every agent run")
	}
	for _, l := range [][]string{p.Allow, p.Forbid} {
		for i, n := range l {
			if l[i], err = shield.Tidy(n); err != nil {
				return nil, bad(fmt.Sprintf("%q", n), "is not a name")
			}
		}
	}
	for _, h := range p.Hide {
		// Written plainly, so that it cannot mean all of the home folder, or /.
		rest, home := strings.CutPrefix(h, "~/")
		if home {
			rest = "/" + rest
		}
		if rest = strings.TrimSuffix(rest, "/"); !filepath.IsAbs(rest) || filepath.Clean(rest) != rest || rest == "/" || !home && strings.Count(rest, "/") < 2 {
			return nil, bad(fmt.Sprintf("%q", h), "is not a full path, or hides too much")
		}
	}
	return &p, nil
}

// twice gives a word that is there more than once: only the last would count.
func twice(b []byte) string {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return ""
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return ""
		}
		if k = strings.ToLower(k); seen[k] {
			return k
		}
		seen[k] = true
		var skip json.RawMessage
		if d.Decode(&skip) != nil {
			return ""
		}
	}
	return ""
}

// apply joins the person's rules with the policy, which wins.
func (p *policy) apply(home string, r rules) rules {
	if p == nil {
		return r
	}
	if !p.PeopleMayAdd {
		r.Allow, r.Show = nil, nil
	}
	r.Allow = append(slices.Clone(r.Allow), p.Allow...)
	r.Forbid = append(slices.Clone(r.Forbid), p.Forbid...)
	r.Hide = slices.Clone(r.Hide)
	for _, h := range p.Hide {
		if rest, ok := strings.CutPrefix(h, "~/"); ok {
			h = filepath.Join(home, rest)
		}
		h = filepath.Clean(h)
		if real, err := filepath.EvalSymlinks(h); err == nil {
			h = real
		}
		r.Hide = append(r.Hide, h)
		r.Show = slices.DeleteFunc(slices.Clone(r.Show), func(s string) bool { return s == h || strings.HasPrefix(s, h+"/") })
	}
	return r
}

// lets says whether an agent may run.
func (p *policy) lets(name string) bool {
	return p == nil || len(p.Agents) == 0 || slices.ContainsFunc(p.Agents, func(a string) bool { return strings.EqualFold(a, name) })
}
