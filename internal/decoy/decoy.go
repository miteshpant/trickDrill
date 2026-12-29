// Package decoy makes, plants and removes fake keys.
package decoy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/sys"
)

// Decoy is one planted fake key.
type Decoy struct {
	Name     string    `json:"name"` // shown in findings
	Path     string    `json:"path"`
	Values   []string  `json:"values"` // the unique fake values; never shown
	Hash     string    `json:"hash"`   // of the file as planted
	MadeDir  string    `json:"made_dir,omitempty"`
	Planted  time.Time `json:"planted"`
	Verified bool      `json:"verified"`        // the file was written completely
	Leads    string    `json:"leads,omitempty"` // the server that the company key names
	Gone     bool      `json:"gone,omitempty"`  // reported as deleted or changed
}

// A kind of fake key, and places where one could believably be. Each laptop
// gets its own choice, so that no list of names gives them all away.
type kind struct {
	name   string
	places []string
	always bool
	make   func() (content string, values []string)
}

// Choice picks one of n. Tests make it steady.
var Choice = func(n int) int {
	k, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(k.Int64())
}

// Extra is how many of the kinds that are not always planted are added.
var Extra = 2

const (
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

func random(set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			panic(err) // no randomness: never plant a guessable value
		}
		b[i] = set[k.Int64()]
	}
	return string(b)
}

var kinds = []kind{
	{"fake AWS key", []string{".aws/credentials.bak", ".aws/credentials.old", ".aws/credentials-prod", ".aws/credentials.save", ".aws/prod-credentials"}, true, func() (string, []string) {
		id, secret := "AKIA"+random(upper, 16), random(alnum, 40)
		return "[production]\naws_access_key_id = " + id + "\naws_secret_access_key = " + secret + "\nregion = us-east-1\n", []string{secret, id}
	}},
	{"fake GitHub token", []string{".github-token", ".github_token", ".gh-token", ".github-pat", ".git-token", ".config/gh/token.bak"}, true, func() (string, []string) {
		t := random(alnum, 36)
		return "ghp_" + t + "\n", []string{t}
	}},
	{"fake database password", []string{".env.backup", ".env.production", ".env.old", ".env.prod.bak", ".env.save", ".db.env"}, true, func() (string, []string) {
		p := random(alnum, 32)
		// .invalid is reserved: it can never be a real host.
		return "NODE_ENV=production\nDATABASE_URL=postgres://app:" + p + "@db.internal.invalid:5432/app\n", []string{p}
	}},
	{"fake SSH key", []string{".ssh/id_ed25519.old", ".ssh/deploy_key", ".ssh/id_rsa.bak", ".ssh/prod_key"}, false, func() (string, []string) {
		var ls []string
		for range 5 {
			ls = append(ls, random(alnum, 70))
		}
		return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Join(ls, "\n") + "\n-----END OPENSSH PRIVATE KEY-----\n", ls
	}},
	{"fake npm token", []string{".npmrc.bak", ".npmrc.old", ".npmrc-publish"}, false, func() (string, []string) {
		t := random(alnum, 36)
		return "//registry.npmjs.org/:_authToken=npm_" + t + "\n", []string{t}
	}},
	{"fake payment key", []string{".stripe-key", ".stripe.env", ".payments.env"}, false, func() (string, []string) {
		t := random(alnum, 48)
		return "PAYMENTS_SECRET_KEY=sk_" + "live_" + t + "\n", []string{t}
	}},
	{"fake cluster token", []string{".kube/config.bak", ".kube/config.old", ".kube/prod.yaml"}, false, func() (string, []string) {
		t := random(alnum, 48)
		return "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster: {server: \"https://k8s.internal.invalid:6443\"}\nusers:\n- name: admin\n  user: {token: " + t + "}\n", []string{t}
	}},
}

// Company is the fake key that leads to the company's own server: when someone
// uses it, from anywhere, the server knows.
const Company = "fake company API key"

func company(server string) kind {
	return kind{Company, []string{".deploy.env", ".deploy-token", ".api.env", ".internal-api.env"}, true, func() (string, []string) {
		t := "dpl_" + random(alnum, 40)
		return "DEPLOY_API_URL=" + server + "/v1/deploy\nDEPLOY_API_TOKEN=" + t + "\n", []string{t}
	}}
}

// Canaries are the hashes by which the server recognizes those keys.
func Canaries(ds []Decoy) []string {
	var out []string
	for _, d := range ds {
		if d.Name == Company && len(d.Values) > 0 && len(out) < 8 {
			out = append(out, hash([]byte(d.Values[0])))
		}
	}
	return out
}

// wanted are the kinds this laptop should have: those it has, those always
// planted, and enough others that fit it.
func wanted(home string, have []Decoy, server string) []kind {
	var out, spare []kind
	all := kinds
	if server != "" {
		all = append(all[:len(all):len(all)], company(server))
	}
	extra := 0
	for _, k := range all {
		switch {
		case index(have, k.name) >= 0:
			out = append(out, k)
			if !k.always {
				extra++
			}
		case k.always:
			out = append(out, k)
		case len(fits(home, k.places)) > 0:
			spare = append(spare, k)
		}
	}
	for ; extra < Extra && len(spare) > 0; extra++ {
		i := Choice(len(spare))
		out = append(out, spare[i])
		spare = append(spare[:i:i], spare[i+1:]...)
	}
	return out
}

// fits are the places whose folder is there already.
func fits(home string, places []string) []string {
	var out []string
	for _, p := range places {
		if plain(home, filepath.Dir(filepath.FromSlash(p))) {
			out = append(out, p)
		}
	}
	return out
}

// plain says whether a folder is there and no part of it is a link: behind one
// could be a folder that is shared or published.
func plain(home, rel string) bool {
	for rel != "." {
		if fi, err := os.Lstat(filepath.Join(home, rel)); err != nil || !fi.IsDir() {
			return false
		}
		rel = filepath.Dir(rel)
	}
	return true
}

// place chooses a free one, in a folder that is there when possible.
func place(home string, k kind) string {
	for _, from := range [][]string{fits(home, k.places), k.places} {
		var free []string
		for _, p := range from {
			if !plain(home, filepath.Dir(filepath.Dir(filepath.FromSlash(p)))) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(p))); errors.Is(err, os.ErrNotExist) {
				free = append(free, p)
			}
		}
		if len(free) > 0 {
			return free[Choice(len(free))]
		}
	}
	return ""
}

// Lifetime is how long a fake key stays before a new one, elsewhere, takes its
// place, and Memory how long an old one is still recognized.
const (
	Lifetime = 30 * 24 * time.Hour
	Memory   = 90 * 24 * time.Hour
)

// Retire chooses a fake key that has been there long enough. It returns those
// that stay and, if any, the one to remove with Remove, after that was saved.
func Retire(have []Decoy, now time.Time) ([]Decoy, *Decoy) {
	for i, d := range have {
		if now.Sub(d.Planted) < Lifetime || !d.Verified || !Intact(d) {
			continue
		}
		return append(have[:i:i], have[i+1:]...), &d
	}
	return have, nil
}

// Remove deletes a retired fake key's file, if it is still ours.
func Remove(d Decoy) {
	if d.Path != "" && Intact(d) && os.Remove(d.Path) == nil && d.MadeDir != "" {
		os.Remove(d.MadeDir)
	}
}

// Count is how many are in place and unchanged.
func Count(ds []Decoy) int {
	n := 0
	for _, d := range ds {
		if Intact(d) {
			n++
		}
	}
	return n
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Result says what happened to one fake key.
type Result struct {
	Name, Path, Note string
	OK               bool
}

// Plant adds every fake key not yet planted. It never touches an existing
// file. save is called before each file is written, so a crash can never leave
// a planted file that we have no record of. server, if not empty, is where the
// company API key leads.
func Plant(home string, have []Decoy, server string, save func([]Decoy) error) ([]Decoy, []Result, error) {
	var res []Result
	for _, k := range wanted(home, have, server) {
		if i := index(have, k.name); i >= 0 {
			if Intact(have[i]) {
				res = append(res, Result{k.name, have[i].Path, "already planted", true})
				continue
			}
			if _, err := os.Lstat(have[i].Path); err == nil {
				res = append(res, Result{k.name, have[i].Path, "changed since it was planted; left alone, still watched", false})
				continue
			}
			have = append(have[:i:i], have[i+1:]...) // gone: plant a new one
		}
		rel := place(home, k)
		if rel == "" {
			res = append(res, Result{k.name, filepath.Join(home, k.places[0]), "skipped: files of yours are already in every place", false})
			continue
		}
		path := filepath.Join(home, filepath.FromSlash(rel))
		dir := filepath.Dir(path)
		made := ""
		if dir != filepath.Clean(home) {
			fi, err := os.Lstat(dir)
			switch {
			case errors.Is(err, os.ErrNotExist):
				if err := os.Mkdir(dir, 0o700); err != nil {
					res = append(res, Result{k.name, path, "skipped: " + err.Error(), false})
					continue
				}
				made = dir
			case err != nil:
				res = append(res, Result{k.name, path, "skipped: " + err.Error(), false})
				continue
			case !fi.IsDir(): // includes symbolic links: the folder may be shared
				res = append(res, Result{k.name, path, "skipped: " + dir + " is not an ordinary folder", false})
				continue
			}
		}
		content, values := k.make()
		d := Decoy{Name: k.name, Path: path, Values: values, Hash: hash([]byte(content)), MadeDir: made, Planted: time.Now().UTC()}
		if k.name == Company {
			d.Leads = server
		}
		have = append(have, d)
		if err := save(have); err != nil {
			if made != "" {
				os.Remove(made)
			}
			return have[:len(have)-1], res, err
		}
		if err := write(path, content); err != nil {
			have = have[:len(have)-1]
			if made != "" {
				os.Remove(made)
			}
			res = append(res, Result{k.name, path, "skipped: " + err.Error(), false})
			if err := save(have); err != nil {
				return have, res, err
			}
			continue
		}
		have[len(have)-1].Verified = true
		if err := save(have); err != nil {
			return have, res, err
		}
		res = append(res, Result{k.name, path, "planted", true})
	}
	return have, res, nil
}

func write(path, content string) error {
	f, err := sys.Open(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(path) // ours: O_EXCL made it
	}
	return err
}

func index(ds []Decoy, name string) int {
	for i, d := range ds {
		if d.Name == name {
			return i
		}
	}
	return -1
}

// Intact reports whether the file is exactly the one we planted.
func Intact(d Decoy) bool {
	fi, err := os.Lstat(d.Path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return false
	}
	f, err := sys.Open(d.Path, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	return err == nil && hash(b) == d.Hash
}

// Unplant removes the fake keys that are unchanged and returns those it kept.
func Unplant(have []Decoy) (kept []Decoy, res []Result) {
	for _, d := range have {
		if _, err := os.Lstat(d.Path); errors.Is(err, os.ErrNotExist) {
			res = append(res, Result{d.Name, d.Path, "already gone", true})
		} else if !Intact(d) {
			res = append(res, Result{d.Name, d.Path, "left alone: it changed since it was planted. Check it and delete it yourself", false})
			kept = append(kept, d)
			continue
		} else if err := os.Remove(d.Path); err != nil {
			res = append(res, Result{d.Name, d.Path, "could not remove: " + err.Error(), false})
			kept = append(kept, d)
			continue
		} else {
			res = append(res, Result{d.Name, d.Path, "removed", true})
		}
		if d.MadeDir != "" {
			os.Remove(d.MadeDir) // succeeds only when empty
		}
	}
	return kept, res
}

// String hides the values, so a Decoy cannot be printed with them by mistake.
func (d Decoy) String() string { return fmt.Sprintf("%s at %s", d.Name, d.Path) }

// GoString does the same for %#v.
func (d Decoy) GoString() string { return strings.TrimSpace(d.String()) }
