package shield

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Plan is what the agent gets to see. Everything else in the home folder, and
// everything not of the system, is simply not there.
type Plan struct {
	Home, Project string
	Program       string // what to start, and its arguments
	Args, Env     []string
	Write         []string // folders it may change
	Read          []string // folders and files it may read
	Fixed         []string // inside Write, but not to be changed
	Hidden        []string // inside Write, but covered
	Copies        []string // files it gets a copy of
	Watch         []string // to compare at the end
}

func inside(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Lists are the person's own additions.
type Lists struct {
	Hide []string `json:"hide,omitempty"`
	Show []string `json:"show,omitempty"`
}

// NewPlan decides what to show. All paths must exist and are made real.
func NewPlan(home, project, program string, a Agent, l Lists) (*Plan, []string, error) {
	var notes []string
	home, err := filepath.EvalSymlinks(home)
	if err != nil {
		return nil, nil, err
	}
	if project, err = filepath.EvalSymlinks(project); err != nil {
		return nil, nil, err
	}
	if inside(home, project) {
		return nil, nil, errors.New("start it in the folder of a project, not in your home folder or above it: the agent could reach everything there")
	}
	if rest, ok := strings.CutPrefix(project, home+"/"); ok && strings.HasPrefix(rest, ".") {
		return nil, nil, errors.New("this folder belongs to a program's settings, not to a project")
	}
	for _, d := range []string{"/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/run", "/boot", "/System", "/Library", "/Applications", "/private/etc"} {
		if inside(project, d) {
			return nil, nil, fmt.Errorf("%s is part of the system, not a project", d)
		}
	}
	for _, d := range []string{"/tmp", "/var", "/var/tmp", "/private/tmp", "/private/var", "/home", "/Users", "/opt", "/srv", "/mnt", "/media", "/Volumes"} {
		if project == d {
			return nil, nil, fmt.Errorf("%s holds more than one project; start it in the project's own folder", d)
		}
	}
	p := &Plan{Home: home, Project: project, Write: []string{project}}
	for _, f := range a.Folders {
		if d := filepath.Join(home, f); exists(d) {
			if real, err := filepath.EvalSymlinks(d); err != nil || real != d {
				return nil, nil, fmt.Errorf("%s is a link; the shield cannot hold it safely", d)
			}
			p.Write = append(p.Write, d)
		}
	}
	for _, f := range a.Fixed {
		d := filepath.Join(home, f)
		if !exists(filepath.Join(home, strings.Split(f, "/")[0])) {
			continue
		}
		if _, err := os.Lstat(d); err != nil && runtime.GOOS == "linux" {
			// What is not there cannot be held, and the agent could make it. An empty one does nothing.
			switch filepath.Ext(d) {
			case ".json":
				err = os.WriteFile(d, []byte("{}\n"), 0o600)
			case ".toml", ".md":
				err = os.WriteFile(d, nil, 0o600)
			default:
				err = os.Mkdir(d, 0o700)
			}
			if err != nil {
				return nil, nil, err
			}
		}
		if real, err := filepath.EvalSymlinks(d); err == nil && real != d {
			// The agent could put its own in place of the link. It is looked at in the end.
			p.Watch = append(p.Watch, real)
			notes = append(notes, d+" is a link: it is not held, only compared at the end")
			continue
		}
		p.Fixed = append(p.Fixed, d)
	}
	for _, f := range a.Copies {
		if d := filepath.Join(home, f); exists(d) {
			p.Copies = append(p.Copies, d)
		}
	}
	for _, f := range tools {
		d := filepath.Join(home, f)
		if !exists(d) {
			continue
		}
		if strings.HasSuffix(f, ".gitconfig") || strings.HasSuffix(f, "git/config") {
			if b, err := os.ReadFile(d); err != nil || secretURL.Match(b) || strings.Contains(strings.ToLower(string(b)), "extraheader") {
				notes = append(notes, d+" holds a password or cannot be read, so it is hidden")
				continue
			}
		}
		p.Read = append(p.Read, d)
	}
	// The program itself, by its name and by where that leads.
	real, err := filepath.EvalSymlinks(program)
	if err != nil {
		return nil, nil, err
	}
	p.Program = program
	for _, f := range []string{program, real} {
		if (inside(f, home) || !system(f)) && !p.shows(f) {
			d := filepath.Dir(f)
			if inside(home, d) {
				d = f
			}
			p.Read = append(p.Read, d)
		}
	}
	for _, s := range l.Show {
		if exists(s) && !p.shows(s) {
			p.Read = append(p.Read, s)
		}
	}
	// In the project: what holds secrets, and what runs later.
	shown := func(f string) bool { return slices.Contains(l.Show, f) }
	n := 0
	filepath.WalkDir(project, func(f string, e fs.DirEntry, err error) error {
		if n++; n > 200000 {
			notes = append(notes, "the project is very large; files named .env deep inside it were not looked for")
			return fs.SkipAll
		}
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if strings.HasPrefix(e.Name(), LockFolder) {
				p.Hidden = append(p.Hidden, f)
				return fs.SkipDir
			}
			if e.Name() == "node_modules" || e.Name() == ".git" && f != filepath.Join(project, ".git") {
				return fs.SkipDir
			}
			if f == filepath.Join(project, ".git") {
				return fs.SkipDir
			}
			return nil
		}
		if e.Type()&fs.ModeSocket != 0 { // leads to a program outside
			p.Hidden = append(p.Hidden, f)
		} else if secretFile(e.Name()) && !shown(f) {
			p.Hidden = append(p.Hidden, f)
		}
		return nil
	})
	for _, d := range append(slices.Clone(p.Write[1:]), filepath.Join(project, ".git")) {
		filepath.WalkDir(d, func(f string, e fs.DirEntry, err error) error {
			if err == nil && e.Type()&fs.ModeSocket != 0 {
				p.Hidden = append(p.Hidden, f)
			}
			if err == nil && e.IsDir() && e.Name() == "objects" {
				return fs.SkipDir
			}
			return nil
		})
	}
	for _, h := range l.Hide {
		if exists(h) && !slices.Contains(p.Hidden, h) {
			for _, w := range append(slices.Clone(p.Write), p.Read...) {
				if inside(h, w) {
					p.Hidden = append(p.Hidden, h)
					break
				}
			}
		}
		if inside(project, h) {
			return nil, nil, fmt.Errorf("this project is inside %s, which is hidden", h)
		}
	}
	for _, h := range p.Hidden {
		if fi, err := os.Lstat(h); err != nil {
			return nil, nil, err
		} else if fi.Mode()&os.ModeSymlink != 0 {
			notes = append(notes, h+" is a link; what it leads to is hidden only if it lies outside the project")
		} else if fi.Mode().IsRegular() && names(fi) > 1 {
			notes = append(notes, h+" has a second name; under that name the agent may still read it")
		}
	}
	p.Hidden = slices.DeleteFunc(p.Hidden, func(h string) bool { fi, _ := os.Lstat(h); return fi.Mode()&os.ModeSymlink != 0 })
	if index, err := os.ReadFile(filepath.Join(project, ".git", "index")); err == nil {
		for _, h := range p.Hidden { // it looks empty inside, and "git commit -a" would take that
			if r, err := filepath.Rel(project, h); err == nil && !strings.HasPrefix(r, "..") && bytes.Contains(index, []byte(filepath.ToSlash(r)+"\x00")) {
				notes = append(notes, r+" is in git and hidden: if the agent commits everything, it commits an empty one. Look at its commits before you push")
			}
		}
	}
	if fi, err := os.Lstat(filepath.Join(project, ".git")); err == nil && !fi.IsDir() {
		notes = append(notes, "this is a second working copy (git worktree): git will not work inside, because its data lies outside the project")
	}
	for _, f := range later {
		if d := filepath.Join(project, f); exists(d) {
			if real, err := filepath.EvalSymlinks(d); err != nil || real != d {
				return nil, nil, fmt.Errorf("%s is a link; the shield cannot hold it safely", d)
			}
			p.Fixed = append(p.Fixed, d)
		}
	}
	hooks, origins, named := gitSays(project)
	if hooks != "" {
		p.Watch = append(p.Watch, hooks)
		origins = append(origins, hooks)
	}
	p.Watch = append(p.Watch, named...)
	for _, d := range origins {
		held := !exists(d)
		for _, f := range p.Fixed {
			held = held || inside(d, f)
		}
		if held {
			continue
		}
		if real, err := filepath.EvalSymlinks(d); err != nil || real != d {
			return nil, nil, fmt.Errorf("%s is a link; the shield cannot hold it safely", d)
		}
		p.Fixed = append(p.Fixed, d)
	}
	return p, notes, nil
}

func system(f string) bool {
	for _, d := range systemDirs {
		if inside(f, d) {
			return true
		}
	}
	return false
}

func (p *Plan) shows(f string) bool {
	for _, d := range append(slices.Clone(p.Read), p.Write...) {
		if inside(f, d) {
			return true
		}
	}
	return false
}

// LockFolder is where lock keeps files while it works; one that was left by a
// crash can hold a readable secret.
const LockFolder = ".trickdrill-lock-"

func secretFile(n string) bool {
	if strings.HasSuffix(n, ".rwp") { // locked, but it could be deleted, or taken to try keys on
		return true
	}
	if n == ".env" || strings.HasPrefix(n, ".env.") {
		for _, s := range []string{"example", "sample", "template", "dist", "defaults"} {
			if strings.HasSuffix(n, s) {
				return false
			}
		}
		return true
	}
	return n == ".npmrc" || n == ".pypirc" || n == ".netrc" || strings.HasSuffix(n, ".pem") || strings.HasSuffix(n, ".p12") || strings.HasSuffix(n, ".tfstate") || n == "id_rsa" || n == "id_ed25519"
}

// GitEnv is for asking git about a folder that may be a trap: its settings can
// name programs for fetching what is missing, and git would start them.
func GitEnv() []string {
	return append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
}
