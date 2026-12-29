package shield

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

// later are files in a project that make programs run outside the guard, when
// the person next uses git, an editor or an agent there.
var later = []string{".git/hooks", ".git/config", ".vscode", ".idea", ".envrc", ".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".mcp.json", ".codex", ".gemini/settings.json", ".devcontainer", ".husky"}

// tops are the same by their first part: found at any depth.
var tops = map[string]bool{".vscode": true, ".idea": true, ".envrc": true, ".claude": true, ".mcp.json": true, ".codex": true, ".gemini": true, ".devcontainer": true, ".husky": true}

// gitSays asks git, as the person would use it here, which files its settings
// come from, where its hooks are, and which files of the project they name.
// Reading settings starts no program.
func gitSays(project string) (hooks string, origins, named []string) {
	git := func(args ...string) string {
		c := exec.Command("git", append([]string{"-C", project}, args...)...)
		c.Env = GitEnv()
		b, err := c.Output()
		if err != nil {
			return ""
		}
		return string(b)
	}
	top := strings.TrimSuffix(git("rev-parse", "--show-toplevel"), "\n")
	if top == "" {
		return
	}
	in := func(p string) string {
		if !filepath.IsAbs(p) {
			p = filepath.Join(top, p)
		}
		if p = filepath.Clean(p); p != project && inside(p, project) {
			return p
		}
		return ""
	}
	parts := strings.Split(git("config", "--includes", "--show-origin", "--null", "--list"), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		if f, ok := strings.CutPrefix(parts[i], "file:"); ok {
			if f = in(f); f != "" && !slices.Contains(origins, f) {
				origins = append(origins, f)
			}
		}
		key, value, _ := strings.Cut(parts[i+1], "\n")
		if strings.EqualFold(key, "core.hookspath") {
			hooks = in(value)
			continue
		}
		for _, w := range strings.FieldsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`"';|&()`, r) }) {
			if f := in(w); f != "" && exists(f) {
				named = append(named, f)
			}
		}
	}
	return
}

// Later gives the state of what can run later, to compare before and after.
func (p *Plan) Later(a Agent) map[string]string {
	out := map[string]string{}
	add := func(root string) {
		filepath.WalkDir(root, func(f string, e fs.DirEntry, err error) error {
			if err == nil && len(out) < 50000 && !e.IsDir() && !(strings.HasSuffix(f, ".sample") && strings.Contains(f, "/hooks/")) {
				if fi, err := e.Info(); err == nil {
					out[f] = fmt.Sprint(fi.Size(), fi.ModTime().UnixNano(), fi.Mode(), ID(fi))
				}
			}
			return nil
		})
	}
	n := 0
	filepath.WalkDir(p.Project, func(f string, e fs.DirEntry, err error) error {
		if n++; n > 200000 {
			return fs.SkipAll
		}
		if err != nil || f == p.Project {
			return nil
		}
		name := strings.ToLower(e.Name()) // as a Mac sees it
		switch {
		case name == "node_modules" && e.IsDir():
			return fs.SkipDir
		case name == ".git" && e.IsDir():
			add(filepath.Join(f, "hooks"))
			add(filepath.Join(f, "config"))
			add(filepath.Join(f, "config.worktree"))
			for _, m := range deep(filepath.Join(f, "modules")) {
				add(m)
			}
			return fs.SkipDir
		case name == ".git" || tops[name]:
			add(f)
			if e.IsDir() {
				return fs.SkipDir
			}
		case e.IsDir() && exists(filepath.Join(f, "HEAD")) && exists(filepath.Join(f, "objects")): // one without files
			add(filepath.Join(f, "hooks"))
			add(filepath.Join(f, "config"))
		}
		return nil
	})
	for _, f := range p.Watch {
		add(f)
	}
	for _, f := range a.Fixed {
		add(filepath.Join(p.Home, f))
	}
	for _, f := range p.Copies { // changes all the time; what matters is which programs it starts
		var v any
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &v) == nil {
			var found []string
			servers(v, &found)
			slices.Sort(found)
			out[f] = strings.Join(found, "\n")
		}
	}
	return out
}

func deep(modules string) (out []string) {
	filepath.WalkDir(modules, func(f string, e fs.DirEntry, err error) error {
		if err == nil && e.IsDir() && (e.Name() == "objects" || e.Name() == "refs") {
			return fs.SkipDir
		}
		if err == nil && (e.Name() == "hooks" || e.Name() == "config") {
			out = append(out, f)
			if e.IsDir() {
				return fs.SkipDir
			}
		}
		return nil
	})
	return
}

func servers(v any, out *[]string) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if k == "mcpServers" || k == "hooks" {
				if b, _ := json.Marshal(x); len(b) > 2 {
					*out = append(*out, string(b))
				}
				continue
			}
			servers(x, out)
		}
	case []any:
		for _, x := range v {
			servers(x, out)
		}
	}
}

// Show writes a path so that it can be read and does nothing to a terminal.
func Show(p string) string {
	p = strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, p)
	if r := []rune(p); len(r) > 300 {
		p = "..." + string(r[len(r)-297:])
	}
	return p
}
