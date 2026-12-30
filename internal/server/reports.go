package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/report"
	"github.com/miteshpant/trickdrill/internal/state"
)

// Key lets a program read findings, and nothing else.
type Key struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Hash    string    `json:"hash"`
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	Unnamed bool      `json:"unnamed"` // people and laptops as numbers
	Used    time.Time `json:"used,omitzero"`
}

const maxReport = 200000

// make builds a report of everything that passes the filter.
func (s *Server) make(f report.Filter, format string, unnamed bool, sees func(string) bool) ([]byte, report.Kind, error) {
	k, ok := report.Named(format)
	if !ok {
		return nil, k, errors.New("choose a format")
	}
	defer s.heavy()()
	is, _ := s.items(0, maxReport+1, f, sees)
	if len(is) > maxReport {
		return nil, k, errors.New("more than 200,000 findings; choose a shorter time")
	}
	_, broken := s.Actions(0)
	r := report.Report{Made: s.now(), By: s.URL, Version: s.Version, Chosen: f.String(), Items: is}
	if broken != "" {
		r.Warning = "The server's history was changed from outside: " + broken + "."
	}
	if k.Name == "pdf" || k.Name == "html" { // people start with the newest
		slices.Reverse(r.Items)
	}
	if unnamed {
		r = r.Unnamed()
	}
	var b bytes.Buffer
	var err error
	if k.Name == "tdz" {
		var c []byte
		if c, err = json.Marshal(s.Checkpoint()); err == nil {
			err = r.Seal(&b, s.key, c)
		}
	} else {
		err = r.Write(&b, k.Name)
	}
	return b.Bytes(), k, err
}

// heavy lets two large files be made or checked at a time; others wait. Call
// what it returns when done.
func (s *Server) heavy() (done func()) {
	s.work <- struct{}{}
	return func() { <-s.work }
}

func filter(q url.Values) (f report.Filter, err error) {
	for _, d := range []struct {
		name string
		to   *time.Time
	}{{"from", &f.From}, {"to", &f.To}} {
		if v := q.Get(d.name); v != "" {
			if *d.to, err = time.Parse("2006-01-02", v); err != nil {
				if *d.to, err = time.Parse(time.RFC3339, v); err != nil {
					return f, errors.New("a date looks like 2026-12-28")
				}
			} else if d.name == "to" {
				*d.to = d.to.AddDate(0, 0, 1) // that day as well
			}
		}
	}
	f.Owner, f.Agent, f.Severity, f.Network = q.Get("owner"), q.Get("agent"), q.Get("severity"), q.Get("network") != ""
	f.Incident = q.Get("incident")
	if f.Severity != "" && !slices.Contains(report.Severities, f.Severity) {
		return f, errors.New("no such severity")
	}
	if !text(f.Incident, 40) {
		return f, errors.New("no such incident")
	}
	if !text(f.Owner, 120) || !text(f.Agent, 60) {
		return f, errors.New("no such owner or agent")
	}
	return f, nil
}

func (s *Server) reportsPage(w http.ResponseWriter, status int, me session, problem, newKey string) {
	ls, rs := s.look(me)
	owners, agents := map[string]bool{}, map[string]bool{}
	for _, l := range ls {
		owners[l.Owner] = true
	}
	for r := range rs {
		owners[r.Owner], agents[r.Agent] = true, true
	}
	s.Store.mu.Lock()
	keys := slices.Clone(s.m.Keys)
	sent := map[string]int{}
	for k, v := range s.m.Sent {
		sent[k] = v
	}
	head := s.findings.head.Count
	s.Store.mu.Unlock()
	type row struct{ Name, Type, State, Problem string }
	var to []row
	if s.Sending != nil {
		s.mu.Lock()
		for _, d := range s.Sending.Destinations {
			st := strconv.Itoa(max(0, head-sent[d.Name])) + " waiting"
			if d.paused {
				st = "reports only"
			}
			to = append(to, row{d.Name, d.Type, st, s.troubles[d.Name]})
		}
		for _, r := range s.Sending.Reports {
			to = append(to, row{r.Name, r.Format + " each " + r.Every, "to " + r.To, s.troubles[r.Name]})
		}
		s.mu.Unlock()
	}
	s.page(w, status, "reports", map[string]any{"Me": me.who, "Admin": me.admin(), "All": me.role != manager, "Kinds": report.Kinds, "Owners": sorted(owners), "Agents": sorted(agents),
		"Keys": keys, "NewKey": newKey, "URL": s.URL, "Problem": problem, "To": to, "Imports": s.imports(), "Now": s.now(), "Week": s.now().UTC().AddDate(0, 0, -7).Format("2006-01-02")})
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, me session) {
	q := r.URL.Query()
	f, err := filter(q)
	var b []byte
	var k report.Kind
	if err == nil {
		b, k, err = s.make(f, q.Get("format"), q.Get("names") == "no", s.sees(me))
	}
	if err != nil {
		s.reportsPage(w, http.StatusBadRequest, me, err.Error(), "")
		return
	}
	covers := f.String()
	if me.role == manager {
		covers += ", own team only"
	}
	if !s.act(w, me.who, "downloaded "+k.Name+": "+covers) {
		return
	}
	give(w, b, k, "trickdrill-"+s.now().UTC().Format("2006-01-02")+strings.TrimPrefix(k.File, "findings"))
}

func give(w http.ResponseWriter, b []byte, k report.Kind, name string) {
	w.Header().Set("Content-Type", k.Type)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}

func (s *Server) newKey(w http.ResponseWriter, r *http.Request, me session) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if name == "" || !text(name, 60) || err != nil || days < 1 || days > 730 {
		s.reportsPage(w, http.StatusBadRequest, me, "Give the key a name and 1 to 730 days.", "")
		return
	}
	if !s.act(w, me.who, "made the reading key "+name) {
		return
	}
	k := "tdr_" + secret(32)
	s.Store.mu.Lock()
	if len(s.m.Keys) >= 100 {
		err = errors.New("there are 100 keys already; withdraw some")
	} else {
		s.m.Keys = append(s.m.Keys, Key{ID: secret(5), Name: name, Hash: hash(k), Made: s.now(), Expires: s.now().AddDate(0, 0, days), Unnamed: r.PostFormValue("names") == "no"})
		err = s.save()
	}
	s.Store.mu.Unlock()
	if err != nil {
		s.reportsPage(w, http.StatusInternalServerError, me, err.Error(), "")
		return
	}
	s.reportsPage(w, 200, me, "", k)
}

func (s *Server) dropKey(w http.ResponseWriter, r *http.Request, me session) {
	if !s.act(w, me.who, "withdrew the reading key "+r.PathValue("id")) {
		return
	}
	s.Store.mu.Lock()
	s.m.Keys = slices.DeleteFunc(s.m.Keys, func(k Key) bool { return k.ID == r.PathValue("id") })
	err := s.save()
	s.Store.mu.Unlock()
	if err != nil {
		http.Error(w, "could not store", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/reports", http.StatusSeeOther)
}

// apiFindings is for programs. after and the answer's Trickdrill-Next header
// let one read on where it stopped.
func (s *Server) apiFindings(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	h, ok, unnamed := hash(token), false, false
	s.Store.mu.Lock()
	mask := []byte(s.m.Mask)
	for i := range s.m.Keys {
		if k := &s.m.Keys[i]; token != "" && k.Hash == h && s.now().Before(k.Expires) {
			ok, unnamed, k.Used, s.dirty = true, k.Unnamed, s.now(), true
		}
	}
	s.Store.mu.Unlock()
	if !ok {
		http.Error(w, "not a valid key", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	f, err := filter(q)
	after, limit := 0, 1000
	for _, n := range []struct {
		name string
		to   *int
		max  int
	}{{"after", &after, 1 << 40}, {"limit", &limit, 10000}} {
		if v := q.Get(n.name); v != "" && err == nil {
			if *n.to, err = strconv.Atoi(v); err == nil && (*n.to < 0 || *n.to > n.max) {
				err = errors.New(n.name + " is out of range")
			}
		}
	}
	format := q.Get("format")
	if format == "" {
		format = "jsonl"
	}
	if err == nil && format != "jsonl" && format != "ocsf" && format != "cef" && format != "csv" {
		err = errors.New("format is jsonl, ocsf, cef or csv")
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if unnamed && f.Owner != "" { // the answer would say whose findings these are
		http.Error(w, "this key does not show names, so it cannot ask for an owner", http.StatusForbidden)
		return
	}
	is, reached := s.items(after, max(limit, 1), f, nil)
	rep := report.Report{Version: s.Version, Items: is}
	if unnamed {
		rep = rep.Masked(mask)
	}
	k, _ := report.Named(format)
	w.Header().Set("Content-Type", k.Type)
	w.Header().Set("Trickdrill-Next", strconv.Itoa(reached))
	if err := rep.Write(w, format); err != nil {
		log.Print("api: ", err)
	}
}

// Imported evidence stays in its own files and is never mixed with what this
// server saw itself.
type imported struct {
	ID    string
	M     report.Manifest
	Items []report.Item
	Bad   string
	Own   bool // signed by this server
}

const maxImport = 64 << 20

var importRE = regexp.MustCompile(`^[a-f0-9]{16}$`)

func (s *Server) imports() []imported {
	es, _ := os.ReadDir(filepath.Join(s.dir, "imports"))
	var out []imported
	for _, e := range es {
		id := strings.TrimSuffix(e.Name(), ".tdz")
		if importRE.MatchString(id) && len(out) < 50 {
			out = append(out, s.importedHead(id))
		}
	}
	return out
}

// importedHead is imported without its findings. Checking a file takes long, so
// it is done once for each, and again if the file was changed.
func (s *Server) importedHead(id string) imported {
	fi, err := os.Stat(filepath.Join(s.dir, "imports", id+".tdz"))
	if err != nil {
		return imported{ID: id, Bad: "it cannot be read"}
	}
	is := fmt.Sprint(id, fi.Size(), fi.ModTime().UnixNano())
	s.mu.Lock()
	i, ok := s.heads[is]
	s.mu.Unlock()
	if ok {
		return i
	}
	i = s.imported(id)
	i.Items = nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heads == nil || len(s.heads) >= 200 {
		s.heads = map[string]imported{}
	}
	s.heads[is] = i
	return i
}

func (s *Server) imported(id string) imported {
	defer s.heavy()()
	i := imported{ID: id}
	b, err := os.ReadFile(filepath.Join(s.dir, "imports", id+".tdz"))
	if err == nil {
		i.M, i.Items, err = report.Verify(b)
	}
	if err != nil {
		i.Bad = err.Error()
	}
	i.Own = i.M.Key == s.PublicKey()
	return i
}

func (s *Server) doImport(w http.ResponseWriter, r *http.Request, me session) {
	bad := func(e string) { s.reportsPage(w, http.StatusBadRequest, me, e, "") }
	mr, err := r.MultipartReader()
	if err != nil {
		bad("Choose an evidence file.")
		return
	}
	p, err := mr.NextPart()
	if err != nil || p.FormName() != "file" {
		bad("Choose an evidence file.")
		return
	}
	b, err := io.ReadAll(io.LimitReader(p, maxImport+1))
	if err != nil || len(b) > maxImport {
		bad("The file is too large.")
		return
	}
	done := s.heavy()
	m, _, err := report.Verify(b)
	done()
	if err != nil {
		bad("Not imported: " + err.Error() + ".")
		return
	}
	if es, _ := os.ReadDir(filepath.Join(s.dir, "imports")); len(es) >= 50 {
		bad("There are 50 imported files already; delete one first.")
		return
	}
	dir := filepath.Join(s.dir, "imports")
	id := hash(string(b))[:16]
	if !s.act(w, me.who, "imported evidence "+id+" from "+m.By) {
		return
	}
	if err = os.MkdirAll(dir, 0o700); err == nil {
		err = state.WriteFile(filepath.Join(dir, id+".tdz"), b)
	}
	if err != nil {
		log.Print("import: ", err)
		http.Error(w, "could not store", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/imports/"+id, http.StatusSeeOther)
}

// Import does the same from the command line, also on a machine with no network.
// The server may be running.
func Import(dir, file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxImport+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxImport {
		return "", errors.New("the file is too large")
	}
	m, _, err := report.Verify(b)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "server.json")); err != nil {
		return "", errors.New("no server has used this data folder yet")
	}
	in := filepath.Join(dir, "imports")
	if err := os.MkdirAll(in, 0o700); err != nil {
		return "", err
	}
	if err := state.WriteFile(filepath.Join(in, hash(string(b))[:16]+".tdz"), b); err != nil {
		return "", err
	}
	return m.By, nil
}

func (s *Server) showImport(w http.ResponseWriter, r *http.Request, me session) {
	id := r.PathValue("id")
	if !importRE.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	i := s.imported(id)
	if errors.Is(func() error { _, err := os.Stat(filepath.Join(s.dir, "imports", id+".tdz")); return err }(), os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	var at pager
	i.Items, at = paged(r, "/imports/"+id, "page", i.Items, 100)
	s.page(w, 200, "imported", map[string]any{"Me": me.who, "Admin": me.admin(), "I": i, "Pages": at})
}

func (s *Server) dropImport(w http.ResponseWriter, r *http.Request, me session) {
	id := r.PathValue("id")
	if !importRE.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if !s.act(w, me.who, "deleted imported evidence "+id) {
		return
	}
	os.Remove(filepath.Join(s.dir, "imports", id+".tdz"))
	http.Redirect(w, r, "/reports", http.StatusSeeOther)
}
