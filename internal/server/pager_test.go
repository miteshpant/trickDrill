package server

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

var nextLink = regexp.MustCompile(`<a href="([^"]+)" rel="next">`)

// walk follows "Next" in the table called name and returns what cell finds.
func (r *rig) walk(c *http.Client, path, name string, cell *regexp.Regexp) (found []string, pages int) {
	r.t.Helper()
	for path != "" {
		s, code := get(r.t, c, r.web.URL+path)
		if code.StatusCode != 200 {
			r.t.Fatal(path, code.StatusCode)
		}
		for _, m := range cell.FindAllStringSubmatch(s, -1) {
			found = append(found, m[1])
		}
		path = ""
		for _, m := range nextLink.FindAllStringSubmatch(s, -1) {
			if u := html.UnescapeString(m[1]); strings.HasSuffix(u, "#"+name) {
				path = u
			}
		}
		if pages++; pages > 100 {
			r.t.Fatal("it never ends")
		}
	}
	return found, pages
}

func once(t *testing.T, what string, found []string, want int) {
	t.Helper()
	seen := map[string]bool{}
	for _, x := range found {
		if seen[x] {
			t.Errorf("%s: %s is there twice", what, x)
			return
		}
		seen[x] = true
	}
	if len(seen) != want {
		t.Errorf("%s: %d of %d", what, len(seen), want)
	}
}

func (r *rig) crowd(laptops, each int) {
	for i := range laptops {
		id := fmt.Sprintf("lap%05d", i)
		r.st.m.Laptops[id] = &Laptop{ID: id, Owner: fmt.Sprintf("p%05d@example.com", i), Machine: "m", Token: hash(id), Joined: r.now, Seen: r.now, FakeKeys: 5, Version: "0.0.1",
			Agents: []wire.Agent{{Name: "Claude Code"}}}
		for j := range each {
			for _, x := range []struct{ kind, severity, to string }{{"read", "medium", ""}, {"connect", "info", "net"}} {
				n := len(r.st.recs) + 1
				r.st.recs = append(r.st.recs, Record{Laptop: id, Number: n, Received: r.now, Finding: state.Finding{ID: fmt.Sprint(n), Kind: x.kind, Severity: x.severity, Agent: "Claude Code",
					Owner: fmt.Sprintf("p%05d@example.com", i), Machine: "m", Path: fmt.Sprintf("/%s%d-%d", x.severity, i, j), Time: r.now}})
			}
		}
	}
}

func TestEveryTableHasPages(t *testing.T) {
	r := newRig(t)
	r.crowd(230, 1)
	r.srv.Version = "0.1.1"
	c := r.signIn()
	found, pages := r.walk(c, "/", "page", regexp.MustCompile(`<small>(/medium[0-9-]+)</small>`))
	if once(t, "findings", found, 230); pages != 5 {
		t.Error(pages, "pages")
	}
	found, _ = r.walk(c, "/", "net", regexp.MustCompile(`<small>(/info[0-9-]+)</small>`))
	once(t, "network", found, 230)
	found, _ = r.walk(c, "/", "laptops", regexp.MustCompile(`action="/laptops/(lap\d+)/remove"`))
	once(t, "laptops", found, 230)
	found, _ = r.walk(c, "/", "need", regexp.MustCompile(`It runs version 0.0.1; this server is 0.1.1<td>(p\d+@example.com)`))
	once(t, "needs attention", found, 230)
	found, _ = r.walk(c, "/people", "people", regexp.MustCompile(`aria-label="Team of (p\d+@example.com)"`))
	once(t, "people", found, 230)
	found, _ = r.walk(c, "/rollout", "late", regexp.MustCompile(`<tr><td>(p\d+@example.com)<small>`))
	once(t, "to update", found, 230)
	found, _ = r.walk(c, "/drills", "missing", regexp.MustCompile(`<tr><td>(p\d+@example.com)<small>`))
	once(t, "no drill", found, 230)
	for i := range 230 {
		r.st.did("someone", fmt.Sprintf("thing %d.", i))
	}
	found, _ = r.walk(c, "/history", "page", regexp.MustCompile(`<td>(thing \d+)\.`))
	once(t, "history", found, 230)
}

// Turning one table leaves the others, and the filter, where they were.
func TestTurningKeepsTheRest(t *testing.T) {
	r := newRig(t)
	r.crowd(230, 1)
	c := r.signIn()
	s, _ := get(t, c, r.web.URL+"/?severity=medium&laptops=3&page=2")
	if !strings.Contains(s, `href="/?laptops=3&amp;page=3&amp;severity=medium#page" rel="next"`) || !strings.Contains(s, `href="/?laptops=4&amp;page=2&amp;severity=medium#laptops" rel="next"`) ||
		!strings.Contains(s, "51 to 100 of 230") || !strings.Contains(s, "101 to 150 of 230") {
		t.Fatal(regexp.MustCompile(`(?s)<nav class="turn".*?</nav>`).FindAllString(s, -1))
	}
	if strings.Contains(s, "http-equiv") {
		t.Error("the page renews itself while someone reads an older one")
	}
	if s, _ := get(t, c, r.web.URL+"/"); !strings.Contains(s, "http-equiv") {
		t.Error("the first page no longer renews itself")
	}
	// After removing a laptop one is on the same page of the table.
	res, err := (&http.Client{Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).PostForm(r.web.URL+"/laptops/lap00120/remove", url.Values{"at": {"3"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if to := res.Header.Get("Location"); to != "/?laptops=3#laptops" {
		t.Error(to)
	}
	for _, at := range []string{"", "0", "-1", "x", "//evil.example", "99999999999999999999"} {
		q, _ := http.NewRequest("POST", "/", strings.NewReader(url.Values{"at": {at}}.Encode()))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if to := back(q, "/people", "people"); to != "/people" {
			t.Errorf("%q leads to %s", at, to)
		}
	}
}

// Whatever stands in the address, there is a page, and nothing of it is run.
func TestStrangePages(t *testing.T) {
	r := newRig(t)
	r.crowd(120, 1)
	r.srv.Version = "0.1.1"
	c := r.signIn()
	for _, v := range []string{"0", "-1", "-9223372036854775808", "9223372036854775807", "1e9", "99999999999999999999999", "x", "%00", "2%22%3E%3Cscript%3E", "%F0%9F%92%A5", "3", "4", "1073741824", strings.Repeat("9", 3000)} {
		for _, path := range []string{"/?page=", "/?net=", "/?laptops=", "/?need=", "/?severity=", "/history?page=", "/incidents?page=", "/people?people=", "/people?sessions=", "/rollout?late=", "/drills?agents=", "/drills?missing=", "/drills?page=", "/reach?page="} {
			s, code := get(t, c, r.web.URL+path+v+"&laptop=%22%3E%3Cscript%3E")
			if code.StatusCode != 200 || strings.Contains(s, "<script") {
				t.Fatal(path, v, code.StatusCode)
			}
		}
	}
	// Past the end is the last page, not an empty one.
	if s, _ := get(t, c, r.web.URL+"/?page=99&net=98"); !strings.Contains(s, "Page 3 of 3") || !strings.Contains(s, "101 to 120 of 120") || strings.Count(s, "/medium") < 20 || strings.Count(s, "/info") < 20 {
		t.Error("past the end")
	}
	// An empty server.
	e := newRig(t)
	c = e.signIn()
	for _, path := range []string{"/?page=9&laptops=9&need=9&net=9", "/incidents?page=9", "/people?people=9", "/drills?page=9", "/reach?page=9", "/rollout?late=9"} {
		if s, code := get(t, c, e.web.URL+path); code.StatusCode != 200 || strings.Contains(s, `class="turn"`) {
			t.Error(path, code.StatusCode)
		}
	}
}

// No page shows a manager more than their own team.
func TestPagesKeepToTheTeam(t *testing.T) {
	r := newRig(t)
	r.crowd(300, 1)
	r.srv.Version = "0.1.1"
	for i := range 300 {
		name := fmt.Sprintf("p%05d@example.com", i)
		p := Person{Name: name, Team: "other"}
		if i%3 == 0 {
			p.Team = "mine"
		}
		r.st.setPerson(p)
	}
	r.st.setPerson(Person{Name: "boss@example.com", Team: "mine"})
	me := session{who: "boss@example.com", role: manager}
	owner := regexp.MustCompile(`p(\d{5})@example.com`)
	for page := 1; page <= 12; page++ {
		q, _ := http.NewRequest("GET", fmt.Sprintf("/?page=%d&net=%d&laptops=%d&need=%d", page, page, page, page), nil)
		for name, f := range map[string]func(http.ResponseWriter, *http.Request, session){"home": r.srv.home, "drills": r.srv.drills, "reach": r.srv.reach, "incidents": r.srv.incidents} {
			w := &memo{h: http.Header{}}
			f(w, q, me)
			for _, m := range owner.FindAllStringSubmatch(w.b.String(), -1) {
				var n int
				if fmt.Sscan(strings.TrimLeft(m[1], "0")+"", &n); n%3 != 0 {
					t.Fatalf("%s, page %d shows %s", name, page, m[0])
				}
			}
			if name == "home" && !strings.Contains(w.b.String(), "of 100</span>") {
				t.Error("the count is not that of the team")
			}
		}
	}
}

type memo struct {
	h http.Header
	b strings.Builder
}

func (m *memo) Header() http.Header         { return m.h }
func (m *memo) Write(b []byte) (int, error) { return m.b.Write(b) }
func (m *memo) WriteHeader(int)             {}
