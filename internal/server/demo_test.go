package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
)

func demo(t *testing.T) (*Demo, *httptest.Server) {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	d, err := NewDemo("http://127.0.0.1:8088", "0.1.2", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(d)
	t.Cleanup(web.Close)
	return d, web
}

func ask(t *testing.T, method, url string) (string, *http.Response) {
	t.Helper()
	r, _ := http.NewRequest(method, url, strings.NewReader("name=x&owner=x&token=x&approved=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b), res
}

// Every page there is can be opened, leads only to others that can, and says
// that it is made up.
func TestDemoPages(t *testing.T) {
	_, web := demo(t)
	links := regexp.MustCompile(`href="(/[^"#]*)`)
	seen, todo := map[string]bool{"/": true}, []string{"/"}
	for len(todo) > 0 {
		at := todo[0]
		todo = todo[1:]
		s, res := ask(t, "GET", web.URL+strings.ReplaceAll(at, "&amp;", "&"))
		if res.StatusCode != 200 {
			t.Fatal(at, res.StatusCode, s)
		}
		if !strings.Contains(res.Header.Get("Content-Type"), "text/html") || res.Header.Get("Content-Disposition") != "" {
			continue
		}
		if !strings.Contains(s, "<b>Demo.</b>") || strings.Contains(s, "Sign out") || strings.Contains(s, `method="post"`) || strings.Contains(s, `http-equiv="refresh"`) {
			t.Error(at, "does not look like a demo")
		}
		for _, m := range links.FindAllStringSubmatch(s, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				todo = append(todo, m[1])
			}
		}
	}
	if len(seen) < 20 {
		t.Error("only", len(seen), "pages and files")
	}
}

// What happens there must not look like a result about a real agent, a real
// person or a real address.
func TestDemoNamesNobody(t *testing.T) {
	d, _ := demo(t)
	st := d.page.Load().s.Store
	real := map[string]bool{}
	for _, f := range agents.All {
		real[f.Name] = true
	}
	if len(real) < 5 {
		t.Fatal("the list of agents was not found")
	}
	for _, r := range st.recs {
		if real[r.Agent] {
			t.Error("a finding about", r.Agent)
		}
		if to := r.Destination; to != "" && !regexp.MustCompile(`^([a-z]+\.example|198\.51\.100\.\d+|203\.0\.113\.\d+|0\.0\.0\.0)(:\d+)?$`).MatchString(to) {
			t.Error("a real address:", to)
		}
		if !strings.HasSuffix(r.Owner, "@example.com") {
			t.Error("a real owner:", r.Owner)
		}
		if !valid(&r.Finding) && r.Kind != "used" {
			t.Errorf("no laptop could have sent this: %+v", r.Finding)
		}
		if r.Time.After(time.Now()) {
			t.Error("it is in the future:", r.Time)
		}
	}
	for _, l := range st.m.Laptops {
		for _, a := range l.Agents {
			if real[a.Name] {
				t.Error("a laptop with", a.Name)
			}
		}
	}
}

// A visitor who tries everything changes nothing and leaves nothing.
func TestDemoCannotBeChanged(t *testing.T) {
	d, web := demo(t)
	st := d.page.Load().s.Store
	before, acts := len(st.recs), len(st.acts)
	open := ""
	for _, x := range st.Incidents(nil) {
		open = x.ID
	}
	key := ""
	for _, l := range st.m.Laptops {
		key = l.ID
	}
	for _, p := range []string{"/api/join", "/api/report", "/login", "/logout", "/rules", "/rules/test", "/people/team", "/people/block", "/people/erase", "/people/directory",
		"/rollout/keys", "/keys", "/imports", "/laptops/new", "/laptops/" + key + "/remove", "/incidents/" + open + "/close", "/scim/v2/Users", "/v1/deploy", "/", "/reach", "/download"} {
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "BREW"} {
			if _, res := ask(t, m, web.URL+p); res.StatusCode != http.StatusMethodNotAllowed {
				t.Error(m, p, res.StatusCode)
			}
		}
	}
	for _, p := range []string{"/people", "/people/export?name=ana@example.com", "/people/erase?name=ana@example.com", "/rules", "/laptops/new", "/login", "/enter?ticket=x", "/auth/oidc/login",
		"/api/v1/findings", "/scim/v2/Users", "/v1/deploy", "/imports/x", "/history/", "//", "/./people", "/reach/../people", "/%70eople", "/incidents/" + open + "/close"} {
		if s, res := ask(t, "GET", web.URL+p); res.StatusCode == 200 {
			t.Error(p, "was shown:", s[:min(len(s), 80)])
		}
	}
	if s, res := ask(t, "GET", web.URL+"/download?format=pdf"); res.StatusCode != 200 || !strings.HasPrefix(s, "%PDF") {
		t.Error("the download", res.StatusCode)
	}
	if _, res := ask(t, "GET", web.URL+"/incidents/0123456789abcdef"); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/incidents" {
		t.Error("an old link", res.StatusCode)
	}
	if len(st.recs) != before || len(st.acts) != acts {
		t.Error("a visitor changed something")
	}
	if left, _ := os.ReadDir(os.Getenv("TMPDIR")); len(left) > 0 {
		t.Error("it left", left)
	}
	if left, _ := os.ReadDir(d.dir); len(left) > 0 {
		t.Error("it left", left)
	}
}

func TestDemoFilesAreLimited(t *testing.T) {
	d, web := demo(t)
	for range cap(d.busy) {
		d.busy <- struct{}{}
	}
	if _, res := ask(t, "GET", web.URL+"/download?format=pdf"); res.StatusCode != http.StatusServiceUnavailable {
		t.Error("one more file was made:", res.StatusCode)
	}
	if _, res := ask(t, "GET", web.URL+"/"); res.StatusCode != 200 {
		t.Error("the pages stopped, too")
	}
}

// Each day it is made anew while people look at it; where there is no folder
// for temporary files, in the folder it was given.
func TestDemoIsMadeAnew(t *testing.T) {
	d, web := demo(t)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, res := ask(t, "GET", web.URL+"/?severity=high"); res.StatusCode != 200 {
					t.Error(res.StatusCode)
					return
				}
			}
		})
	}
	old := d.page.Load()
	for i := range 3 {
		d.now = func() time.Time { return time.Now().AddDate(0, 0, i+1) }
		if err := d.renew(); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	if d.page.Load() == old {
		t.Error("it is still the old one")
	}
	if !d.page.Load().s.now().After(time.Now().AddDate(0, 0, 2)) {
		t.Error("its dates did not move")
	}
	t.Setenv("TMPDIR", "/nowhere")
	t.Setenv("TMP", `Z:\nowhere`)
	t.Setenv("TEMP", `Z:\nowhere`)
	if err := d.renew(); err != nil {
		t.Error(err)
	}
	if left, _ := os.ReadDir(d.dir); len(left) > 0 {
		t.Error("it left", left)
	}
}
