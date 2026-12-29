package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/decoy"
)

type safe struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safe) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safe) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func (l *lab) up(args ...string) (*safe, string, func()) {
	l.t.Helper()
	out := &safe{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, append([]string{"up", "--window", "--no-open"}, args...), out, out) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				l.t.Error("up did not end")
			}
		})
	}
	l.t.Cleanup(stop)
	re := regexp.MustCompile(`http://127\.0\.0\.1:\d+/enter\?ticket=[0-9a-f]{40}`)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if u := re.FindString(out.String()); u != "" {
			return out, u, stop
		}
		select {
		case err := <-done:
			done <- err
			l.t.Fatal("up ended: ", err, out.String())
		default:
		}
	}
	l.t.Fatal(out.String())
	return nil, "", nil
}

func visit(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func person() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

func TestUpDoesItAll(t *testing.T) {
	l := newLab(t)
	_, link, stop := l.up("--owner", "ana@example.com")
	u, _ := url.Parse(link)
	base := "http://" + u.Host
	l.load()
	company := slices.ContainsFunc(l.st.Decoys, func(d decoy.Decoy) bool { return d.Name == decoy.Company && d.Leads == base })
	if len(l.st.Decoys) < 4 || !company || l.st.Owner != "ana@example.com" {
		t.Fatalf("%+v", l.st)
	}

	// Nobody gets in without the ticket.
	for _, p := range []string{"/", "/enter", "/enter?ticket=", "/enter?ticket=" + strings.Repeat("0", 40)} {
		if _, b := visit(t, person(), base+p); !strings.Contains(b, "trickdrill up") || strings.Contains(b, "ana@example.com") {
			t.Fatal(p, b)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(l.home, ".local/state/trickdrill/page.ticket")); len(b) != 64 || strings.Contains(link, string(b)) {
		t.Fatal("the ticket itself is on the disk")
	}
	me := person()
	if c, b := visit(t, me, link); c != 200 || !strings.Contains(b, "Findings") || strings.Contains(b, "/laptops/new") || strings.Contains(b, "/rollout") || !strings.Contains(b, "/rules") {
		t.Fatal(c, b)
	}
	if c, _ := visit(t, person(), link); c != 403 {
		t.Fatal("the link worked twice")
	}

	l.result(l.aws())
	seen := func(c *http.Client, base string) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if _, b := visit(t, c, base+"/"); strings.Contains(b, "read a fake AWS key") {
				return
			} else if time.Now().After(end) {
				t.Fatal(b)
			}
		}
	}
	seen(me, base)
	if out := l.must("status"); !strings.Contains(out, "own page") {
		t.Error(out)
	}
	if _, err := l.run("up", "--window"); err == nil {
		t.Error("two at a time")
	}
	stop()

	// Again: the same page, the same laptop, nothing lost or doubled.
	old := l.st.Link
	_, link, stop = l.up()
	me = person()
	visit(t, me, link)
	seen(me, base)
	if _, b := visit(t, me, base+"/"); strings.Count(b, "read a fake AWS key") != 1 {
		t.Error(b)
	}
	l.load()
	if old != nil && l.st.Link.Laptop != old.Laptop {
		t.Error("joined twice")
	}
	// A ticket that waited too long.
	var c context.CancelFunc = stop
	path := filepath.Join(l.home, ".local/state/trickdrill/page.ticket")
	a := &app{}
	a.store.Dir = filepath.Dir(path)
	os.WriteFile(path, []byte("x"), 0o600)
	os.Chtimes(path, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	if a.enter("x") {
		t.Error("an old ticket")
	}
	c()

	l.must("uninstall")
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		es, _ := os.ReadDir(filepath.Dir(path))
		t.Error("left behind: ", es)
	}
}

func TestUpFirstFindingsAndCompany(t *testing.T) {
	l := newLab(t).plant()
	l.result(l.aws())
	l.scan() // before the page was there: this laptop's own page shows it too
	_, link, stop := l.up()
	me := person()
	visit(t, me, link)
	u, _ := url.Parse(link)
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, b := visit(t, me, "http://"+u.Host+"/"); strings.Contains(b, "read a fake AWS key") {
			break
		} else if time.Now().After(end) {
			t.Fatal(b)
		}
	}
	stop()
	// Joining the company's server takes over, without telling it the past.
	st, web, _ := l.serve()
	code, _ := st.NewCode("bea@example.com")
	l.must("join", web.URL, code)
	l.load()
	if l.st.Link.URL != web.URL || l.st.Link.Sent != len(l.st.Findings) || l.st.Owner != "bea@example.com" {
		t.Fatalf("%+v", l.st.Link)
	}
	if _, err := person().Get("http://" + u.Host + "/"); err == nil {
		t.Error("its own page is still there")
	}
}

func TestUpdateKnowsWhatRuns(t *testing.T) {
	l := newLab(t)
	if _, err := l.run("update"); err == nil || !strings.Contains(err.Error(), "trickdrill up") {
		t.Error(err)
	}
	_, _, stop := l.up()
	if _, err := l.run("update"); err == nil || !strings.Contains(err.Error(), "window") {
		t.Error(err)
	}
	if out := l.must("status"); strings.Contains(out, "trickdrill update") {
		t.Error(out)
	}
	os.WriteFile(filepath.Join(l.home, ".local/state/trickdrill/watch.build"), []byte("dev (build 00000000)"), 0o600)
	if out := l.must("status"); !strings.Contains(out, "trickdrill update") {
		t.Error(out)
	}
	stop()
	l.must("uninstall")
}
