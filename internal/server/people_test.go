package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// as signs someone in with a role, without a sign-in service.
func (r *rig) as(who, role string) *http.Client {
	c := r.browser()
	u, _ := url.Parse(r.web.URL)
	id := secret(32)
	r.srv.mu.Lock()
	r.srv.sessions[hash(id)] = session{who, role, r.now.Add(time.Hour)}
	r.srv.mu.Unlock()
	c.Jar.SetCookies(u, []*http.Cookie{{Name: r.srv.cookie(), Value: id, Path: "/"}})
	return c
}

func (r *rig) do(c *http.Client, path string, form url.Values) (int, string) {
	r.t.Helper()
	var res *http.Response
	var err error
	if form == nil {
		res, err = c.Get(r.web.URL + path)
	} else {
		res, err = c.PostForm(r.web.URL+path, form)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.Request.URL.Path == "/login" {
		return 401, ""
	}
	return res.StatusCode, string(b)
}

func (r *rig) found(owner string, n ...int) *wire.JoinReply {
	r.t.Helper()
	l := r.join(owner)
	var rep wire.Report
	rep.Agents = []wire.Agent{{Name: "Agent of " + owner}}
	for _, i := range n {
		rep.Findings = append(rep.Findings, finding(i))
	}
	if c, b := r.post("/api/report", l.Token, rep); c != 200 {
		r.t.Fatal(c, string(b))
	}
	return l
}

func TestEachRoleSeesOnlyItsOwn(t *testing.T) {
	r := newRig(t)
	r.found("ana@example.com", 1)
	r.found("bob@example.com", 2)
	boss := r.signIn()
	for n, team := range map[string]string{"Ana@example.com": "Red", "lead@example.com": "red", "bob@example.com": "Blue"} {
		if c, _ := r.do(boss, "/people/team", url.Values{"name": {n}, "team": {team}}); c != 200 {
			t.Fatal(c)
		}
	}
	pages := []string{"/", "/drills", "/reach", "/reports", "/download?format=csv", "/download?format=jsonl", "/download?format=html", "/download?format=csv&owner=bob@example.com"}
	lead := r.as("lead@example.com", manager)
	for _, p := range pages {
		c, b := r.do(lead, p, nil)
		if c != 200 || strings.Contains(b, "bob@") {
			t.Errorf("%s: %d, and it may show another team", p, c)
		}
	}
	if _, b := r.do(lead, "/", nil); !strings.Contains(b, "ana@") {
		t.Error("a manager does not see their own team")
	}
	if _, b := r.do(r.as("nobody@example.com", manager), "/", nil); strings.Contains(b, "ana@") || strings.Contains(b, "bob@") {
		t.Error("a manager without a team sees people")
	}
	// Every page there is, for every role.
	ls, _ := r.st.Snapshot()
	only := map[string]string{ // who may open it
		"GET /rules": "admin", "GET /people": "admin", "GET /people/export?name=x": "admin", "GET /people/erase?name=x": "admin", "GET /laptops/new": "admin",
		"GET /history": "admin auditor", "GET /checkpoint": "admin auditor", "GET /rollout": "admin auditor viewer", "GET /imports/0123456789abcdef": "admin auditor viewer",
		"POST /rules": "admin", "POST /rules/test": "admin", "POST /keys": "admin", "POST /keys/x/remove": "admin", "POST /imports": "admin", "POST /imports/x/remove": "admin",
		"POST /laptops/new": "admin", "POST /laptops/" + ls[0].ID + "/remove": "admin", "POST /people/team": "admin", "POST /people/block": "admin", "POST /people/erase": "admin",
		"POST /people/directory": "admin", "POST /people/directory/remove": "admin", "POST /rollout/keys": "admin", "POST /rollout/keys/x/remove": "admin",
	}
	for _, role := range []string{auditor, viewer, manager, "", "root"} {
		c := r.as("lead@example.com", role)
		for k, who := range only {
			method, path, _ := strings.Cut(k, " ")
			var form url.Values
			if method == "POST" {
				form = url.Values{"name": {"bob@example.com"}, "again": {"bob@example.com"}, "owner": {"x"}}
			}
			code, _ := r.do(c, path, form)
			if may := role != "" && strings.Contains(who, role); may == (code == 403) {
				t.Errorf("%s as %q: %d", k, role, code)
			}
		}
	}
	if ls, rs := r.st.Snapshot(); len(ls) != 2 || len(rs) != 2 || ls[0].Removed {
		t.Error("someone without the right changed something")
	}
}

func TestShuttingOutEndsSessionsAtOnce(t *testing.T) {
	r := newRig(t)
	boss, eve := r.signIn(), r.as("Eve@example.com", admin)
	if c, _ := r.do(eve, "/", nil); c != 200 {
		t.Fatal(c)
	}
	r.do(boss, "/people/block", url.Values{"name": {"eve@example.com"}, "on": {"1"}})
	if c, _ := r.do(eve, "/", nil); c != 401 {
		t.Fatal("still in", c)
	}
	if c, _ := r.do(r.as("eve@example.com", admin), "/", nil); c != 401 {
		t.Fatal("a new session works", c)
	}
	if c, _ := r.do(boss, "/people/block", url.Values{"name": {"admin (token)"}, "on": {"1"}}); c != 400 {
		t.Fatal("shut themselves out", c)
	}
	r.do(boss, "/people/block", url.Values{"name": {"eve@example.com"}, "on": {"0"}})
	if c, _ := r.do(r.as("eve@example.com", viewer), "/", nil); c != 200 {
		t.Fatal(c)
	}
}

func TestErasingOnePerson(t *testing.T) {
	r := newRig(t)
	r.found("ana@example.com", 1, 2)
	gone := r.found("bob@example.com", 3, 4)
	r.found("ana@example.com", 5)
	r.found("BOB@example.com", 6)
	before := r.st.Checkpoint()
	r.st.mu.Lock()
	r.st.m.Outbox = []Letter{{Text: "Codex of BOB@example.com sent a key", Made: r.now, Next: r.now.AddDate(1, 0, 0)}}
	r.st.mu.Unlock()
	boss := r.signIn()
	_, out := r.do(boss, "/people/export?name=bob@example.com", nil)
	var e exported
	if err := json.Unmarshal([]byte(out), &e); err != nil || len(e.Findings) != 3 || len(e.Laptops) != 2 || strings.Contains(out, "ana@") || strings.Contains(out, "token_hash") {
		t.Fatal(err, out)
	}
	if c, _ := r.do(boss, "/people/erase", url.Values{"name": {"bob@example.com"}, "again": {"bob"}}); c != 400 {
		t.Fatal(c)
	}
	if c, b := r.do(boss, "/people/erase", url.Values{"name": {"bob@example.com"}, "again": {"bob@example.com"}}); c != 200 || !strings.Contains(b, "3 findings and 2 laptops") {
		t.Fatal(c, b)
	}
	r.st.mu.Lock()
	if l := r.st.m.Outbox; len(l) != 1 || l[0].Text != "Codex of [erased] sent a key" {
		t.Error(l)
	}
	r.st.mu.Unlock()
	for _, act := range r.st.acts {
		if act.Who == "laptop" && strings.Contains(strings.ToLower(act.What), "@example.com") {
			t.Error("the record names them:", act.What)
		}
	}
	if c, _ := r.post("/api/report", gone.Token, wire.Report{}); c != 401 {
		t.Fatal("their laptop still reports", c)
	}
	check := func() {
		t.Helper()
		ls, rs := r.st.Snapshot()
		if len(ls) != 2 || len(rs) != 3 || rs[0].Number != 5 || rs[2].Number != 1 {
			t.Fatalf("%d laptops, %+v", len(ls), rs)
		}
		if _, broken := r.st.Actions(0); broken != "" {
			t.Fatal(broken)
		}
	}
	check()
	if b, _ := os.ReadFile(filepath.Join(r.dir, "findings.jsonl")); bytes.Contains(bytes.ToLower(b), []byte("bob@")) {
		t.Fatal("still in the file")
	}
	if s, err := CheckHistory(r.dir, &before); err != nil || !strings.Contains(s, "3 findings were erased") {
		t.Fatal("the checkpoint from before no longer fits:", s, err)
	}
	r.restart()
	check()
	r.found("cy@example.com", 7)
	if _, err := CheckHistory(r.dir, &before); err != nil {
		t.Fatal(err)
	}
	// Keeping only some days still works over erased lines.
	r.now = r.now.AddDate(0, 0, 40)
	if err := r.st.Forget(30); err != nil {
		t.Fatal(err)
	}
	r.restart()
	if _, broken := r.st.Actions(0); broken != "" {
		t.Fatal(broken)
	}
}

func TestEmptyingALineInSecretShows(t *testing.T) {
	r := newRig(t)
	r.found("ana@example.com", 1, 2)
	path := filepath.Join(r.dir, "findings.jsonl")
	b, _ := os.ReadFile(path)
	var l link
	first, rest, _ := bytes.Cut(b, []byte("\n"))
	json.Unmarshal(first, &l)
	os.WriteFile(path, append([]byte(`{"chain":"`+l.Chain+`","gone":true}`+"\n"), rest...), 0o600)
	if _, err := CheckHistory(r.dir, nil); err == nil || !strings.Contains(err.Error(), "emptied") {
		t.Fatal(err)
	}
	r.web.Close()
	r.st.Close()
	r.open()
	if _, broken := r.st.Actions(0); !strings.Contains(broken, "emptied") {
		t.Fatal(broken)
	}
}

func TestErasingFinishesAfterACrash(t *testing.T) {
	r := newRig(t)
	r.found("bob@example.com", 1, 2)
	path := filepath.Join(r.dir, "findings.jsonl")
	b, _ := os.ReadFile(path)
	if _, _, err := r.st.Erase("boss", "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	r.web.Close()
	r.st.Close()
	os.WriteFile(path, b, 0o600) // the action was written, the file was not
	r.open()
	if _, rs := r.st.Snapshot(); len(rs) != 0 {
		t.Fatal(rs)
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, []byte("bob@")) {
		t.Fatal("still there")
	}
	if _, err := CheckHistory(r.dir, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRollOutKeys(t *testing.T) {
	r := newRig(t)
	boss := r.signIn()
	_, b := r.do(boss, "/rollout/keys", url.Values{"name": {"Berlin"}, "most": {"2"}, "days": {"3"}})
	key := regexp.MustCompile(`tde_[a-z0-9]+`).FindString(b)
	join := func(owner string) int {
		c, _ := r.post("/api/join", "", wire.JoinRequest{Code: key, Machine: "m", Owner: owner})
		return c
	}
	if join("") != 403 || join("a\nb") != 403 || join(strings.Repeat("a", 121)) != 403 {
		t.Fatal("an owner that makes no sense was taken")
	}
	if join("ana@example.com") != 200 || join("bob@example.com") != 200 || join("eve@example.com") != 403 {
		t.Fatal("the number does not hold")
	}
	if _, b := r.do(boss, "/", nil); strings.Count(b, "named by the laptop, key Berlin") != 2 {
		t.Fatal("the page does not say who named the owner")
	}
	raw, _ := os.ReadFile(filepath.Join(r.dir, "server.json"))
	if bytes.Contains(raw, []byte(key)) {
		t.Fatal("the key is stored in the open")
	}
	key, _ = r.st.NewEnrol("x", 3, 10)
	r.now = r.now.AddDate(0, 0, 3)
	if join("eve@example.com") != 403 {
		t.Fatal("works after its end")
	}
	key, _ = r.st.NewEnrol("y", 3, 10)
	r.do(r.signIn(), "/rollout/keys/"+r.st.m.Enrol[2].ID+"/remove", url.Values{})
	if join("eve@example.com") != 403 {
		t.Fatal("works after it was withdrawn")
	}
	// A one-time code never lets a laptop choose its owner.
	code, _ := r.st.NewCode("ana@example.com")
	_, out := r.post("/api/join", "", wire.JoinRequest{Code: code, Machine: "m", Owner: "ceo@example.com"})
	if !strings.Contains(string(out), "ana@example.com") {
		t.Fatal(string(out))
	}
}

func TestVersions(t *testing.T) {
	r := newRig(t)
	r.srv.Version = "0.10.0"
	for i, v := range []string{"0.9.1", "0.10.0", "dev", ""} {
		l := r.join(fmt.Sprintf("p%d@example.com", i))
		if c, _ := r.post("/api/report", l.Token, wire.Report{Version: v, System: "linux/amd64"}); c != 200 {
			t.Fatal(c)
		}
	}
	_, b := r.do(r.signIn(), "/rollout", nil)
	if strings.Count(b, "older than this server") != 1 || !strings.Contains(b, "p0@example.com") || strings.Contains(b, "p1@example.com") || !strings.Contains(b, "not told") {
		t.Fatal(b)
	}
	// A newer laptop may say more than this server knows; it still gets through.
	l := r.join("z@example.com")
	if c, _ := r.post("/api/report", l.Token, []byte(`{"agents":[],"fake_keys":1,"something_new":{"a":1}}`)); c != 200 {
		t.Fatal(c)
	}
}

func (r *rig) scim(token, method, path, body string) (int, map[string]any) {
	r.t.Helper()
	req, _ := http.NewRequest(method, r.web.URL+"/scim/v2"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestDirectory(t *testing.T) {
	r := newRig(t)
	if c, _ := r.scim("", "GET", "/Users", ""); c != 401 {
		t.Fatal("open without a token", c)
	}
	_, b := r.do(r.signIn(), "/people/directory", url.Values{})
	tok := regexp.MustCompile(`tds_[a-z0-9]+`).FindString(b)
	c, u := r.scim(tok, "POST", "/Users", `{"schemas":["`+scimUser+`"],"userName":"eve@example.com","name":{"givenName":"E"},"emails":[{"value":"eve@example.com","primary":true}],"active":true,"`+scimWork+`":{"department":"Red"}}`)
	if c != 201 || u["id"] == "" || u["active"] != true {
		t.Fatal(c, u)
	}
	id := u["id"].(string)
	if c, u := r.scim(tok, "POST", "/Users", `{"userName":"EVE@example.com"}`); c != 409 || u["scimType"] != "uniqueness" {
		t.Fatal(c, u)
	}
	if c, u := r.scim(tok, "GET", "/Users?filter="+url.QueryEscape(`userName eq "Eve@example.com"`), ""); c != 200 || u["totalResults"] != 1.0 {
		t.Fatal(c, u)
	}
	if c, u := r.scim(tok, "GET", "/Users?filter="+url.QueryEscape(`userName eq "no@example.com"`), ""); c != 200 || u["totalResults"] != 0.0 {
		t.Fatal(c, u)
	}
	eve := r.as("eve@example.com", admin)
	// The three ways that directories shut someone out.
	for _, off := range []string{
		`{"schemas":["x"],"Operations":[{"op":"replace","value":{"active":false}}]}`,
		`{"schemas":["x"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`,
		`{"schemas":["x"],"Operations":[{"op":"replace","path":"active","value":false},{"op":"replace","path":"name.givenName","value":"Eva"}]}`,
	} {
		if c, _ := r.do(eve, "/", nil); c != 200 {
			t.Fatal("not in", c)
		}
		if c, u := r.scim(tok, "PATCH", "/Users/"+id, off); c != 200 || u["active"] != false {
			t.Fatal(off, c, u)
		}
		if c, _ := r.do(eve, "/", nil); c != 401 {
			t.Fatal("still in after", off)
		}
		if c, u := r.scim(tok, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`); c != 200 || u["active"] != true {
			t.Fatal(c, u)
		}
		eve = r.as("eve@example.com", admin)
	}
	for _, bad := range []string{`{`, `{"Operations":[{"op":"explode"}]}`, `{"Operations":[{"op":"replace","path":"active","value":"perhaps"}]}`, `{"Operations":[{"op":"replace","path":"userName","value":""}]}`, `{"Operations":[{"op":"remove"}]}`} {
		if c, _ := r.scim(tok, "PATCH", "/Users/"+id, bad); c != 400 {
			t.Error(bad, c)
		}
	}
	if c, _ := r.scim(tok, "DELETE", "/Users/"+id, ""); c != 204 {
		t.Fatal(c)
	}
	if c, _ := r.do(r.as("eve@example.com", admin), "/", nil); c != 401 {
		t.Fatal("someone deleted there still gets in here")
	}
	if c, _ := r.scim(tok, "GET", "/Users/"+id, ""); c != 404 {
		t.Fatal(c)
	}
	if c, u := r.scim(tok, "POST", "/Users", `{"userName":"eve@example.com","active":true}`); c != 201 || u["active"] != true { // hired again
		t.Fatal(c, u)
	}
	if c, _ := r.do(r.as("eve@example.com", viewer), "/", nil); c != 200 {
		t.Fatal(c)
	}
	r.do(r.signIn(), "/people/directory/remove", url.Values{})
	if c, _ := r.scim(tok, "GET", "/Users", ""); c != 401 {
		t.Fatal("a withdrawn token works")
	}
}

func TestBackupWhileRunningAndRestore(t *testing.T) {
	r := newRig(t)
	l := r.found("ana@example.com", 1, 2)
	stop := make(chan bool)
	go func() {
		for i := 100; ; i++ {
			select {
			case <-stop:
				close(stop)
				return
			default:
				r.st.Report(l.Token, wire.Report{Findings: []state.Finding{finding(i)}})
				if i%7 == 0 {
					r.st.Flush()
				}
			}
		}
	}()
	file := filepath.Join(t.TempDir(), "b.tgz")
	for range 5 {
		if _, err := Backup(r.dir, file); err != nil {
			t.Fatal(err)
		}
	}
	stop <- true
	<-stop
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	into := filepath.Join(t.TempDir(), "new")
	if _, err := Restore(file, into); err != nil {
		t.Fatal(err)
	}
	st, _, err := Open(into, func() time.Time { return r.now })
	if err != nil {
		t.Fatal(err)
	}
	if _, broken := st.Actions(0); broken != "" || st.PublicKey() != r.st.PublicKey() {
		t.Fatal(broken)
	}
	if _, rs := st.Snapshot(); len(rs) < 2 {
		t.Fatal(len(rs))
	}
	if !st.adminOK(r.pass) {
		t.Fatal("the administrator token was lost")
	}
	st.Close()
	if _, err := Restore(file, into); err == nil {
		t.Fatal("overwrote a folder")
	}
	// A file that someone else made must not write outside.
	for _, name := range []string{"../evil", "/etc/evil", "imports/../../evil", "imports/x.tdz", "lock"} {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 1})
		w.Write([]byte("x"))
		w.Close()
		z.Close()
		os.WriteFile(file, b.Bytes(), 0o600)
		if _, err := Restore(file, filepath.Join(t.TempDir(), "n")); err == nil {
			t.Error("took", name)
		}
	}
}

func TestNewServersForget(t *testing.T) {
	r := newRig(t)
	if r.st.Keep() != KeepDays {
		t.Fatal(r.st.Keep())
	}
	r.st.m.Keep = 0 // as in a folder from an older version
	r.restart()
	if r.st.Keep() != 0 {
		t.Fatal("an update would delete old findings")
	}
}
