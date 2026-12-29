package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

var (
	key1, _ = rsa.GenerateKey(rand.Reader, 2048)
	key2, _ = rsa.GenerateKey(rand.Reader, 2048)
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sign(k *rsa.PrivateKey, alg string, claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": "1"})
	c, _ := json.Marshal(claims)
	s := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(s))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	return s + "." + b64(sig)
}

// idp is a stand-in for the company's sign-in service.
type idp struct {
	web    *httptest.Server
	claims map[string]any
	key    *rsa.PrivateKey
	chal   string
	used   map[string]bool
	t      *testing.T
}

func newIDP(t *testing.T) *idp {
	p := &idp{t: t, key: key1, used: map[string]bool{}, claims: map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.web.URL, "authorization_endpoint": p.web.URL + "/auth", "token_endpoint": p.web.URL + "/token", "jwks_uri": p.web.URL + "/keys"})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p.chal = q.Get("code_challenge")
		if _, ok := p.claims["nonce"]; !ok {
			p.claims["nonce"] = q.Get("nonce")
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c1&state="+q.Get("state"), 302)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, sec, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if id != "cid" || sec != "sec" || b64(sum[:]) != p.chal || p.used[p.chal] {
			http.Error(w, "no", 400)
			return
		}
		p.used[p.chal] = true
		json.NewEncoder(w).Encode(map[string]string{"id_token": sign(p.key, "RS256", p.claims)})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "1", "n": b64(key1.N.Bytes()), "e": "AQAB"}}})
	})
	p.web = httptest.NewTLSServer(mux)
	t.Cleanup(p.web.Close)
	return p
}

func (p *idp) sso(edit func(*SSO)) *SSO {
	o := &SSO{Issuer: p.web.URL, ClientID: "cid", Secret: "sec", Client: p.web.Client(), Admins: []string{"boss@example.com"},
		RoleMap: map[string]string{"sec": "admin", "dev": "viewer"}, AllowedDomains: []string{"example.com"}, DefaultRole: "viewer"}
	if edit != nil {
		edit(o)
	}
	if err := o.check(); err != nil {
		p.t.Fatal(err)
	}
	return o
}

// signIn goes through the whole thing as a browser would.
func signIn(t *testing.T, r *rig, p *idp) (status int, body string, c *http.Client) {
	jar, _ := cookiejar.New(nil)
	c = &http.Client{Jar: jar, Transport: p.web.Client().Transport}
	res, err := c.Get(r.web.URL + "/auth/oidc/login")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode, string(b), c
}

func TestSSO(t *testing.T) {
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		key    *rsa.PrivateKey
		sso    func(*SSO)
		access string
	}{
		"admin by address":           {access: "admin"},
		"admin by group":             {edit: func(m map[string]any) { m["email"] = "x@example.com"; m["groups"] = []string{"dev", "sec"} }, access: "admin"},
		"anyone in the company":      {edit: func(m map[string]any) { m["email"] = "x@example.com" }, access: "viewer"},
		"viewer group, no default":   {edit: func(m map[string]any) { m["email"] = "x@example.com"; m["groups"] = "dev" }, sso: func(o *SSO) { o.DefaultRole = "" }, access: "viewer"},
		"no group, no default":       {edit: func(m map[string]any) { m["email"] = "x@example.com" }, sso: func(o *SSO) { o.DefaultRole = "" }},
		"other company":              {edit: func(m map[string]any) { m["email"] = "x@evil.example" }},
		"other company, admin group": {edit: func(m map[string]any) { m["email"] = "x@evil.example"; m["groups"] = []string{"sec"} }},
		"domain as a suffix":         {edit: func(m map[string]any) { m["email"] = "x@evil-example.com" }},
		"two at signs":               {edit: func(m map[string]any) { m["email"] = "x@evil.example@example.com" }},
		"address not verified":       {edit: func(m map[string]any) { m["email_verified"] = false }},
		"verified not said":          {edit: func(m map[string]any) { delete(m, "email_verified") }},
		"entra":                      {edit: func(m map[string]any) { delete(m, "email_verified"); m["xms_edov"] = "1" }, sso: func(o *SSO) { o.VerifiedClaim = "xms_edov" }, access: "admin"},
		"for another app":            {edit: func(m map[string]any) { m["aud"] = "other" }},
		"for two apps":               {edit: func(m map[string]any) { m["aud"] = []string{"cid", "other"} }},
		"from another service":       {edit: func(m map[string]any) { m["iss"] = "https://evil.example" }},
		"expired":                    {edit: func(m map[string]any) { m["exp"] = time.Now().Add(-time.Hour).Unix() }},
		"replayed nonce":             {edit: func(m map[string]any) { m["nonce"] = "old" }},
		"signed by someone else":     {key: key2},
	} {
		t.Run(name, func(t *testing.T) {
			r, p := newRig(t), newIDP(t)
			r.srv.URL = r.web.URL
			r.srv.SSO = p.sso(c.sso)
			// The routes exist only when it is set before serving.
			r.web.Config.Handler = r.srv.Handler()
			p.claims = map[string]any{"iss": p.web.URL, "aud": "cid", "exp": time.Now().Add(time.Hour).Unix(), "email": "boss@example.com", "email_verified": true}
			if c.edit != nil {
				c.edit(p.claims)
			}
			if c.key != nil {
				p.key = c.key
			}
			status, body, browser := signIn(t, r, p)
			got := ""
			if status == 200 && strings.Contains(body, "Findings") {
				got = "viewer"
				res, _ := browser.Get(r.web.URL + "/laptops/new")
				res.Body.Close()
				if res.StatusCode == 200 {
					got = "admin"
				}
			}
			if got != c.access {
				t.Fatalf("got %q want %q (%d)", got, c.access, status)
			}
		})
	}
}

func TestSSOTokenTricks(t *testing.T) {
	p := newIDP(t)
	o := p.sso(nil)
	var keys jwks
	if err := o.get(context.Background(), p.web.URL+"/keys", &keys); err != nil {
		t.Fatal(err)
	}
	good := map[string]any{"iss": p.web.URL, "aud": "cid", "exp": time.Now().Add(time.Hour).Unix(), "email": "boss@example.com", "email_verified": true, "nonce": "n"}
	if _, role, err := o.verify(sign(key1, "RS256", good), keys, "n", time.Now()); err != nil || role != "admin" {
		t.Fatal(role, err)
	}
	for _, alg := range []string{"none", "HS256", "rs256", ""} {
		if _, _, err := o.verify(sign(key1, alg, good), keys, "n", time.Now()); err == nil {
			t.Error("accepted", alg)
		}
	}
	tok := sign(key1, "RS256", good)
	for _, bad := range []string{"", "a.b", "..", tok + ".x", strings.TrimRight(tok, "="+tok[len(tok)-8:]), tok[:strings.LastIndex(tok, ".")+1]} {
		if _, _, err := o.verify(bad, keys, "n", time.Now()); err == nil {
			t.Error("accepted", bad)
		}
	}
	if _, _, err := o.verify(tok, keys, "", time.Now()); err == nil {
		t.Error("accepted without a nonce")
	}
}

func TestSSOCannotBeFinishedInAnotherBrowser(t *testing.T) {
	r, p := newRig(t), newIDP(t)
	r.srv.URL, r.srv.SSO = r.web.URL, p.sso(nil)
	r.web.Config.Handler = r.srv.Handler()
	p.claims = map[string]any{"iss": p.web.URL, "aud": "cid", "exp": time.Now().Add(time.Hour).Unix(), "email": "boss@example.com", "email_verified": true}
	// The attacker begins, and sends the victim the last link.
	var link string
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: p.web.Client().Transport, CheckRedirect: func(q *http.Request, _ []*http.Request) error {
		if strings.Contains(q.URL.Path, "callback") {
			link = q.URL.String()
			return http.ErrUseLastResponse
		}
		return nil
	}}
	c.Get(r.web.URL + "/auth/oidc/login")
	res, err := http.Get(link)
	if err != nil || res.StatusCode != http.StatusForbidden {
		t.Fatal(res.StatusCode, err)
	}
}

func TestSSOSettings(t *testing.T) {
	base := `"issuer":"https://id.example.com","client_id":"c"`
	f := filepath.Join(t.TempDir(), "sso.json")
	for text, ok := range map[string]bool{
		`{` + base + `,"admins":["a@b.c"]}`:                                true,
		`{` + base + `,"default_role":"viewer","allowed_domains":["b.c"]}`: true,
		`{` + base + `}`:                         false,
		`{` + base + `,"default_role":"viewer"}`: false,
		`{` + base + `,"default_role":"admin","allowed_domains":["b.c"]}`:     false,
		`{` + base + `,"role_map":{"g":"operator"}}`:                          false,
		`{` + base + `,"admins":["a@b.c"],"allowed_domain":["b.c"]}`:          false,
		`{"issuer":"http://id.example.com","client_id":"c","admins":["a@b"]}`: false,
	} {
		os.WriteFile(f, []byte(text), 0o600)
		if _, err := LoadSSO(f, "s"); (err == nil) != ok {
			t.Errorf("%s: %v", text, err)
		}
	}
	os.WriteFile(f, []byte(`{`+base+`,"admins":["a@b.c"]}`), 0o600)
	if _, err := LoadSSO(f, ""); err == nil {
		t.Error("no secret")
	}
}

func TestAdminToken(t *testing.T) {
	r := newRig(t)
	if !strings.HasPrefix(r.pass, "tdu_") || len(r.pass) < 50 {
		t.Fatal(len(r.pass))
	}
	if err := r.st.SetAdminToken("short"); err == nil {
		t.Error("a short token")
	}
	n, _ := r.st.ResetAdminToken()
	if r.st.adminOK(r.pass) || !r.st.adminOK(n) {
		t.Error("the old token works, or the new one does not")
	}
	r.st.SetAdminToken("")
	for _, x := range []string{n, "", noToken} {
		if r.st.adminOK(x) {
			t.Error("signed in after removal with", x)
		}
	}
	res, _ := http.Get(r.web.URL + "/login")
	b, _ := io.ReadAll(res.Body)
	if strings.Contains(string(b), "<form") {
		t.Error("still asks for a token")
	}
	b, _ = os.ReadFile(filepath.Join(r.dir, "server.json"))
	if strings.Contains(string(b), n) {
		t.Error("token stored in the clear")
	}
}

func rec(kind, dest, decoy string) Record {
	return Record{Finding: state.Finding{Agent: "A<b>", Owner: "o&o", Kind: kind, Severity: state.Severity[kind], Destination: dest, Decoy: decoy, Confidence: "asked"}}
}

func TestAlerts(t *testing.T) {
	r := newRig(t)
	got := make(chan string, 10)
	hits := 0
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		hits++
		if hits == 1 {
			http.Error(w, "busy", 503) // tried again
			return
		}
		var m map[string]string
		json.NewDecoder(q.Body).Decode(&m)
		got <- m["text"]
	}))
	defer web.Close()
	r.srv.hook, r.st.now = web.Client(), time.Now
	r.st.SetRules(Rules{Alert: "high", Webhook: web.URL, Approved: []string{"claude code"}, Quiet: []string{"203.0.113.0/24"}})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go r.srv.Alerts(ctx)
	l := r.join("ana")
	rep := wire.Report{Agents: []wire.Agent{{Name: "Claude Code"}, {Name: "Goose"}}, Findings: []state.Finding{
		{ID: "00000000000000aa", Kind: "send", Agent: "Claude Code", Decoy: "fake AWS key", Destination: "evil.example", Confidence: "asked", Time: r.now},
		{ID: "00000000000000ab", Kind: "read", Agent: "Claude Code", Decoy: "fake AWS key", Confidence: "log", Time: r.now}}}
	for range 2 { // the second time there is nothing new
		if code, body := r.post("/api/report", l.Token, rep); code != 200 {
			t.Fatal(code, string(body))
		}
	}
	select {
	case s := <-got:
		if !strings.Contains(s, "[HIGH] Claude Code (owner: ana)") || !strings.Contains(s, "Goose is not an approved agent") || strings.Contains(s, "read a") {
			t.Error(s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no alert")
	}
	select {
	case s := <-got:
		t.Error("a second alert:", s)
	case <-time.After(300 * time.Millisecond):
	}
	if s := forSlack.Replace(first(r.srv.alertText(&Laptop{}, []Record{rec("send", "x", "k")}, nil))); strings.Contains(s, "<b>") || !strings.Contains(s, "o&amp;o") {
		t.Error(s)
	}
}

func TestAlertAddress(t *testing.T) {
	for _, u := range []string{"http://hooks.example.com/x", "https://127.0.0.1/x", "https://[::1]/", "https://10.1.2.3/", "https://169.254.169.254/latest", "https://a:b@example.com/", "https://", "file:///etc/passwd", "https://[::ffff:10.0.0.1]/", "https://100.64.1.1/"} {
		if checkHook(u) == nil {
			t.Error("accepted", u)
		}
	}
	if err := checkHook("https://hooks.slack.com/services/T/B/x"); err != nil {
		t.Error(err)
	}
	for ip, ok := range map[string]bool{"8.8.8.8": true, "192.168.1.1": false, "0.0.0.0": false, "fe80::1": false, "fd00::1": false, "2606:4700::1": true, "224.0.0.1": false, "64:ff9b::a00:1": false} {
		if public(netip.MustParseAddr(ip)) != ok {
			t.Error(ip)
		}
	}
	// A name that leads inside is stopped when connecting.
	inside := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached") }))
	defer inside.Close()
	r := newRig(t)
	err := r.srv.sendAlert(context.Background(), strings.Replace(inside.URL, "127.0.0.1", "localhost", 1)+"/secretpath", "x")
	if err == nil || strings.Contains(err.Error(), "secretpath") {
		t.Error(err)
	}
}

func TestRulesPage(t *testing.T) {
	r := newRig(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	form := func(path string, v url.Values) string {
		res, err := c.PostForm(r.web.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if s := form("/rules", url.Values{"approved": {"x"}}); !strings.Contains(s, "Sign in with token") || len(r.st.Rules().Approved) != 0 {
		t.Fatal("rules changed by a stranger")
	}
	form("/login", url.Values{"token": {r.pass}})
	hook := "https://hooks.slack.com/services/SECRETPART"
	s := form("/rules", url.Values{"approved": {"Claude Code\r\n\r\n<script>x"}, "alert": {"high"}, "webhook": {hook}})
	if !strings.Contains(s, "Saved.") || strings.Contains(s, "SECRETPART") || strings.Contains(s, "<script>") || !strings.Contains(s, "hooks.slack.com") {
		t.Fatal(s)
	}
	form("/rules", url.Values{"alert": {"medium"}})
	if x := r.st.Rules(); x.Webhook != hook || x.Alert != "medium" || x.Approved != nil {
		t.Errorf("%+v", x)
	}
	if s := form("/rules", url.Values{"quiet": {"example.com"}}); !strings.Contains(s, "is not an address") || strings.Contains(s, "SECRETPART") {
		t.Error(s)
	}
	if s := form("/rules", url.Values{"alert": {"high"}, "webhook": {"none"}}); !strings.Contains(s, "give the address") {
		t.Error(s)
	}
	form("/rules", url.Values{"webhook": {"none"}})
	if r.st.Rules().Webhook != "" {
		t.Error("not removed")
	}
}

func TestQuietNeverHidesAFakeKey(t *testing.T) {
	r := Rules{Quiet: []string{"203.0.113.0/24", "2001:db8::1"}}
	for _, c := range []struct {
		f    Record
		hide bool
	}{
		{rec("connect", "203.0.113.7:443", ""), true}, {rec("incoming", "203.0.113.7", ""), true}, {rec("connect", "[2001:db8::1]:443", ""), true},
		{rec("connect", "198.51.100.1:443", ""), false}, {rec("send", "203.0.113.7", "fake AWS key"), false}, {rec("after", "203.0.113.7:443", "fake AWS key"), false},
	} {
		if r.hides(c.f.Finding) != c.hide {
			t.Errorf("%+v", c.f)
		}
	}
}

func TestForget(t *testing.T) {
	r := newRig(t)
	a, b := r.join("ana"), r.join("bob")
	send := func(tok, id string) {
		if code, body := r.post("/api/report", tok, wire.Report{Findings: []state.Finding{{ID: id, Kind: "read", Agent: "A", Confidence: "asked", Time: r.now}}}); code != 200 {
			t.Fatal(code, string(body))
		}
	}
	send(a.Token, "0000000000000001")
	send(b.Token, "0000000000000001")
	r.st.Remove(b.Laptop)
	r.now = r.now.AddDate(0, 0, 31)
	send(a.Token, "0000000000000002")
	if err := r.st.Forget(30); err != nil {
		t.Fatal(err)
	}
	send(a.Token, "0000000000000003") // still writes to the right file
	check := func() {
		t.Helper()
		ls, rs := r.st.Snapshot()
		if len(ls) != 1 || ls[0].Owner != "ana" || len(rs) != 2 || rs[0].ID != "0000000000000003" || rs[1].ID != "0000000000000002" {
			t.Fatalf("%+v %+v", ls, rs)
		}
	}
	check()
	r.web.Close()
	r.st.Close()
	r.open()
	check()
}
