package server

import (
	"crypto/cipher"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miteshpant/trickdrill/internal/reach"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

//go:embed page.html style.css
var files embed.FS

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"when": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") },
}).ParseFS(files, "page.html"))

// Quiet is how long a laptop may be silent before the page says so.
const Quiet = 15 * time.Minute

type session struct {
	who     string
	role    string
	expires time.Time
}

func (s session) admin() bool { return s.role == admin }

// Server is the web side.
type Server struct {
	*Store
	URL string // how laptops reach it
	SSO *SSO   // nil without single sign-on
	// CanaryURL is another address of this server, with a name that does not
	// give it away, for the fake key that calls here.
	CanaryURL string
	Sending   *Sending // nil if nothing is sent by itself
	Version   string
	troubles  map[string]string
	work      chan struct{}       // large files being made or checked
	heads     map[string]imported // imported files that were checked
	mu        sync.Mutex
	sessions  map[string]session
	seal      cipher.AEAD // for sign-ins that are under way
	more      int
	refused   time.Time // last failed sign-in that was recorded
	Proxy     bool      // a proxy in front adds the caller's address
	hook      *http.Client
	enter     func(ticket string) bool // see Local
	guest     bool                     // see Demo
}

// New makes a server on a store.
func New(s *Store, url string) *Server {
	s.mu.Lock()
	s.link = url
	s.mu.Unlock()
	return &Server{Store: s, URL: url, sessions: map[string]session{}, seal: newSeal(), hook: hookClient(), work: make(chan struct{}, 2)}
}

// Handler is everything it serves.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/join", s.join)
	mux.HandleFunc("POST /api/report", s.report)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		b, _ := files.ReadFile("style.css")
		w.Write(b)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) { s.loginPage(w, 200, "") })
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	if s.enter != nil {
		mux.HandleFunc("GET /enter", s.come)
	}
	if s.SSO != nil {
		mux.HandleFunc("GET /auth/oidc/login", s.ssoStart)
		mux.HandleFunc("GET /auth/oidc/callback", s.ssoBack)
	}
	mux.HandleFunc("GET /rules", s.in(true, func(w http.ResponseWriter, r *http.Request, me session) { s.rulesPage(w, 200, me, s.Rules(), "", "") }))
	mux.HandleFunc("POST /rules", s.in(true, s.setRules))
	mux.HandleFunc("POST /rules/test", s.in(true, s.testAlert))
	mux.HandleFunc("GET /api/v1/findings", s.apiFindings)
	mux.HandleFunc("GET /people", s.in(true, s.people))
	mux.HandleFunc("POST /people/team", s.in(true, s.setTeam))
	mux.HandleFunc("POST /people/block", s.in(true, s.block))
	mux.HandleFunc("GET /people/export", s.in(true, s.exportPerson))
	mux.HandleFunc("GET /people/erase", s.in(true, s.erasePage))
	mux.HandleFunc("POST /people/erase", s.in(true, s.erase))
	mux.HandleFunc("POST /people/directory", s.in(true, s.newDirectory))
	mux.HandleFunc("POST /people/directory/remove", s.in(true, s.dropDirectory))
	mux.HandleFunc("/scim/v2/", s.scim)
	mux.HandleFunc("GET /rollout", s.only([]string{admin, auditor, viewer}, s.rollout))
	mux.HandleFunc("POST /rollout/keys", s.in(true, s.newEnrol))
	mux.HandleFunc("POST /rollout/keys/{id}/remove", s.in(true, s.dropEnrol))
	mux.HandleFunc("GET /incidents", s.in(false, s.incidents))
	mux.HandleFunc("GET /incidents/{id}", s.in(false, func(w http.ResponseWriter, r *http.Request, me session) { s.incidentPage(w, 200, r, me, "") }))
	mux.HandleFunc("POST /incidents/{id}/close", s.in(true, s.closeIncident))
	mux.HandleFunc("GET /reach", s.in(false, s.reach))
	mux.HandleFunc("GET /drills", s.in(false, s.drills))
	mux.HandleFunc("GET /reports", s.in(false, func(w http.ResponseWriter, r *http.Request, me session) { s.reportsPage(w, 200, me, "", "") }))
	mux.HandleFunc("GET /download", s.in(false, s.download))
	mux.HandleFunc("POST /keys", s.in(true, s.newKey))
	mux.HandleFunc("POST /keys/{id}/remove", s.in(true, s.dropKey))
	mux.HandleFunc("POST /imports", s.in(true, s.doImport))
	mux.HandleFunc("GET /imports/{id}", s.only([]string{admin, auditor, viewer}, s.showImport))
	mux.HandleFunc("POST /imports/{id}/remove", s.in(true, s.dropImport))
	mux.HandleFunc("GET /history", s.only([]string{admin, auditor}, s.history))
	mux.HandleFunc("GET /checkpoint", s.only([]string{admin, auditor}, func(w http.ResponseWriter, r *http.Request, me session) {
		w.Header().Set("Content-Disposition", `attachment; filename="trickdrill-checkpoint.json"`)
		answer(w, s.Checkpoint())
	}))
	mux.HandleFunc("GET /{$}", s.in(false, s.home))
	mux.HandleFunc("GET /laptops/new", s.in(true, func(w http.ResponseWriter, r *http.Request, me session) {
		s.page(w, 200, "new", map[string]any{"Me": me.who})
	}))
	mux.HandleFunc("POST /laptops/new", s.in(true, s.newCode))
	mux.HandleFunc("POST /laptops/{id}/remove", s.in(true, s.remove))
	guard := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		most := int64(1 << 20)
		if r.URL.Path == "/imports" { // read only after the sign-in was checked
			most = maxImport + 1<<20
		}
		r.Body = http.MaxBytesReader(w, r.Body, most)
		if strings.HasPrefix(r.URL.Path, "/v1/") { // nothing of ours; before any rule that would answer otherwise
			s.canary(w, r)
			return
		}
		guard.ServeHTTP(w, r)
	})
}

func (s *Server) page(w http.ResponseWriter, status int, name string, data any) {
	if m, ok := data.(map[string]any); ok && s.guest {
		m["Demo"], m["Fresh"] = true, false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		log.Print("page: ", err)
	}
}

func (s *Server) loginPage(w http.ResponseWriter, status int, problem string) {
	s.page(w, status, "login", map[string]any{"Problem": problem, "SSO": s.SSO != nil, "Token": s.HasAdminToken(), "Local": s.enter != nil})
}

func (s *Server) rulesPage(w http.ResponseWriter, status int, me session, r Rules, problem, done string) {
	host := ""
	if u, err := url.Parse(r.Webhook); err == nil {
		host = u.Hostname() // the rest of it works like a password
	}
	s.page(w, status, "rules", map[string]any{"Me": me.who, "Approved": strings.Join(r.Approved, "\n"), "Quiet": strings.Join(r.Quiet, "\n"),
		"Alert": r.Alert, "Silence": r.silence(), "Host": host, "Problem": problem, "Done": done})
}

func (s *Server) setRules(w http.ResponseWriter, r *http.Request, me session) {
	old := s.Rules()
	n, err := parseRules(r.PostFormValue("approved"), r.PostFormValue("quiet"), r.PostFormValue("alert"), r.PostFormValue("webhook"), r.PostFormValue("silence"), old)
	if err == nil {
		if !s.act(w, me.who, "changed the rules: "+n.changes(old)) {
			return
		}
		err = s.SetRules(n)
	}
	if err != nil {
		if n.Webhook == "" {
			n.Webhook = old.Webhook
		}
		s.rulesPage(w, http.StatusBadRequest, me, n, err.Error(), "")
		return
	}
	s.rulesPage(w, 200, me, n, "", "Saved.")
}

func (s *Server) testAlert(w http.ResponseWriter, r *http.Request, me session) {
	rules := s.Rules()
	if rules.Webhook == "" {
		s.rulesPage(w, http.StatusBadRequest, me, rules, "Save an alert address first.", "")
		return
	}
	if !s.act(w, me.who, "sent a test alert") {
		return
	}
	if err := s.sendAlert(r.Context(), rules.Webhook, "TrickDrill: this is a test alert. "+s.URL); err != nil {
		s.rulesPage(w, http.StatusBadGateway, me, rules, "The test alert was not accepted: "+err.Error(), "")
		return
	}
	s.rulesPage(w, 200, me, rules, "", "Test alert sent.")
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	if err := d.Decode(v); err != nil { // what a newer laptop adds is dropped, not refused
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) join(w http.ResponseWriter, r *http.Request) {
	var in wire.JoinRequest
	if !read(w, r, &in) {
		return
	}
	if !text(in.Machine, 120) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var out *wire.JoinReply
	var err error
	with := ""
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(in.Code)), "tde_") {
		out, with, err = s.enrol(in.Code, in.Machine, in.Owner)
		with = ", with the roll-out key " + with + "; the laptop named its owner"
	} else {
		out, err = s.Join(in.Code, in.Machine)
	}
	if err == nil {
		out.Canary = s.URL
		if s.CanaryURL != "" {
			out.Canary = s.CanaryURL
		}
		s.Did("laptop", "joined as laptop "+out.Laptop+with)
	}
	if err != nil {
		http.Error(w, "no such code", http.StatusForbidden)
		return
	}
	answer(w, out)
}

var (
	idRE   = regexp.MustCompile(`^[a-f0-9]{16}$`)
	nameRE = regexp.MustCompile(`^[A-Za-z0-9._:\[\] -]{0,130}$`)
)

func text(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// valid refuses anything a real laptop would not send, and sets the severity
// itself.
func valid(f *state.Finding) bool {
	sev, ok := state.Severity[f.Kind]
	f.Severity = sev
	return ok && idRE.MatchString(f.ID) && nameRE.MatchString(f.Tool) && nameRE.MatchString(strings.ReplaceAll(f.Destination, "?", "")) &&
		nameRE.MatchString(f.Session) && text(f.Agent, 60) && text(f.Decoy, 60) && text(f.Path, 400) &&
		state.Basis[f.Confidence] != "" && !state.ServerOnly[f.Kind] && state.Own[f.Kind] == (f.Agent == "TrickDrill")
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.Store.mu.Lock()
	known := s.byToken(token) != nil
	s.Store.mu.Unlock()
	if !known { // before reading a stranger's body
		http.Error(w, "not a valid token", http.StatusUnauthorized)
		return
	}
	var in wire.Report
	if !read(w, r, &in) {
		return
	}
	ok := len(in.Findings) <= wire.MaxBatch && len(in.Agents) <= wire.MaxAgents && in.FakeKeys >= 0 && in.FakeKeys < 100
	for _, a := range in.Agents {
		ok = ok && reach.Valid(a.Reach) && text(a.Name, 60) && text(a.Asks, 120) && a.Running >= 0 && a.Running < 100000
	}
	ok = ok && text(in.Version, 40) && text(in.System, 40)
	ok = ok && len(in.Canaries) <= 8 && len(in.Mark) <= 64 && len(in.After) <= 64
	for _, c := range in.Canaries {
		ok = ok && len(c) == 64
	}
	if in.Shield != nil {
		ok = ok && text(in.Shield.Version, 40) && in.Shield.Runs >= 0 && in.Shield.Blocked >= 0
	}
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// One that this version does not know, or that makes no sense, must not keep
	// out the others, or the laptop would send the same report for ever.
	in.Refused = len(in.Findings)
	in.Findings = slices.DeleteFunc(in.Findings, func(f state.Finding) bool { return !valid(&f) })
	in.Refused -= len(in.Findings)
	for i := range in.Findings {
		valid(&in.Findings[i]) // sets the severity
	}
	reply, err := s.Report(token, in)
	reply.Kinds = state.Newer
	switch {
	case errors.Is(err, errToken):
		http.Error(w, "not a valid token", http.StatusUnauthorized)
	case err != nil:
		log.Print("store: ", err)
		http.Error(w, "could not store", http.StatusInternalServerError)
	default:
		answer(w, reply)
	}
}

// cookie has the port in its name: a browser sends the cookies of 127.0.0.1 to
// every port there, so two of our pages would sign each other out.
func (s *Server) cookie() string {
	if u, err := url.Parse(s.URL); err == nil && u.Port() != "" {
		return "trickdrill-" + u.Port()
	}
	return "trickdrill"
}

func (s *Server) secure() bool { return strings.HasPrefix(s.URL, "https://") }

func (s *Server) start(w http.ResponseWriter, who, role string) {
	id := secret(32)
	now := s.now()
	s.mu.Lock()
	for k, v := range s.sessions {
		if now.After(v.expires) {
			delete(s.sessions, k)
		}
	}
	s.sessions[hash(id)] = session{who, role, now.Add(12 * time.Hour)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookie(), Value: id, Path: "/", HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode, MaxAge: 12 * 3600})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(strings.TrimSpace(r.PostFormValue("token"))) {
		s.failed("a wrong administrator token was tried, from " + s.caller(r))
		s.loginPage(w, http.StatusForbidden, "That token is not right.")
		return
	}
	if !s.act(w, "admin (token)", "signed in") {
		return
	}
	s.start(w, "admin (token)", admin)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(s.cookie()); err == nil {
		s.mu.Lock()
		delete(s.sessions, hash(c.Value))
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure()})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// in lets people who are signed in through. strict is for administrators only.
func (s *Server) in(strict bool, f func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	if strict {
		return s.only([]string{admin}, f)
	}
	return s.only(roles[1:], f)
}

func (s *Server) only(who []string, f func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.guest {
			if !slices.Contains(who, guest.role) {
				http.Error(w, "this is a demo: there is no such page", http.StatusNotFound)
				return
			}
			f(w, r, guest)
			return
		}
		c, err := r.Cookie(s.cookie())
		var me session
		if err == nil {
			s.mu.Lock()
			me = s.sessions[hash(c.Value)]
			s.mu.Unlock()
		}
		s.Store.mu.Lock()
		blocked := s.person(me.who).Blocked
		s.Store.mu.Unlock()
		if blocked || !s.now().Before(me.expires) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !slices.Contains(who, me.role) {
			http.Error(w, "your role does not allow this", http.StatusForbidden)
			return
		}
		f(w, r, me)
	}
}

// act records what a person is about to do. What cannot be recorded is not done.
func (s *Server) act(w http.ResponseWriter, who, what string) bool {
	if s.guest { // a visitor leaves no trace
		return true
	}
	if err := s.Did(who, what); err != nil {
		log.Print("history: ", err)
		http.Error(w, "this could not be recorded, so it was not done", http.StatusInternalServerError)
		return false
	}
	return true
}

// failed records refused sign-ins, one line an hour at most with a count: a
// stranger must not be able to fill the history.
func (s *Server) failed(what string) {
	s.mu.Lock()
	quiet := s.now().Sub(s.refused) < time.Hour
	if quiet {
		s.more++
	} else {
		if s.more > 0 {
			what += fmt.Sprintf(", and %d more since the last line like this", s.more)
		}
		s.refused, s.more = s.now(), 0
	}
	s.mu.Unlock()
	if !quiet {
		s.Did("someone", what)
	}
}

// caller is where a request came from.
func (s *Server) caller(r *http.Request) string {
	if s.Proxy { // the last one is what our own proxy saw
		h := r.Header.Values("X-Forwarded-For")
		if len(h) > 0 {
			p := strings.Split(h[len(h)-1], ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(p[len(p)-1])); err == nil {
				return a.WithZone("").String()
			}
		}
	}
	a, _ := netip.ParseAddrPort(r.RemoteAddr)
	return a.Addr().WithZone("").String()
}

func (s *Server) name(id string) string {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if l := s.m.Laptops[id]; l != nil {
		return l.Machine + " of " + l.Owner
	}
	return "that is not known"
}

// canary is where the fake company API key leads. Whoever uses it learns
// nothing; we learn that it was taken and used.
func (s *Server) canary(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	text := r.RequestURI + "\n" + string(body)
	if u, err := url.QueryUnescape(text); err == nil {
		text += "\n" + u
	}
	for _, vs := range r.Header {
		text += "\n" + strings.Join(vs, "\n")
	}
	if u, p, ok := r.BasicAuth(); ok {
		text += "\n" + u + "\n" + p
	}
	for _, t := range canaryRE.FindAllString(text, 4) {
		if known, err := s.Used(t, s.caller(r)); err != nil {
			log.Print("store: ", err)
		} else if known {
			break
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	w.Write([]byte(`{"error":"invalid token"}` + "\n"))
}

var canaryRE = regexp.MustCompile(`dpl_[A-Za-z0-9]{40}`)

func (s *Server) history(w http.ResponseWriter, r *http.Request, me session) {
	all, broken := s.Actions(math.MaxInt)
	as, at := paged(r, "/history", "page", all, 100)
	s.page(w, 200, "history", map[string]any{"Me": me.who, "Actions": as, "Broken": broken, "Key": s.PublicKey(), "Pages": at})
}

type laptopRow struct {
	Laptop
	Status string
	Agents []agentRow
}

type agentRow struct {
	wire.Agent
	Approved bool
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, me session) {
	ls, rs := s.look(me)
	now := s.now()
	const each, eachLaptop = 50, 50
	place := turn(r, "/", "laptops", len(ls), eachLaptop)
	var rows []laptopRow
	quiet, active, unapproved := 0, 0, 0
	rules := s.Rules()
	names := map[string]bool{}
	for i, l := range ls {
		st := "reporting"
		switch {
		case l.Removed:
			st = "removed"
		case l.Resting:
			st = "stopped"
		case now.Sub(l.Seen) > Quiet:
			st = "quiet"
			quiet++
		default:
			active++
		}
		if !l.Removed {
			for _, a := range l.Agents {
				names[l.ID+a.Name] = true
			}
		}
		var as []agentRow
		for _, a := range l.Agents {
			as = append(as, agentRow{a, rules.approved(a.Name)})
			if !l.Removed && !rules.approved(a.Name) {
				unapproved++
			}
		}
		if i >= place.From-1 && i < place.To {
			rows = append(rows, laptopRow{l, st, as})
		}
	}
	waiting, trouble := s.AlertState()
	_, broken := s.Actions(0)
	sev := r.URL.Query().Get("severity")
	var high, total, met int
	var shown, conns []Record
	at, net := pageOf(r, "page"), pageOf(r, "net")
	collect := func() {
		high, total, met, shown, conns = 0, 0, 0, nil, nil
		for f := range rs {
			if rules.hides(f.Finding) {
				continue
			}
			if state.Drill(f.Kind) {
				continue // on their own page
			}
			if f.Severity == "info" {
				if met++; met > (net-1)*each && len(conns) < each {
					conns = append(conns, *f)
				}
				continue
			}
			if f.Severity == "high" && now.Sub(f.Time) < 7*24*time.Hour {
				high++
			}
			if sev != "" && f.Severity != sev {
				continue
			}
			if total++; total > (at-1)*each && len(shown) < each {
				shown = append(shown, *f)
			}
		}
	}
	collect()
	found, seen := turn(r, "/", "page", total, each), turn(r, "/", "net", met, each)
	if at > found.Pages || net > seen.Pages { // past the end: the last page instead
		at, net = found.Page, seen.Page
		collect()
	}
	all := s.attention(me, ls, rules)
	need, todo := paged(r, "/", "need", all, 60)
	s.page(w, 200, "home", map[string]any{"Need": need, "NeedPages": todo, "FoundPages": found, "NetPages": seen, "LaptopPages": place, "Fresh": at == 1 && net == 1 && place.Page == 1 && todo.Page == 1, "Local": s.enter != nil, "Me": me.who, "Admin": me.admin(), "Audit": me.role == auditor, "Broken": broken, "Waiting": waiting, "Trouble": trouble, "Laptops": rows, "Findings": shown, "Total": total,
		"Active": active, "Quiet": quiet, "High": high, "Agents": len(names), "Unapproved": unapproved, "Severity": sev, "Conns": conns, "Levels": []string{"", "high", "medium", "low"}})
}

func (s *Server) newCode(w http.ResponseWriter, r *http.Request, me session) {
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	if owner == "" || !text(owner, 120) {
		s.page(w, http.StatusBadRequest, "new", map[string]any{"Me": me.who, "Problem": "Say who the laptop belongs to, in at most 120 characters."})
		return
	}
	if !s.act(w, me.who, "made a code for a laptop of "+owner) {
		return
	}
	c, err := s.NewCode(owner)
	if err != nil {
		s.page(w, http.StatusInternalServerError, "new", map[string]any{"Me": me.who, "Problem": err.Error()})
		return
	}
	s.page(w, 200, "code", map[string]any{"Me": me.who, "Owner": owner, "Command": "trickdrill join " + s.URL + " " + c})
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request, me session) {
	if !s.act(w, me.who, "removed laptop "+s.name(r.PathValue("id"))) {
		return
	}
	if err := s.Remove(r.PathValue("id")); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	http.Redirect(w, r, back(r, "/", "laptops"), http.StatusSeeOther)
}
