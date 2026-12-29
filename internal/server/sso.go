package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// SSO signs people in with the company's OpenID Connect provider. It is read
// from a settings file.
type SSO struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// Who may do what: admin, auditor, viewer or manager, by group; then by email address; then
	// everyone else. Empty means no access.
	RoleMap     map[string]string `json:"role_map"`
	Admins      []string          `json:"admins"`
	DefaultRole string            `json:"default_role"`
	// AllowedDomains keeps out accounts of other organizations.
	AllowedDomains []string `json:"allowed_domains"`
	GroupsClaim    string   `json:"groups_claim"`         // normally groups
	VerifiedClaim  string   `json:"email_verified_claim"` // normally email_verified

	Secret string       `json:"-"`
	Client *http.Client `json:"-"`

	mu    sync.Mutex
	known provider
	until time.Time
}

// LoadSSO reads the settings file.
func LoadSSO(path, secret string) (*SSO, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	o := &SSO{Secret: secret}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields() // a misspelled rule must not be ignored
	if err := d.Decode(o); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := o.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return o, nil
}

type provider struct {
	Issuer string `json:"issuer"`
	Auth   string `json:"authorization_endpoint"`
	Token  string `json:"token_endpoint"`
	Keys   string `json:"jwks_uri"`
}

type attempt struct {
	Verifier, Nonce string
	Expires         time.Time
}

func (o *SSO) check() error {
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("issuer must be an https address")
	}
	if o.ClientID == "" {
		return errors.New("client_id is missing")
	}
	if o.Secret == "" {
		return errors.New("put the client secret in TRICKDRILL_OIDC_CLIENT_SECRET")
	}
	for g, r := range o.RoleMap {
		if g == "" || r == "" || !slices.Contains(roles, r) {
			return errors.New("role_map gives a group the role admin, auditor, viewer or manager")
		}
	}
	switch o.DefaultRole {
	case "":
		if len(o.RoleMap)+len(o.Admins) == 0 {
			return errors.New("nobody could sign in: set admins, role_map or default_role")
		}
	case viewer:
		if len(o.AllowedDomains) == 0 {
			return errors.New("default_role needs allowed_domains, or anyone with an account at the provider could look")
		}
	default:
		return errors.New("default_role can only be viewer; use admins or role_map for administrators")
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if o.VerifiedClaim == "" {
		o.VerifiedClaim = "email_verified"
	}
	return nil
}

func (o *SSO) get(ctx context.Context, u string, v any) error {
	if !strings.HasPrefix(u, "https://") {
		return errors.New("the sign-in service gave an address without https")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	return o.do(req, v)
}

func (o *SSO) do(req *http.Request, v any) error {
	c := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if o.Client != nil {
		c.Transport = o.Client.Transport
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("the sign-in service answered %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v)
}

// discover asks the provider at most once an hour, so that strangers opening
// the sign-in page cannot make us trouble it.
func (o *SSO) discover(ctx context.Context) (provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Now().Before(o.until) {
		return o.known, nil
	}
	p, err := o.ask(ctx)
	if err == nil {
		o.known, o.until = p, time.Now().Add(time.Hour)
	}
	return p, err
}

func (o *SSO) ask(ctx context.Context) (p provider, err error) {
	if err = o.get(ctx, strings.TrimRight(o.Issuer, "/")+"/.well-known/openid-configuration", &p); err != nil {
		return
	}
	if p.Issuer != o.Issuer {
		return p, fmt.Errorf("the sign-in service calls itself %q", p.Issuer)
	}
	if !strings.HasPrefix(p.Auth, "https://") || !strings.HasPrefix(p.Token, "https://") {
		return p, errors.New("the sign-in service gave an address without https")
	}
	return
}

const ssoCookie = "trickdrill-signin"

func newSeal() cipher.AEAD {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		panic(err)
	}
	return g
}

func (s *Server) sealed(state string, a attempt) string {
	b, _ := json.Marshal(a)
	return base64.RawURLEncoding.EncodeToString(s.seal.Seal(nil, nil, b, []byte(state)))
}

func (s *Server) opened(state, v string) (a attempt, ok bool) {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err == nil {
		b, err = s.seal.Open(nil, nil, b, []byte(state))
	}
	return a, err == nil && json.Unmarshal(b, &a) == nil
}

func (s *Server) callback() string { return s.URL + "/auth/oidc/callback" }

func (s *Server) ssoStart(w http.ResponseWriter, r *http.Request) {
	p, err := s.SSO.discover(r.Context())
	if err != nil {
		log.Print("sign-in: ", err)
		s.loginPage(w, http.StatusBadGateway, "Your company's sign-in service could not be reached.")
		return
	}
	// Nothing is kept here for someone who has not signed in: the browser holds
	// it, sealed.
	state, a := secret(32), attempt{secret(40), secret(20), s.now().Add(10 * time.Minute)}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: s.sealed(state, a), Path: "/auth/oidc/", HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode, MaxAge: 600})
	sum := sha256.Sum256([]byte(a.Verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {s.SSO.ClientID}, "redirect_uri": {s.callback()}, "scope": {"openid email"},
		"state": {state}, "nonce": {a.Nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	sep := "?"
	if strings.Contains(p.Auth, "?") {
		sep = "&"
	}
	http.Redirect(w, r, p.Auth+sep+q.Encode(), http.StatusSeeOther)
}

func (s *Server) ssoBack(w http.ResponseWriter, r *http.Request) {
	who, role, err := s.ssoFinish(r)
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Path: "/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: s.secure()})
	if err != nil {
		log.Print("sign-in: ", err)
		s.failed("a company sign-in was refused, from " + s.caller(r))
		s.loginPage(w, http.StatusForbidden, "That sign-in did not work, or you have no access.")
		return
	}
	s.Store.mu.Lock()
	p := s.person(who)
	s.Store.mu.Unlock()
	if p.Blocked || role == manager && p.Team == "" {
		s.failed("someone who is shut out, or a manager without a team, tried to sign in, from " + s.caller(r))
		s.loginPage(w, http.StatusForbidden, "That sign-in did not work, or you have no access.")
		return
	}
	if !s.act(w, who, "signed in as "+role) {
		return
	}
	s.start(w, who, role)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) ssoFinish(r *http.Request) (who, role string, err error) {
	q := r.URL.Query()
	state := q.Get("state")
	// The same browser must have begun this.
	c, err := r.Cookie(ssoCookie)
	if err != nil || state == "" {
		return "", "", errors.New("not begun in this browser")
	}
	a, ok := s.opened(state, c.Value)
	if !ok || s.now().After(a.Expires) || q.Get("code") == "" {
		return "", "", errors.New("expired, refused or begun in another browser")
	}
	p, err := s.SSO.discover(r.Context())
	if err != nil {
		return "", "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {s.callback()}, "code_verifier": {a.Verifier}}
	req, err := http.NewRequestWithContext(r.Context(), "POST", p.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(s.SSO.ClientID), url.QueryEscape(s.SSO.Secret))
	var tok struct {
		ID string `json:"id_token"`
	}
	if err := s.SSO.do(req, &tok); err != nil {
		return "", "", err
	}
	var keys jwks
	if err := s.SSO.get(r.Context(), p.Keys, &keys); err != nil {
		return "", "", err
	}
	return s.SSO.verify(tok.ID, keys, a.Nonce, s.now())
}

// role decides what a person may do: the most their address or groups give.
func (o *SSO) role(email string, groups []string) string {
	same := func(x string) func(string) bool { return func(y string) bool { return strings.EqualFold(x, y) } }
	_, domain, _ := strings.Cut(email, "@")
	if len(o.AllowedDomains) > 0 && !slices.ContainsFunc(o.AllowedDomains, same(domain)) {
		return ""
	}
	if slices.ContainsFunc(o.Admins, same(email)) {
		return admin
	}
	r := o.DefaultRole
	for _, g := range groups {
		if m := o.RoleMap[g]; slices.Index(roles, m) > slices.Index(roles, r) {
			r = m
		}
	}
	return r
}

type jwks struct {
	Keys []struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

// audience is one name or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

func (o *SSO) verify(token string, keys jwks, nonce string, now time.Time) (email, role string, err error) {
	part := strings.Split(token, ".")
	if len(part) != 3 {
		return "", "", errors.New("not a token")
	}
	dec := base64.RawURLEncoding.DecodeString
	h, e1 := dec(part[0])
	body, e2 := dec(part[1])
	sig, e3 := dec(part[2])
	var head struct{ Alg, Kid string }
	if errors.Join(e1, e2, e3) != nil || json.Unmarshal(h, &head) != nil {
		return "", "", errors.New("not a token")
	}
	if head.Alg != "RS256" {
		return "", "", errors.New("the token is not signed with RS256")
	}
	sum := sha256.Sum256([]byte(part[0] + "." + part[1]))
	good := false
	for _, k := range keys.Keys {
		if k.Kty != "RSA" || k.Use != "" && k.Use != "sig" || head.Kid != "" && k.Kid != head.Kid {
			continue
		}
		n, e1 := dec(k.N)
		e, e2 := dec(k.E)
		if e1 != nil || e2 != nil || len(n) < 256 || len(n) > 1024 || len(e) == 0 || len(e) > 4 {
			continue
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil {
			good = true
			break
		}
	}
	if !good {
		return "", "", errors.New("the token's signature is wrong")
	}
	var c struct {
		Iss   string   `json:"iss"`
		Aud   audience `json:"aud"`
		Azp   string   `json:"azp"`
		Exp   float64  `json:"exp"`
		Nbf   float64  `json:"nbf"`
		Nonce string   `json:"nonce"`
		Email string   `json:"email"`
	}
	var all map[string]any
	if json.Unmarshal(body, &c) != nil || json.Unmarshal(body, &all) != nil {
		return "", "", errors.New("not a token")
	}
	verified := false
	switch v := all[o.VerifiedClaim].(type) {
	case bool:
		verified = v
	case string:
		verified = v == "true" || v == "1"
	case float64:
		verified = v == 1
	}
	slack := 60.0
	t := float64(now.Unix())
	switch {
	case c.Iss != o.Issuer:
		return "", "", errors.New("the token is from someone else")
	case !slices.Contains(c.Aud, o.ClientID) || len(c.Aud) > 1 && c.Azp != o.ClientID || c.Azp != "" && c.Azp != o.ClientID:
		return "", "", errors.New("the token is for someone else")
	case c.Exp < t-slack || c.Nbf > t+slack:
		return "", "", errors.New("the token is not valid now")
	case c.Nonce == "" || c.Nonce != nonce:
		return "", "", errors.New("the token is for another sign-in")
	case !verified:
		return "", "", errors.New("the service does not say the email address is verified")
	case strings.Count(c.Email, "@") != 1 || !text(c.Email, 120):
		return "", "", errors.New("no usable email address")
	}
	var groups audience
	if g, err := json.Marshal(all[o.GroupsClaim]); err == nil {
		json.Unmarshal(g, &groups)
	}
	if role = o.role(c.Email, groups); role == "" {
		return "", "", errors.New("signed in, but has no access here")
	}
	return c.Email, role, nil
}
