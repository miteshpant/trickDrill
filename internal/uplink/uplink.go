// Package uplink sends findings from the laptop to the server.
package uplink

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/runs"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/sys"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// Version is told to the server, so that old ones are found.
var Version string

// ErrGone means an administrator removed this laptop.
var ErrGone = errors.New("the server has removed this laptop; findings now stay here")

// CheckURL accepts https, and plain http only to this machine.
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return "", errors.New("the server must look like https://trickdrill.example.com")
	}
	if u.Scheme == "https" {
		return u.String(), nil
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return u.String(), nil
	}
	return "", errors.New("the server must use https; plain http is only allowed to this machine")
}

func client(ca string) (*http.Client, error) {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if ca != "" {
		b, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s holds no certificate", ca)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second,
		// The token goes to the server we joined and nowhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func post(ctx context.Context, l state.Link, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	c, err := client(l.CA)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "POST", l.URL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if l.Token != "" {
		req.Header.Set("Authorization", "Bearer "+l.Token)
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return err
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized && l.Token != "":
		return ErrGone
	case res.StatusCode != http.StatusOK:
		if res.StatusCode == http.StatusBadRequest {
			return errRefused
		}
		return fmt.Errorf("the server answered %d", res.StatusCode)
	}
	return json.Unmarshal(body, out)
}

// Join trades the code for a link.
func Join(ctx context.Context, server, ca, code, machine, owner string) (*state.Link, string, error) {
	u, err := CheckURL(server)
	if err != nil {
		return nil, "", err
	}
	l := state.Link{URL: u, CA: ca}
	var r wire.JoinReply
	if err := post(ctx, l, "/api/join", wire.JoinRequest{Code: code, Machine: machine, Owner: owner}, &r); err != nil {
		return nil, "", fmt.Errorf("could not join (codes work once and expire): %w", err)
	}
	if r.Laptop == "" || r.Token == "" {
		return nil, "", errors.New("the server's answer makes no sense")
	}
	l.Laptop, l.Token = r.Laptop, r.Token
	if c, err := CheckURL(r.Canary); err == nil {
		l.Canary = c
	}
	return &l, r.Owner, nil
}

// Send reports once. It returns how many findings it sent. resting says that
// TrickDrill is being stopped on purpose.
func Send(ctx context.Context, store state.Store, agents []wire.Agent, resting bool) (int, error) {
	// One at a time, or two reports could overtake each other.
	lock, err := sys.Open(filepath.Join(store.Dir, "send.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	for sys.TryLock(lock) != nil {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	all := 0
	for {
		n, again, err := send(ctx, store, agents, resting)
		if all += n; err != nil || !again {
			return all, err
		}
	}
}

func send(ctx context.Context, store state.Store, agents []wire.Agent, resting bool) (sent int, again bool, err error) {
	var l state.Link
	rep := wire.Report{Agents: agents, Resting: resting, Version: Version, System: runtime.GOOS + "/" + runtime.GOARCH}
	home, _ := os.UserHomeDir()
	rep.Shield = shielded(home)
	count := 0
	var later []string
	err = store.With(func(st *state.State, _ func() error) error {
		if st.Link == nil || st.Link.Gone {
			return nil
		}
		from := min(max(st.Link.Sent, 0), len(st.Findings))
		if st.Link.Next == "" { // kept until the server took it, so that sending again is no surprise
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			st.Link.Next, st.Link.NextTo = hex.EncodeToString(b), min(from+wire.MaxBatch, len(st.Findings))
		}
		l = *st.Link
		rep.Mark, rep.After = l.Next, l.Mark
		rep.FakeKeys, rep.Canaries = decoy.Count(st.Decoys), decoy.Canaries(append(st.Decoys[:len(st.Decoys):len(st.Decoys)], st.Retired...))
		rep.Findings = append(rep.Findings, st.Findings[from:min(max(l.NextTo, from), len(st.Findings))]...)
		count = len(rep.Findings)
		// An older server would refuse the whole report for one kind it does not
		// know. Such a finding waits until the server is updated.
		knows := func(f state.Finding) bool {
			return !slices.Contains(state.Newer, f.Kind) || slices.Contains(l.Kinds, f.Kind)
		}
		rep.Findings = slices.DeleteFunc(rep.Findings, func(f state.Finding) bool {
			if knows(f) {
				return false
			}
			later = append(later, f.ID)
			return true
		})
		for _, f := range st.Findings[:from] {
			if len(l.Held) > 0 && slices.Contains(l.Held, f.ID) {
				if knows(f) && len(rep.Findings) < wire.MaxBatch {
					rep.Findings = append(rep.Findings, f)
				} else {
					later = append(later, f.ID)
				}
			}
		}
		if l.NextTo < len(st.Findings) { // why it rests is still to come
			rep.Resting = false
		}
		return nil
	})
	if err != nil || l.URL == "" {
		return 0, false, err
	}
	for i := range rep.Findings { // the full path would add nothing but a name
		if rest, ok := strings.CutPrefix(slashes(rep.Findings[i].Path), slashes(home)+"/"); ok && home != "" {
			rep.Findings[i].Path = "~/" + rest
		}
	}
	var r wire.ReportReply
	sendErr := post(ctx, l, "/api/report", rep, &r)
	if errors.Is(sendErr, errRefused) && len(l.Kinds) > 0 { // perhaps an older server than before: hold back what is new
		store.With(func(st *state.State, _ func() error) error {
			if st.Link != nil && st.Link.Token == l.Token {
				st.Link.Kinds = nil
			}
			return nil
		})
	}
	if sendErr != nil && !errors.Is(sendErr, ErrGone) {
		return 0, false, sendErr
	}
	err = store.With(func(st *state.State, _ func() error) error {
		if st.Link == nil || st.Link.Token != l.Token {
			return nil // left or joined again meanwhile
		}
		if sendErr != nil {
			st.Link.Gone = true
		} else {
			st.Link.Sent = max(st.Link.Sent, l.Sent+count)
			st.Link.Kinds, st.Link.Held = known(r.Kinds), later[max(len(later)-maxHeld, 0):]
			again = r.Repeat || st.Link.Sent < len(st.Findings) // it did not hear the news since, or there is more
			for _, f := range st.Findings {                     // it has just said that it knows one that waits
				again = again || len(st.Link.Held) > 0 && slices.Contains(st.Link.Kinds, f.Kind) && slices.Contains(st.Link.Held, f.ID)
			}
			if st.Link.Next == l.Next {
				st.Link.Mark, st.Link.Next, st.Link.NextTo = l.Next, "", 0
			}
		}
		return nil
	})
	if sendErr != nil {
		return 0, false, sendErr
	}
	return len(rep.Findings), again, err
}

// maxHeld is how many findings wait for a server that knows them.
const maxHeld = 200

var errRefused = errors.New("the server answered 400")

// known keeps what we know, too.
func known(kinds []string) (out []string) {
	for _, k := range state.Newer {
		if slices.Contains(kinds, k) {
			out = append(out, k)
		}
	}
	return out
}

// shielded sums up what the shield did, or is nil if it did nothing.
func shielded(home string) *wire.Shield {
	rs := runs.List(home, time.Now())
	if len(rs) == 0 {
		return nil
	}
	s := &wire.Shield{Runs: len(rs)}
	for _, r := range rs {
		s.Blocked += r.Blocked
		s.Policy = r.Policy
		if v := r.Version; v != "" && strings.Trim(v, "0123456789.abcdefghijklmnopqrstuvwxyz-+") == "" {
			s.Version = v
		}
	}
	return s
}

// slashes writes a Windows path (C:\...) as other systems do.
func slashes(p string) string {
	if len(p) > 2 && p[1] == ':' {
		return strings.ReplaceAll(p, `\`, "/")
	}
	return p
}
