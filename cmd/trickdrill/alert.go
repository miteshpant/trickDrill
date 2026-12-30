package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
)

// alertKinds are the findings worth an alert on the laptop itself: an agent
// that reached a protected fake key or sent one out, a block by the shield, or
// something getting in TrickDrill's way. Drills are tests and never alert.
var alertKinds = map[string]bool{
	"read": true, "copied": true, "send": true, "sent": true, "used": true,
	"cut": true, "cloned": true, "flood": true, "tampered": true,
}

// alertCommand sets, shows, tests or clears the webhook this laptop posts
// alerts to.
func (a *app) alertCommand(url string, off, test bool) error {
	return a.store.With(func(st *state.State, save func() error) error {
		switch {
		case test:
			if st.AlertTo == "" {
				return errors.New("no alert webhook set; add one first: trickdrill alert https://...")
			}
			a.post(st.AlertTo, "TrickDrill test alert from "+a.machine+". If you see this, alerts work.")
			fmt.Fprintln(a.out, "Sent a test message to", st.AlertTo)
			return nil
		case off:
			st.AlertTo = ""
			fmt.Fprintln(a.out, "Alerts off. Findings are still kept and shown on the page.")
			return save()
		case url == "":
			if st.AlertTo == "" {
				fmt.Fprintln(a.out, "No alert webhook set. Add one: trickdrill alert https://hooks.example.com/...")
			} else {
				fmt.Fprintln(a.out, "Alerts go to:", st.AlertTo)
			}
			return nil
		default:
			u, err := neturl.Parse(url)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return errors.New("the webhook must be a full https:// URL, like https://hooks.example.com/...")
			}
			st.AlertTo = url
			fmt.Fprintln(a.out, "Saved. While TrickDrill watches, an agent that reaches or sends a fake key posts here. Test it: trickdrill alert --test")
			return save()
		}
	})
}

// alert posts the qualifying findings in fs to the laptop's webhook, if one is
// set. It is best effort: a failure is noted, never fatal, so watching goes on.
func (a *app) alert(fs []state.Finding, to string) {
	if to == "" {
		return
	}
	var lines []string
	for _, f := range fs {
		if state.Drill(f.Kind) || !alertKinds[f.Kind] {
			continue
		}
		lines = append(lines, fmt.Sprintf("[%s] %s %s (%s)", strings.ToUpper(f.Severity), f.Agent, f.Says(), f.Basis()))
	}
	if len(lines) == 0 {
		return
	}
	head := fmt.Sprintf("TrickDrill on %s: %d to look at.", a.machine, len(lines))
	if len(lines) > 10 {
		lines = append(lines[:10:10], fmt.Sprintf("and %d more", len(lines)-10))
	}
	a.post(to, head+"\n"+strings.Join(lines, "\n"))
}

// post sends one message to the webhook as JSON ({"text": ...}), the shape
// Slack, Teams, Discord and most chat hooks accept.
func (a *app) post(to, text string) {
	body, _ := json.Marshal(map[string]string{"text": text})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		a.note("alert not sent: " + err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.note("alert not sent: " + err.Error())
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		a.note(fmt.Sprintf("the alert webhook replied %d", resp.StatusCode))
	}
}
