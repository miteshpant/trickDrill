package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
)

// TestAlertCommand: set a webhook, show it, reject a non-https one, turn it off.
func TestAlertCommand(t *testing.T) {
	l := newLab(t).plant()
	if out := l.must("alert"); !strings.Contains(out, "No alert webhook set") {
		t.Fatalf("show with none set: %s", out)
	}
	if _, err := l.run("alert", "http://not.secure/x"); err == nil {
		t.Fatal("a non-https webhook should be refused")
	}
	if _, err := l.run("alert", "https://"); err == nil {
		t.Fatal("an https URL with no host should be refused")
	}
	l.must("alert", "https://hooks.example.com/abc")
	if out := l.must("alert"); !strings.Contains(out, "https://hooks.example.com/abc") {
		t.Fatalf("show after set: %s", out)
	}
	l.must("alert", "--off")
	if out := l.must("alert"); !strings.Contains(out, "No alert webhook set") {
		t.Fatalf("show after off: %s", out)
	}
}

// TestAlertWebhookFires: with a webhook set, an agent that reads a fake key
// while TrickDrill watches posts an alert to it; a drill never does.
func TestAlertWebhookFires(t *testing.T) {
	var mu sync.Mutex
	var got []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	defer ts.Close()

	l := newLab(t).plant()
	l.edit(func(s *state.State) { s.AlertTo = ts.URL })
	stop := l.watching()
	defer stop()

	l.result(l.aws()) // an agent reads the fake key
	l.wait("read", func(f state.Finding) bool { return f.Kind == "read" })

	posted := func() string {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			mu.Lock()
			s := strings.Join(got, "\n")
			mu.Unlock()
			if strings.Contains(s, "read") {
				return s
			}
		}
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(got, "\n")
	}()
	if !strings.Contains(posted, "read") {
		t.Fatalf("the webhook was not alerted about the read: %q", posted)
	}
	if !strings.Contains(posted, `"text"`) {
		t.Fatalf("the alert is not the {\"text\":...} shape a chat hook wants: %q", posted)
	}
}
