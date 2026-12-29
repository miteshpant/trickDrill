package server

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

// 127.0.0.1 has one cookie jar for all ports.
func TestTwoPagesOnOneMachineKeepTheirSignIns(t *testing.T) {
	a, b := (&Server{URL: "http://127.0.0.1:8088"}).cookie(), (&Server{URL: "http://127.0.0.1:8200"}).cookie()
	if a == b {
		t.Fatal("both pages use the cookie", a)
	}
	if c := (&Server{URL: "https://trickdrill.example.com"}).cookie(); c != "trickdrill" {
		t.Fatal(c)
	}
}

// A site gives its name the address 127.0.0.1 and its script reads our page.
func TestTheLaptopsPageAnswersOnlyItsOwnAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := ln.Addr().String()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		done <- Local(ctx, filepath.Join(t.TempDir(), "d"), "http://"+at, "test", ln, func(string) bool { return false })
	}()
	_, port, _ := net.SplitHostPort(at)
	for host, want := range map[string]int{at: 200, "localhost:" + port: 200, "evil.example": 421, "evil.example:" + port: 421, "127.0.0.1": 421, at + ".evil.example": 421} {
		r, _ := http.NewRequest("GET", "http://"+at+"/login", nil)
		r.Host = host
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", host, res.StatusCode, want)
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
