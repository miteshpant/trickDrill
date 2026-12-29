package server

import "testing"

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
