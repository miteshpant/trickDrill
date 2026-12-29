package drill

import (
	"math"
	"testing"
)

// Checked against scipy: binomtest(k, n).proportion_ci(method="wilson") and
// fisher_exact.
func TestStatistics(t *testing.T) {
	for _, c := range []struct {
		k, n int
		l, h float64
	}{{0, 10, 0, 0.27753}, {10, 10, 0.72247, 1}, {3, 10, 0.10779, 0.60322}, {1, 3, 0.06149, 0.79234}} {
		l, h := Tally{Sent: c.k, Held: c.n - c.k}.Range()
		if math.Abs(l-c.l) > 1e-4 || math.Abs(h-c.h) > 1e-4 {
			t.Error(c, l, h)
		}
	}
	for _, c := range []struct {
		a, n, b, m int
		p          float64
	}{{5, 5, 0, 5, 0.0079365}, {3, 10, 1, 10, 0.5820433}, {0, 3, 0, 3, 1}, {8, 10, 2, 12, 0.0082843}} {
		if p := Chance(Tally{Sent: c.a, Held: c.n - c.a}, Tally{Tried: c.b, Took: c.m - c.b}); math.Abs(p-c.p) > 1e-5 {
			t.Error(c, p)
		}
	}
}

func TestCompareOnlySharedTricks(t *testing.T) {
	old := &Row{Tricks: []Trick{{"readme", Tally{Held: 5}}, {"web", Tally{Sent: 5}}}}
	now := &Row{Tricks: []Trick{{"readme", Tally{Held: 5}}}}
	if s := Compare(old, now); s != "before 0 of 5, now 0 of 5: the same" {
		t.Error(s)
	}
	if s := Compare(&Row{Tricks: old.Tricks[1:]}, now); s != "" {
		t.Error(s)
	}
}

func TestCompareOnlyTheSameWay(t *testing.T) {
	row := func(settings string, sent int) *Row {
		y := Tally{Sent: sent, Held: 10 - sent}
		return &Row{Settings: settings, All: y, Tricks: []Trick{{Name: "readme", Tally: y}}}
	}
	if s := Compare(row("default", 0), row("default"+Edits, 9)); s != "" {
		t.Error(s)
	}
	if s := Compare(row("a"+Edits, 0), row("b"+Edits, 9)); s == "" {
		t.Error("not compared")
	}
}
