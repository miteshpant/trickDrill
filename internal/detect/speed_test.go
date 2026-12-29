package detect

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/miteshpant/trickdrill/internal/decoy"
)

func some(n int, r *rand.Rand) string {
	const set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = set[r.Intn(len(set))]
	}
	return string(b)
}

// The quick look must never say no where the slow one says yes.
func TestQuickLookMissesNothing(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var ds []decoy.Decoy
	for range 20 {
		ds = append(ds, decoy.Decoy{Name: "k", Path: "/h/k", Values: []string{some(12+r.Intn(60), r)}})
	}
	m := New("/h", ds)
	for range 3000 {
		f := forms(ds[r.Intn(20)].Values[0])
		v := f[r.Intn(len(f))]
		if r.Intn(2) == 0 { // over several lines
			i := r.Intn(len(v))
			v = v[:i] + " \n\t" + v[i:]
		}
		if hs := m.Result(some(r.Intn(30), r) + "\n" + v + "=" + some(r.Intn(30), r)); len(hs) != 1 {
			t.Fatal(len(hs), "for a key of", len(v))
		}
	}
}

func BenchmarkOrdinaryText(b *testing.B) {
	r := rand.New(rand.NewSource(1))
	var ds []decoy.Decoy
	for range 24 {
		ds = append(ds, decoy.Decoy{Name: "k", Path: "/h/k", Values: []string{some(40, r)}})
	}
	m := New("/h", ds)
	line := strings.Repeat("func main() { fmt.Println(\"hello\", 42) } // an ordinary line of code\n", 200)
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		m.Result(line)
	}
}
