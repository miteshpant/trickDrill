package server

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/miteshpant/trickdrill/internal/report"
)

// A key that shows no names must not answer the question whose findings these are.
func TestAKeyWithoutNamesTellsNone(t *testing.T) {
	r := newRig(t)
	boss := r.signIn()
	r.tell(r.join("alice@example.com"), fnd("read", "s", "fake AWS key", "", r.now))
	_, b := r.do(boss, "/keys", url.Values{"name": {"k"}, "days": {"2"}, "names": {"no"}})
	key := regexp.MustCompile(`tdr_[a-z0-9]+`).FindString(b)
	get := func(q string) (int, string) {
		req, _ := http.NewRequest("GET", r.web.URL+"/api/v1/findings?"+q, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		x, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(x)
	}
	c1, one := get("owner=alice%40example.com")
	c2, two := get("owner=carol%40example.com")
	if c1 != http.StatusForbidden || c2 != http.StatusForbidden || one != two {
		t.Fatal(c1, one, c2, two)
	}
	code, all := get("")
	label := regexp.MustCompile(`Person [0-9a-f]{10}`).FindString(all)
	if code != 200 || label == "" || strings.Contains(all, "alice") {
		t.Fatal(code, all)
	}
	// The label comes from its own secret, not from the key that signs.
	i := report.Report{Items: []report.Item{{Owner: "alice@example.com"}}}
	if i.Masked(r.st.key.Seed()).Items[0].Owner == label || r.st.m.Mask == "" {
		t.Error("made with the signing key")
	}
	r.restart()
	if _, again := get(""); !strings.Contains(again, label) {
		t.Error("another label after a restart")
	}
}
