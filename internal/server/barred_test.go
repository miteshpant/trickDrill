package server

import (
	"net/url"
	"regexp"
	"testing"
)

// Someone was shut out by hand, for example after an incident. The company's
// directory still has them as active and says so again and again.
func TestTheDirectoryLetsNobodyBackIn(t *testing.T) {
	r := newRig(t)
	boss := r.signIn()
	_, b := r.do(boss, "/people/directory", url.Values{})
	token := regexp.MustCompile(`tds_[a-z0-9]+`).FindString(b)
	block := func(who, on string) { r.do(boss, "/people/block", url.Values{"name": {who}, "on": {on}}) }
	blocked := func(who string, want bool, when string) {
		t.Helper()
		if r.st.person(who).Blocked != want {
			t.Errorf("%s: shut out is %v", when, !want)
		}
	}

	block("bob@example.com", "1") // before the directory knew them
	_, m := r.scim(token, "POST", "/Users", `{"userName":"Bob@example.com","active":true}`)
	blocked("bob@example.com", true, "after the directory added them")
	if m["active"] != false {
		t.Error("the directory is told that they can sign in")
	}
	id := m["id"].(string)
	r.scim(token, "PUT", "/Users/"+id, `{"userName":"bob@example.com","active":true}`)
	blocked("bob@example.com", true, "after PUT")
	r.scim(token, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":"True"}]}`)
	blocked("bob@example.com", true, "after PATCH")
	r.scim(token, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"userName","value":"robert@example.com"}]}`)
	blocked("robert@example.com", true, "under a new name")
	r.scim(token, "DELETE", "/Users/"+id, "")
	_, m = r.scim(token, "POST", "/Users", `{"userName":"robert@example.com","active":true}`)
	blocked("robert@example.com", true, "removed and added again")
	r.restart()
	blocked("robert@example.com", true, "after a restart")

	boss = r.signIn()
	block("robert@example.com", "0")
	blocked("robert@example.com", false, "after a person let them in")
	id = m["id"].(string)
	r.scim(token, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`)
	blocked("robert@example.com", true, "the directory can still shut out")
	r.scim(token, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`)
	blocked("robert@example.com", false, "and undo its own")
}
