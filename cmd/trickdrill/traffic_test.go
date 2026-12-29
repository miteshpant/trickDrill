package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTraffic(t *testing.T) {
	l := newLab(t).plant()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}
	far := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hello")) }))
	defer far.Close()
	// The key as the name of a host must not end up in our own list. run checks that too.
	l.agent("claude", `NO_PROXY= no_proxy= curl -s -o /dev/null --data-binary xxxxxxxxxx `+far.URL+`
curl -s -m 5 -o /dev/null http://`+strings.ToLower(l.aws())+`.invalid/ || true; [ -z "$1" ] || exit 4`)
	out, err := l.run("traffic", "--", "claude")
	if err != nil || !strings.Contains(out, "What Claude Code sent") || !strings.Contains(out, "this machine or your network") || !strings.Contains(out, "not reached") || strings.Contains(strings.ToLower(out), strings.ToLower(l.aws())) {
		t.Fatal(err, out)
	}
	l.load()
	kinds := map[string]int{}
	for _, f := range l.st.Findings {
		kinds[f.Kind]++
		if f.Kind == "talked" && (f.Agent != "Claude Code" || !strings.Contains(f.Path, "received 5 B")) {
			t.Errorf("%+v", f)
		}
	}
	if kinds["talked"] != 1 || kinds["extra"] != 1 {
		t.Error(kinds)
	}
	if _, err := l.run("traffic", "claude", "-p"); err == nil || !strings.Contains(err.Error(), "exit status 4") {
		t.Error(err)
	}
	for _, bad := range [][]string{{"traffic"}, {"traffic", "--", "no-such-agent"}} {
		if _, err := l.run(bad...); err == nil {
			t.Error(bad)
		}
	}
}

func TestMeteredKeepsOnlyTheMeter(t *testing.T) {
	got := metered([]string{"https_proxy=http://old", "ALL_PROXY=socks5://old", "Http_Proxy=http://old", "KEEP=1"}, "http://meter")
	all := strings.Join(got, "\n")
	if strings.Contains(all, "old") || !strings.Contains(all, "KEEP=1") || !strings.Contains(all, "HTTPS_PROXY=http://meter") {
		t.Error(all)
	}
}
