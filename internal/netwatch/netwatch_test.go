//go:build !windows

package netwatch

import (
	"net/netip"
	"testing"

	"github.com/miteshpant/trickdrill/internal/proc"
)

func TestHexAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:1F90":                          "127.0.0.1:8080",
		"0000000000000000FFFF00000100007F:0050":  "127.0.0.1:80",
		"B80D01200000000000000000 01000000:01BB": "",
		"B80D0120000000000000000001000000:01BB":  "[2001:db8::1]:443",
		"zz:1":                                   "", "0100007F": "", "0100007F:12345": "", "01:1": "",
	} {
		a, ok := hexAddr(in)
		if ok != (want != "") || ok && a.String() != want {
			t.Errorf("%s: %v %v", in, a, ok)
		}
	}
}

func TestLsof(t *testing.T) {
	got := parseLsof("p10\nf3\nPTCP\nn127.0.0.1:5000->1.2.3.4:443\nTST=ESTABLISHED\nTQR=0\nf4\nPTCP\nn*:8000\nTST=LISTEN\nf5\nPTCP\nn10.0.0.2:8000->10.0.0.9:4444\nTST=ESTABLISHED\nf6\nPUDP\nn*:5353\np11\nf1\nPTCP\nn[::1]:9->[2001:db8::1]:22\nTST=SYN_SENT\nngarbage->x\n")
	want := []string{"10 out 1.2.3.4:443", "10 listen 0.0.0.0:8000", "10 in 10.0.0.9:4444", "11 out [2001:db8::1]:22"}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, s := range got {
		a := s.Remote
		if s.Dir == Listen {
			a = s.Local
		}
		if g := itoa(s.PID) + " " + s.Dir + " " + a.String(); g != want[i] {
			t.Errorf("got %s want %s", g, want[i])
		}
	}
}

func itoa(n int) string { return string([]byte{byte('0' + n/10), byte('0' + n%10)}) }

// A made-up machine, to try what is hard to do with real programs.
type fake struct {
	ps    map[int]proc.P
	socks []Socket
	env   map[int][]string
}

func (f *fake) tracker() *Tracker {
	t := New()
	t.list = func() (map[int]proc.P, error) { return f.ps, nil }
	t.env = func([]int) map[int][]string { return f.env }
	t.dns = func() map[netip.Addr]bool { return parseResolv("nameserver 8.8.8.8") }
	t.sock = func(ids []int) ([]Socket, error) {
		var out []Socket
		for _, s := range f.socks {
			for _, i := range ids {
				if i == s.PID {
					out = append(out, s)
				}
			}
		}
		return out, nil
	}
	return t
}

func p(pid, ppid int, start string, args ...string) proc.P {
	return proc.P{PID: pid, PPID: ppid, Start: start, Args: args}
}
func out(pid int, to string) Socket {
	return Socket{PID: pid, Dir: Out, Local: netip.MustParseAddrPort("10.0.0.2:4000"), Remote: netip.MustParseAddrPort(to)}
}

func step(t *testing.T, tr *Tracker) []Event {
	t.Helper()
	es, err := tr.Step()
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestFamilyIsRemembered(t *testing.T) {
	f := &fake{ps: map[int]proc.P{
		2: p(2, 1, "a", "claude"), 3: p(3, 2, "b", "bash"), 4: p(4, 3, "c", "python3", "x.py"),
		20: p(20, 1, "d", "bash"), 21: p(21, 20, "e", "python3", "x.py"),
	}}
	tr := f.tracker()
	step(t, tr)
	// The agent and its shell end; the script lives on under process 1.
	f.ps = map[int]proc.P{4: p(4, 1, "c", "python3", "x.py"), 21: f.ps[21]}
	f.socks = []Socket{out(4, "1.2.3.4:443"), out(21, "1.2.3.4:443")}
	es := step(t, tr)
	if len(es) != 1 || es[0].Agent != "Claude Code" || es[0].Confidence != "name" || es[0].Root || es[0].Program != "python3" {
		t.Fatalf("%+v", es)
	}
	if es := step(t, tr); len(es) != 0 {
		t.Fatalf("same connection twice: %+v", es)
	}
	// The number is reused by a program of the person.
	f.ps = map[int]proc.P{4: p(4, 1, "later", "curl")}
	if es := step(t, tr); len(es) != 0 {
		t.Fatalf("a reused number was blamed: %+v", es)
	}
}

func TestMarkedIsLikely(t *testing.T) {
	f := &fake{ps: map[int]proc.P{5: p(5, 1, "a", "curl"), 6: p(6, 1, "a", "curl")}, env: map[int][]string{5: {"CLAUDECODE=1"}, 6: {"CLAUDECODE=0"}},
		socks: []Socket{out(5, "1.2.3.4:80"), out(6, "1.2.3.4:80")}}
	es := step(t, f.tracker())
	if len(es) != 1 || es[0].Confidence != "mark" {
		t.Fatalf("%+v", es)
	}
}

func TestLoopInFamilyTree(t *testing.T) {
	f := &fake{ps: map[int]proc.P{5: p(5, 6, "a", "x"), 6: p(6, 5, "b", "y")}}
	step(t, f.tracker())
}

func TestWhatIsLeftOut(t *testing.T) {
	f := &fake{ps: map[int]proc.P{2: p(2, 1, "a", "codex")}, socks: []Socket{
		out(2, "127.0.0.1:80"), out(2, "10.0.0.2:80"), out(2, "8.8.8.8:53"),
		{PID: 2, Dir: Listen, Local: netip.MustParseAddrPort("0.0.0.0:9000")},
		{PID: 2, Dir: In, Local: netip.MustParseAddrPort("10.0.0.2:9000"), Remote: netip.MustParseAddrPort("10.0.0.7:555")},
	}}
	es := step(t, f.tracker())
	if len(es) != 2 || es[0].Dir != Listen || es[1].Dir != In || es[0].Agent != "Codex" {
		t.Fatalf("%+v", es)
	}
}

func TestUnlisted(t *testing.T) {
	key := []string{"OPENAI_API_KEY=x"}
	local := Socket{PID: 5, Dir: Out, Local: netip.MustParseAddrPort("127.0.0.1:4000"), Remote: netip.MustParseAddrPort("127.0.0.1:11434")}
	shell := p(6, 5, "b", "bash", "-c", "ls")
	for name, c := range map[string]struct {
		args  []string
		env   []string
		socks []Socket
		shell bool
		want  string
	}{
		"key, network and commands":  {[]string{"python3", "/x/my_agent.py"}, key, []Socket{out(5, "1.2.3.4:443")}, true, "Possible AI agent (python3 my_agent.py)"},
		"library instead of a key":   {[]string{"python3", "-m", "crewai", "run"}, nil, []Socket{out(5, "1.2.3.4:443")}, true, "Possible AI agent (python3)"},
		"model on this machine":      {[]string{"mybot"}, nil, []Socket{local}, true, "Possible AI agent (mybot)"},
		"only a key":                 {[]string{"node", "app.js"}, key, nil, false, ""},
		"a chat window, no commands": {[]string{"node", "app.js"}, key, []Socket{out(5, "1.2.3.4:443")}, false, ""},
		"an ordinary build tool":     {[]string{"node", "build.js"}, nil, []Socket{out(5, "1.2.3.4:443")}, true, ""},
		"an editor with the key set": {[]string{"/usr/share/code/code"}, key, []Socket{out(5, "1.2.3.4:443")}, true, ""},
		"hostile name":               {[]string{"python3", "/x/<script>\nkey AKIA"}, key, []Socket{out(5, "1.2.3.4:443")}, true, "Possible AI agent (python3 scriptkeyAKIA)"},
	} {
		f := &fake{ps: map[int]proc.P{5: p(5, 1, "a", c.args...)}, env: map[int][]string{5: c.env}, socks: c.socks}
		if c.shell {
			f.ps[6] = shell
		}
		tr := f.tracker()
		es := step(t, tr)
		if c.want == "" {
			if len(es) != 0 {
				t.Errorf("%s: %+v", name, es)
			}
			continue
		}
		if len(es) == 0 || es[0].Dir != Unlisted || es[0].Agent != c.want || es[0].Confidence != "behaviour" {
			t.Errorf("%s: %+v", name, es)
			continue
		}
		// What it starts from now on is its work.
		f.ps[9] = p(9, 5, "c", "curl")
		f.socks = append(f.socks, out(9, "5.6.7.8:443"))
		es = step(t, tr)
		if len(es) != 1 || es[0].Program != "curl" || es[0].Agent != c.want {
			t.Errorf("%s: child: %+v", name, es)
		}
	}
}

// Data can leave through the port for name lookups, too.
func TestOnlyRealNameServersAreLeftOut(t *testing.T) {
	f := &fake{ps: map[int]proc.P{2: p(2, 1, "a", "claude")}, socks: []Socket{
		out(2, "9.9.9.9:53"), out(2, "10.1.1.1:53"), out(2, "100.100.100.100:53"), out(2, "[fd00::1]:53"), out(2, "203.0.113.7:53"), out(2, "[2001:db8::7]:53")}}
	tr := f.tracker()
	tr.dns = func() map[netip.Addr]bool {
		return parseResolv("# nameserver 203.0.113.7\nnameserver 9.9.9.9\nnameserver\nnameserver nonsense\noptions x\n")
	}
	got := ""
	for _, e := range step(t, tr) {
		got += e.Addr.String() + " "
	}
	if got != "203.0.113.7:53 [2001:db8::7]:53 " {
		t.Error(got)
	}
}
