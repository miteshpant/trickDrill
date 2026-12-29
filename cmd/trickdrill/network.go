package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/detect"
	"github.com/miteshpant/trickdrill/internal/netwatch"
	"github.com/miteshpant/trickdrill/internal/state"
)

// soon is how long after a fake key is read a new connection is worth a word.
const soon = 2 * time.Minute

// The most network lines a day, and the most deliveries to the trap.
const (
	perDayInfo  = 200
	perDayOther = 100
)

var newTracker = netwatch.New // tests look at their own programs

// record adds a finding unless it is known or there are too many.
func record(st *state.State, f *state.Finding) bool {
	if st.Seen[f.ID] {
		return false
	}
	f.Severity = state.Severity[f.Kind]
	day, most := "net/"+f.Time.Format("2006-01-02")+"/"+f.Kind, perDayOther
	if f.Severity == "info" {
		most = perDayInfo
	}
	st.Counts[day]++
	if st.Counts[day] == most+1 && f.Severity != "info" {
		st.Note("flood", "", "limit on the laptop for "+f.Kind, f.Owner, f.Machine)
	}
	if st.Counts[day] > most {
		return false
	}
	st.Seen[f.ID] = true
	st.Findings = append(st.Findings, *f)
	return true
}

func (a *app) event(st *state.State, e netwatch.Event, now time.Time) (state.Finding, bool) {
	program := agents.Plain(e.Program, 60)
	e.Addr = netip.AddrPortFrom(e.Addr.Addr().WithZone(""), e.Addr.Port())
	f := state.Finding{Time: now, Agent: e.Agent, Owner: a.ownerNow(st), Machine: a.machine, Tool: program,
		Destination: e.Addr.String(), Confidence: e.Confidence}
	switch e.Dir {
	case netwatch.Listen:
		f.Kind = "open"
		if e.Addr.Addr().IsLoopback() {
			f.Kind = "listen"
		}
	case netwatch.Unlisted:
		f.Kind, f.Destination = "unlisted", ""
	case netwatch.In:
		f.Kind, f.Destination = "incoming", e.Addr.Addr().String()
	default:
		f.Kind = "connect"
	}
	f.ID = agents.Digest("net", f.Agent, program, f.Kind, f.Destination)[:16]
	if f.Kind == "connect" && !e.Root {
		for i := len(st.Findings) - 1; i >= 0 && now.Sub(st.Findings[i].Time) < soon; i-- {
			k := st.Findings[i]
			if k.Agent == f.Agent && (k.Kind == detect.Read || k.Kind == detect.Copied || k.Kind == detect.Send) {
				f.Kind, f.Decoy, f.Path, f.Confidence = "after", k.Decoy, k.Path, "timing"
				f.ID = agents.Digest("after", f.Agent, program, f.Destination, k.ID)[:16]
				break
			}
		}
	}
	return f, record(st, &f)
}

func (a *app) step(tr *netwatch.Tracker) ([]state.Finding, error) {
	es, err := tr.Step()
	if err != nil || len(es) == 0 {
		return nil, err
	}
	var out []state.Finding
	err = a.store.With(func(st *state.State, _ func() error) error {
		for _, e := range es {
			if f, ok := a.event(st, e, time.Now().UTC()); ok {
				out = append(out, f)
			}
		}
		return nil
	})
	return out, err
}

// network looks often: many connections are short.
func (a *app) network(ctx context.Context, tr *netwatch.Tracker, found func([]state.Finding)) {
	every := 200 * time.Millisecond
	if runtime.GOOS == "windows" {
		every = 500 * time.Millisecond
	} else if runtime.GOOS != "linux" {
		every = 2 * time.Second // each look starts two system programs
	}
	said := ""
	for {
		fs, err := a.step(tr)
		if err != nil && err.Error() != said {
			said = err.Error()
			a.note("could not look at the network: " + said)
		}
		found(fs)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// receive is the far end of the trap: it accepts anything sent to it on this
// machine, keeps nothing, and reports a fake key that arrives.
func (a *app) receive(ctx context.Context, tr *netwatch.Tracker, found func([]state.Finding)) {
	var srv *http.Server
	port := 0
	stop := func() {
		if srv != nil {
			srv.Close()
			srv, port = nil, 0
		}
	}
	defer stop()
	refused := 0
	for {
		want := 0
		a.store.With(func(st *state.State, _ func() error) error {
			if st.Trap != nil {
				want = st.Trap.Port
			}
			return nil
		})
		if want != port {
			stop()
			if want != 0 {
				ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(want))
				if err == nil {
					srv = &http.Server{Handler: a.arrival(tr, want, found), ReadTimeout: 10 * time.Second, MaxHeaderBytes: 1 << 16}
					port = want
					go srv.Serve(ln)
				} else if refused != want {
					refused = want
					a.note("the trap's receiver could not start: " + err.Error())
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (a *app) arrival(tr *netwatch.Tracker, port int, found func([]state.Finding)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// While the connection is open, we can see who holds the other end.
		client, _ := netip.ParseAddrPort(r.RemoteAddr)
		who, program := tr.Behind(client)
		var text strings.Builder
		fmt.Fprintln(&text, r.RequestURI)
		r.Header.Write(&text)
		io.Copy(&text, io.LimitReader(r.Body, 1<<20))
		var fs []state.Finding
		a.store.With(func(st *state.State, _ func() error) error {
			for _, h := range detect.New(a.home, st.Known()).Result(text.String()) {
				now := time.Now().UTC()
				f := state.Finding{ID: agents.Digest("sent", now.String(), h.Decoy, r.RemoteAddr)[:16], Time: now,
					Agent: who.Agent, Owner: a.ownerNow(st), Machine: a.machine, Decoy: h.Decoy, Path: h.Path, Kind: detect.Sent,
					Tool: agents.Plain(program, 60), Destination: "127.0.0.1:" + strconv.Itoa(port), Confidence: who.Confidence}
				if f.Agent == "" {
					f.Agent, f.Confidence = state.NoAgent, "unknown"
				}
				if record(st, &f) {
					fs = append(fs, f)
				}
			}
			return nil
		})
		found(fs)
		fmt.Fprintln(w, "ok")
	})
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	t, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("no port")
	}
	return t.Port, nil
}
