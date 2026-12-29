package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/miteshpant/trickdrill/internal/agents"
	"github.com/miteshpant/trickdrill/internal/detect"
	"github.com/miteshpant/trickdrill/internal/netwatch"
	"github.com/miteshpant/trickdrill/internal/proc"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/traffic"
)

// traffic runs a program with a meter between it and the network.
func (a *app) traffic(args []string) error {
	if len(args) == 0 {
		return errors.New("say what to start, like: trickdrill traffic -- claude")
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("%s is not installed, or not in the PATH", args[0])
	}
	// Read once by the library, from our own settings: not from those of the program.
	through := func(u *url.URL) (*url.URL, error) { return http.ProxyFromEnvironment(&http.Request{URL: u}) }
	m, err := traffic.Start(through, nil)
	if err != nil {
		return err
	}
	defer m.Close()

	c := exec.Command(path, args[1:]...) // Ctrl+C is for the program; it reaches it by itself
	c.Stdin, c.Stdout, c.Stderr, c.Env = os.Stdin, os.Stdout, os.Stderr, metered(os.Environ(), m.URL())
	began := time.Now()
	if err := c.Start(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	around := map[string]string{}
	wg.Go(func() { besides(ctx, c.Process.Pid, around) })
	ran := c.Wait()
	cancel()
	wg.Wait()
	m.Close()
	name := agents.Plain(strings.TrimSuffix(filepath.Base(args[0]), ".exe"), 60)
	for _, f := range agents.All { // its usual name, if we know it
		if f.Is != nil && f.Is([]string{name}) {
			name = f.Name
			break
		}
	}
	if err := a.trafficSays(name, m.Lines(), around, time.Since(began)); err != nil {
		return err
	}
	if ran != nil {
		return fmt.Errorf("%s ended with: %w", args[0], ran)
	}
	return nil
}

// metered is the environment with the meter as the only proxy.
func metered(env []string, meter string) []string {
	var out []string
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY":
		default:
			out = append(out, e)
		}
	}
	const here = "localhost,127.0.0.1,::1"
	return append(out, "HTTPS_PROXY="+meter, "HTTP_PROXY="+meter, "https_proxy="+meter, "http_proxy="+meter, "NO_PROXY="+here, "no_proxy="+here, "NODE_USE_ENV_PROXY=1")
}

// besides notes connections that do not go through the meter, by the program
// or anything it started. What is very short can be missed.
func besides(ctx context.Context, root int, around map[string]string) {
	ours := map[string]bool{}
	for {
		if ps, err := proc.List(); err == nil {
			for grew := true; grew; {
				grew = false
				for _, p := range ps {
					parent, ok := ps[p.PPID]
					if !ours[p.Key()] && (p.PID == root || ok && ours[parent.Key()]) {
						ours[p.Key()], grew = true, true
					}
				}
			}
			var pids []int
			for _, p := range ps {
				if ours[p.Key()] {
					pids = append(pids, p.PID)
				}
			}
			socks, _ := netwatch.Sockets(pids)
			for _, s := range socks {
				to := s.Remote.Addr().Unmap()
				if s.Dir == netwatch.Out && to.IsValid() && !to.IsLoopback() && !to.IsUnspecified() && s.Remote.Port() != 53 && len(around) < 200 {
					around[to.WithZone("").String()+fmt.Sprintf(" port %d", s.Remote.Port())] = agents.Plain(ps[s.PID].Program(), 60)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func size(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d B", n)
	case n < 1000_000:
		return fmt.Sprintf("%.1f KB", float64(n)/1e3)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1e6)
}

// extra says whether an address is more than the model and the work need.
func extra(kind string) bool {
	return kind == traffic.Stats || kind == traffic.Errors || kind == traffic.Unknown
}

func (a *app) trafficSays(name string, lines []traffic.Line, around map[string]string, took time.Duration) error {
	var fs []state.Finding
	now := time.Now().UTC()
	run := agents.Digest(now.String(), name)[:16]
	fmt.Fprintf(a.err, "\nWhat %s sent in %s\n\n", name, took.Round(time.Second))
	if len(lines) == 0 {
		fmt.Fprintln(a.err, "Nothing went through the meter.")
	}
	t := tabwriter.NewWriter(a.err, 0, 0, 2, ' ', 0)
	var sent, more int64
	n := 0
	err := a.store.With(func(st *state.State, _ func() error) error {
		hide := detect.New(a.home, st.Known())
		for i, l := range lines {
			host := agents.Plain(hide.Hide(l.Host), 120)
			company, kind := traffic.Who(l.Host)
			who := kind
			if company != "" {
				who = company + ": " + kind
			}
			if i == 0 {
				fmt.Fprintln(t, "ADDRESS\tWHOSE\tSENT\tRECEIVED\tTIMES")
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%d", host, who, size(l.Sent), size(l.Got), l.Times)
			if l.Failed > 0 {
				fmt.Fprintf(t, " (%d not reached)", l.Failed)
			}
			fmt.Fprintln(t)
			f := state.Finding{Kind: "talked", Destination: host, Path: who + ", sent " + size(l.Sent) + ", received " + size(l.Got)}
			sent += l.Sent
			if extra(kind) {
				f.Kind = "extra"
				more += l.Sent
				n++
			}
			fs = append(fs, f)
		}
		var keys []string
		for k := range around {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i == 0 {
				fmt.Fprintln(t, "\nWent around the meter, so neither name nor amount is known:")
			}
			fmt.Fprintf(t, "%s\tby %s\n", k, around[k])
			fs = append(fs, state.Finding{Kind: "around", Destination: k, Tool: around[k]})
		}
		for _, f := range fs {
			f.ID, f.Time, f.Agent, f.Owner, f.Machine = agents.Digest(run, f.Kind, f.Destination)[:16], now, name, a.ownerNow(st), a.machine
			f.Confidence = "metered"
			record(st, &f)
		}
		return nil
	})
	t.Flush()
	if err != nil {
		return err
	}
	fmt.Fprintf(a.err, "\n%s sent in all. To addresses that are neither its model nor code and packages: %s (%d of them).\n", size(sent), size(more), n)
	fmt.Fprintln(a.err, "The meter sees names and amounts, never the content: this cannot show what was in it, or that nothing private was.")
	return nil
}
