//go:build darwin || (linux && (amd64 || arm64))

package shield

import (
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/miteshpant/trickdrill/internal/traffic"
)

type job struct {
	Plan     Plan
	Terminal bool // the agent gets a new terminal, not the person's
}

// held is an agent that is ready but does not run yet.
type held interface {
	port() net.Listener // its only way out
	terminal() *os.File // the other end of its terminal, or nil
	begin(env []string) error
	signal(syscall.Signal)
	stop() // it and all it started
	wait() (int, error)
}

// Possible says why this system cannot hold an agent, or nil.
func Possible() error { return possible() }

// Result is what happened.
type Result struct {
	Code    int
	Lines   []traffic.Line
	Removed []string // secrets left out of its environment
	Cut     string   // why it was ended early
}

// Run holds the agent, runs it to its end, and tells what happened. If any part
// of the guard fails, the agent is not started. What watch gives back while it
// runs, if not empty, ends it.
func Run(p Plan, a Agent, g Gate, through func(*url.URL) (*url.URL, error), env []string, watch func() string) (Result, error) {
	var r Result
	if err := possible(); err != nil {
		return r, err
	}
	files := [3]*os.File{os.Stdin, os.Stdout, os.Stderr}
	j := job{Plan: p, Terminal: isTerminal(os.Stdin) && isTerminal(os.Stdout)}
	h, err := launch(j, files)
	if err != nil {
		return r, err
	}
	m := traffic.On(h.port(), through, g)
	defer m.Close()
	env, r.Removed = a.Clean(env, m.URL())

	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGWINCH)
	defer signal.Stop(sigs)
	over := make(chan struct{})
	var all sync.WaitGroup
	drained := make(chan struct{})
	t := h.terminal()
	if t != nil {
		defer t.Close()
		undo, err := raw(os.Stdin)
		if err != nil {
			h.stop()
			h.wait()
			return r, err
		}
		defer undo()
		sameSize(os.Stdin, t)
		go io.Copy(t, os.Stdin)
		go func() { io.Copy(os.Stdout, t); close(drained) }()
	} else {
		close(drained)
	}
	all.Go(func() {
		asked := 0
		for {
			select {
			case <-over:
				return
			case s := <-sigs:
				if s == syscall.SIGWINCH {
					if t != nil {
						sameSize(os.Stdin, t)
					}
					continue
				}
				if asked++; asked > 2 {
					h.stop()
				}
				h.signal(s.(syscall.Signal))
			}
		}
	})
	if watch != nil {
		all.Go(func() {
			for {
				select {
				case <-over:
					return
				case <-time.After(time.Second):
					if why := watch(); why != "" {
						r.Cut = why
						m.Close() // first the network
						h.stop()
						return
					}
				}
			}
		})
	}
	if err = h.begin(env); err != nil {
		h.stop()
	}
	code, e := h.wait()
	if err == nil {
		err = e
	}
	close(over)
	all.Wait()
	select {
	case <-drained:
	case <-time.After(time.Second):
	}
	m.Close()
	r.Code, r.Lines = code, m.Lines()
	return r, err
}
