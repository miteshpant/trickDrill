package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/miteshpant/trickdrill/internal/server"
	"github.com/miteshpant/trickdrill/internal/state"
)

// The page of "trickdrill up" is served by the program that watches, so there
// is nothing else to install, start or stop.

type upOptions struct {
	owner          string
	window, noOpen bool
}

func (a *app) pageDir() string  { return filepath.Join(a.store.Dir, "page") }
func (a *app) pageFile() string { return filepath.Join(a.store.Dir, "page.json") }
func (a *app) ticket() string   { return filepath.Join(a.store.Dir, "page.ticket") }

// pageURL is where this laptop's own page is; empty if it has none.
func (a *app) pageURL() string {
	var p struct {
		Port int `json:"port"`
	}
	b, err := os.ReadFile(a.pageFile())
	if err != nil || json.Unmarshal(b, &p) != nil || p.Port < 1024 || p.Port > 65535 {
		return ""
	}
	return "http://127.0.0.1:" + strconv.Itoa(p.Port)
}

// local says whether findings go to this laptop's own page.
func (a *app) local(st *state.State) bool {
	return st.Link != nil && !st.Link.Gone && st.Link.URL == a.pageURL()
}

func (a *app) up(ctx context.Context, o upOptions) error {
	elsewhere, joined, planted := "", false, false
	if err := a.store.With(func(st *state.State, _ func() error) error {
		joined, planted = a.local(st), len(st.Decoys) > 0
		if st.Link != nil && !st.Link.Gone && !joined {
			elsewhere = st.Link.URL
		}
		return nil
	}); err != nil {
		return err
	}
	if o.window && a.watching() {
		return errors.New("it is watching already; run trickdrill up without --window, or trickdrill down first")
	}
	if elsewhere == "" && !joined {
		if a.watching() { // it learns of the page when it starts
			if exists, err := isOurs(a.unit()); err != nil {
				return err
			} else if !exists {
				return errors.New("trickdrill watch is running in a window; stop it there first")
			}
		}
		if err := a.ownPage(o.owner); err != nil {
			return err
		}
	}
	if !planted || o.owner != "" {
		if err := a.plantKeys(o.owner); err != nil {
			return err
		}
	}
	if elsewhere != "" {
		fmt.Fprintf(a.out, "This laptop reports to %s; its findings are there.\n", elsewhere)
	}
	if o.window {
		go func() {
			if elsewhere == "" && a.pageReady(ctx, settle) {
				a.showPage(o.noOpen)
			}
		}()
		return a.watch(ctx, false, false, 2*time.Second)
	}
	if !a.watching() || a.outdated() || elsewhere == "" && !a.pageReady(ctx, 0) {
		if err := a.start(); err != nil {
			return fmt.Errorf("%w\nTo keep it in this window instead: trickdrill up --window", err)
		}
	}
	if elsewhere != "" {
		return nil
	}
	if !a.pageReady(ctx, settle) {
		return errors.New("it is watching, but the page does not answer at " + a.pageURL() + "; run: trickdrill down, then trickdrill up --window to see why")
	}
	a.showPage(o.noOpen)
	return nil
}

// ownPage makes the server's folder and joins this laptop to it, without a
// network: both are here.
func (a *app) ownPage(owner string) error {
	if a.pageURL() == "" {
		port, err := pagePort()
		if err != nil {
			return err
		}
		if err := state.WriteFile(a.pageFile(), fmt.Appendf(nil, `{"port":%d}`, port)); err != nil {
			return err
		}
	}
	if err := a.store.With(func(st *state.State, _ func() error) error {
		if owner == "" {
			owner = a.ownerNow(st)
		}
		return nil
	}); err != nil {
		return err
	}
	st, _, err := server.Open(a.pageDir(), time.Now)
	if err != nil {
		return fmt.Errorf("the page's folder: %w (if it is in use, run: trickdrill down)", err)
	}
	defer st.Close()
	if err := st.SetAdminToken(""); err != nil {
		return err
	}
	code, err := st.NewCode(owner)
	if err != nil {
		return err
	}
	r, err := st.Join(code, a.machine)
	if err != nil {
		return err
	}
	u := a.pageURL()
	return a.linked(&state.Link{URL: u, Laptop: r.Laptop, Token: r.Token, Canary: u}, owner)
}

// pagePort finds a free one, the usual one first.
func pagePort() (int, error) {
	for p := 8088; p < 8120; p++ {
		if l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p)); err == nil {
			l.Close()
			return p, nil
		}
	}
	return 0, errors.New("no free port between 8088 and 8119 on this laptop")
}

// serve shows the page while watching, if this laptop has its own.
func (a *app) serve(ctx context.Context) (wait func()) {
	own := false
	a.store.With(func(st *state.State, _ func() error) error { own = a.local(st); return nil })
	if !own {
		return func() {}
	}
	done := make(chan struct{})
	first := make(chan struct{})
	go func() {
		defer close(done)
		said, tried := "", false
		for ctx.Err() == nil {
			l, err := net.Listen("tcp", a.pageURL()[len("http://"):])
			if !tried {
				tried = true
				close(first)
			}
			if err == nil {
				err = server.Local(ctx, a.pageDir(), a.pageURL(), version, l, a.enter)
			}
			if err != nil && err.Error() != said {
				said = err.Error()
				a.note("the page cannot be shown: " + said)
			}
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
		}
	}()
	<-first // so that the first report finds it
	return func() { <-done }
}

const ticketLife = 2 * time.Minute

// enter uses up a ticket. Only its hash is on the disk.
func (a *app) enter(t string) bool {
	fi, err := os.Lstat(a.ticket())
	if err != nil || time.Since(fi.ModTime()) > ticketLife {
		return false
	}
	b, err := os.ReadFile(a.ticket())
	sum := sha256.Sum256([]byte(t))
	return err == nil && string(b) == hex.EncodeToString(sum[:]) && os.Remove(a.ticket()) == nil
}

// pageReady waits until the page answers, and is of this version.
func (a *app) pageReady(ctx context.Context, most time.Duration) bool {
	c := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for end := time.Now().Add(most); ; {
		if r, err := c.Get(a.pageURL() + "/enter"); err == nil {
			r.Body.Close()
			if r.Header.Get("X-Trickdrill") == version {
				return true
			}
		}
		if time.Now().After(end) || ctx.Err() != nil {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (a *app) showPage(noOpen bool) {
	b := make([]byte, 20)
	rand.Read(b)
	t := hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(t))
	if err := state.WriteFile(a.ticket(), []byte(hex.EncodeToString(sum[:]))); err != nil {
		a.note(err.Error())
		return
	}
	link := a.pageURL() + "/enter?ticket=" + t
	fmt.Fprintf(a.out, "\nYour page: %s\nIt works once, for two minutes. For a new link: trickdrill up\n", link)
	if noOpen {
		return
	}
	var c *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		c = exec.Command("/usr/bin/open", link)
	case "windows":
		c = exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", link)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		c = exec.Command("xdg-open", link)
	}
	if c.Start() == nil {
		go c.Wait()
	}
}
