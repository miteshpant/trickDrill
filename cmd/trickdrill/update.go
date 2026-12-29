package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
)

// build tells this program from any other, also when both have the same
// version, as all do that were built from the code.
func build() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return version + " (build " + hex.EncodeToString(h.Sum(nil))[:8] + ")"
}

func (a *app) buildFile() string { return filepath.Join(a.store.Dir, "watch.build") }

// running is the build that is watching now.
func (a *app) running() string {
	b, err := os.ReadFile(a.buildFile())
	if s := strings.TrimSpace(string(b)); err == nil && s != "" && len(s) < 200 {
		return printable(s)
	}
	return "an older version"
}

// outdated says whether what runs is another program than this one.
func (a *app) outdated() bool {
	b := build()
	return b != "" && a.running() != b
}

func (a *app) sayBuild() {
	if err := state.WriteFile(a.buildFile(), []byte(build())); err != nil {
		a.note(err.Error())
	}
}

// update makes the background program and its page run the program that is
// installed now. It fetches nothing.
func (a *app) update(ctx context.Context) error {
	exists, err := isOurs(a.unit())
	if err != nil {
		return err
	}
	switch {
	case !exists && a.watching():
		return errors.New("trickdrill is running in a window; stop it there with Ctrl+C and start it again")
	case !exists:
		return errors.New("it is not running in the background; start it with: trickdrill up")
	case a.watching() && !a.outdated():
		fmt.Fprintf(a.out, "Nothing to do: %s is running, the same as installed.\nThis command fetches nothing; install the new version first, then run it again.\n", a.running())
		return nil
	}
	was := a.running()
	if err := a.start(); err != nil {
		return err
	}
	for end := time.Now().Add(settle); a.outdated(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			return errors.New("it was started again, but still runs " + a.running())
		}
	}
	fmt.Fprintf(a.out, "Updated from %s to %s. Findings and fake keys are kept.\n", was, a.running())
	own := false
	if err := a.store.With(func(st *state.State, _ func() error) error { own = a.local(st); return nil }); err != nil || !own {
		return err
	}
	if !a.pageReady(ctx, settle) {
		return errors.New("it is watching, but the page does not answer at " + a.pageURL())
	}
	fmt.Fprintln(a.out, "Open your page again with: trickdrill up")
	return nil
}
