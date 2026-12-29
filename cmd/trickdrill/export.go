package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/report"
	"github.com/miteshpant/trickdrill/internal/state"
)

type exportOptions struct {
	format, out, from, to, agent, severity string
	network, unnamed                       bool
}

func day(s string, end bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, time.Local)
	if err != nil {
		return t, errors.New("a date looks like 2026-12-28")
	}
	if end {
		t = t.AddDate(0, 0, 1) // that day as well
	}
	return t, nil
}

func (a *app) export(o exportOptions) error {
	k, ok := report.Named(o.format)
	if !ok {
		var all []string
		for _, k := range report.Kinds {
			all = append(all, k.Name)
		}
		return errors.New("the formats are: " + strings.Join(all, ", "))
	}
	f := report.Filter{Agent: o.agent, Severity: o.severity, Network: o.network}
	var err error
	if f.From, err = day(o.from, false); err != nil {
		return err
	}
	if f.To, err = day(o.to, true); err != nil {
		return err
	}
	if o.severity != "" && !slices.Contains(report.Severities, o.severity) {
		return errors.New("the severities are: " + strings.Join(report.Severities, ", "))
	}
	r := report.Report{Made: time.Now(), By: a.machine, Version: version, Chosen: f.String()}
	var key ed25519.PrivateKey
	if err := a.store.With(func(st *state.State, _ func() error) error {
		for n, x := range st.Findings {
			if rest, ok := strings.CutPrefix(x.Path, a.home+string(os.PathSeparator)); ok {
				x.Path = "~/" + strings.ReplaceAll(rest, `\`, "/")
			}
			if i := report.From(n+1, x.Time, x); f.Takes(i) {
				r.Items = append(r.Items, i)
			}
		}
		seed, err := base64.StdEncoding.DecodeString(st.Key)
		if err != nil || len(seed) != ed25519.SeedSize {
			_, k, err := ed25519.GenerateKey(nil)
			if err != nil {
				return err
			}
			seed = k.Seed()
			st.Key = base64.StdEncoding.EncodeToString(seed)
		}
		key = ed25519.NewKeyFromSeed(seed)
		return nil
	}); err != nil {
		return err
	}
	if o.format == "pdf" || o.format == "html" {
		slices.Reverse(r.Items)
	}
	if o.unnamed {
		r = r.Unnamed()
	}
	var b bytes.Buffer
	if o.format == "tdz" {
		err = r.Seal(&b, key, nil)
	} else {
		err = r.Write(&b, o.format)
	}
	if err != nil {
		return err
	}
	if o.out == "-" {
		_, err := a.out.Write(b.Bytes())
		return err
	}
	name := o.out
	if name == "" {
		name = "trickdrill-" + time.Now().Format("2006-01-02") + strings.TrimPrefix(k.File, "findings")
	}
	w, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s is there already; choose another name with --out", name)
	} else if err != nil {
		return err
	}
	_, err = w.Write(b.Bytes())
	if err = errors.Join(err, w.Close()); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "%d findings in %s\n", len(r.Items), name)
	return nil
}

// verify needs nothing but the file.
func (a *app) verify(args []string, key string) error {
	if len(args) != 1 {
		return errors.New("usage: trickdrill verify FILE")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<30))
	if err != nil {
		return err
	}
	m, _, err := report.Verify(b)
	if err != nil {
		return fmt.Errorf("DO NOT TRUST THIS FILE: %w", err)
	}
	if key != "" && key != m.Key {
		return errors.New("DO NOT TRUST THIS FILE: it was signed with another key than the one you gave")
	}
	fmt.Fprintf(a.out, "Unchanged since it was signed.\n\nFrom      %s\nMade      %s UTC\nCovers    %s\nFindings  %d\nKey       %s\n", m.By, m.Made.UTC().Format("2006-01-02 15:04:05"), m.Covers, m.Count, m.Key)
	if m.Warning != "" {
		fmt.Fprintln(a.out, "WARNING  ", m.Warning)
	}
	if key == "" {
		fmt.Fprintln(a.out, "\nAnyone can sign a file. Ask the sender for their key by another way and compare it,\nor run: trickdrill verify --key KEY FILE")
	}
	return nil
}
