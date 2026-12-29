package server

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Backup writes the data folder to one file. The server may be running. The
// file is as secret as the folder: it holds the key that signs evidence.
func Backup(dir, file string) (string, error) {
	tmp, err := os.MkdirTemp(filepath.Dir(file), ".trickdrill-backup-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	in := filepath.Join(tmp, "d")
	said := ""
	for try := 0; ; try++ {
		os.RemoveAll(in)
		if err = os.MkdirAll(filepath.Join(in, "imports"), 0o700); err != nil {
			return "", err
		}
		// server.json first: the histories may then have more than it says, never less.
		names := []string{"server.json", "signing.key", "actions.jsonl", "findings.jsonl"}
		more, _ := filepath.Glob(filepath.Join(dir, "imports", "*.tdz"))
		for _, p := range more {
			names = append(names, filepath.Join("imports", filepath.Base(p)))
		}
		for _, n := range names {
			if err = copyFile(filepath.Join(dir, n), filepath.Join(in, n)); err != nil {
				return "", err
			}
		}
		if said, err = CheckHistory(in, nil); err == nil {
			break
		}
		if try == 4 { // it can change while we read, but not five times in a row
			return "", fmt.Errorf("not written, since the copy does not check out: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	out, err := os.OpenFile(filepath.Join(tmp, "b"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	z := gzip.NewWriter(out)
	t := tar.NewWriter(z)
	err = filepath.WalkDir(in, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(in, p)
		if err := t.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o600, Size: fi.Size(), ModTime: fi.ModTime()}); err != nil {
			return err
		}
		_, err = io.Copy(t, f)
		return err
	})
	if err = errors.Join(err, t.Close(), z.Close(), out.Sync(), out.Close()); err != nil {
		return "", err
	}
	return said, os.Rename(filepath.Join(tmp, "b"), file)
}

func copyFile(from, to string) error {
	a, err := os.Open(from)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(b, a)
	return errors.Join(err, b.Close())
}

// Restore unpacks a backup into a folder that does not exist yet.
func Restore(file, dir string) (string, error) {
	if es, err := os.ReadDir(dir); err == nil && len(es) > 0 {
		return "", errors.New(dir + " is not empty; restore into a new folder")
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return "", errors.New("this is not a backup")
	}
	if err := os.MkdirAll(filepath.Join(dir, "imports"), 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("the backup is damaged: %w", err)
		}
		id, isImport := strings.CutPrefix(h.Name, "imports/")
		switch h.Name {
		case "server.json", "signing.key", "actions.jsonl", "findings.jsonl":
		default:
			if !isImport || !importRE.MatchString(strings.TrimSuffix(id, ".tdz")) {
				return "", errors.New("the backup holds a file that does not belong there")
			}
		}
		w, err := os.OpenFile(filepath.Join(dir, filepath.FromSlash(h.Name)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "", err
		}
		_, err = io.Copy(w, t)
		if err = errors.Join(err, w.Sync(), w.Close()); err != nil {
			return "", fmt.Errorf("the backup is damaged: %w", err)
		}
	}
	return CheckHistory(dir, nil)
}
