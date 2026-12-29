//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/miteshpant/rewrap/pkg/rwp"

	"github.com/miteshpant/trickdrill/internal/shield"
)

// A locked file is an ordinary Rewrap file (RWP) with one recipient: a key that
// a person keeps. The rounds are part of the type, so that no file can ask for
// others.
const (
	lockType   = "pbkdf2-sha256-1m"
	lockRounds = 1_000_000
	lockSize   = 1 << 20
	locked     = ".rwp"
	letters    = "0123456789abcdefghjkmnpqrstvwxyz" // no i, l, o or u
)

var errKey = errors.New("this key does not open it")

type fileKey string

// newKey makes 80 bits by chance, in four groups of four.
func newKey() fileKey {
	b := make([]byte, 16)
	rand.Read(b)
	for i := range b {
		b[i] = letters[b[i]&31]
	}
	return fileKey(b)
}

func (k fileKey) String() string {
	return string(k[:4] + "-" + k[4:8] + "-" + k[8:12] + "-" + k[12:])
}

// readKey takes what a person typed.
func readKey(s string) (fileKey, error) {
	s = strings.NewReplacer("-", "", " ", "", "o", "0", "i", "1", "l", "1").Replace(strings.ToLower(strings.TrimSpace(s)))
	if len(s) != 16 || strings.Trim(s, letters) != "" {
		return "", errors.New("a key has 16 letters and digits, like k7wm-3xqp-9t2c-hf5v")
	}
	return fileKey(s), nil
}

func (k fileKey) seal(salt []byte) (cipher.AEAD, []byte, error) {
	b, err := pbkdf2.Key(sha256.New, string(k), salt, lockRounds, 32)
	if err != nil {
		return nil, nil, err
	}
	c, err := aes.NewCipher(b)
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(c)
	return g, append([]byte(lockType+"\x00"), salt...), err
}

// Wrap is for Rewrap. The salt is new each time, and so is the key made from
// it: the nonce may stay zero.
func (k fileKey) Wrap(dek []byte) (rwp.Recipient, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	g, ad, err := k.seal(salt)
	if err != nil {
		return rwp.Recipient{}, err
	}
	return rwp.Recipient{Type: lockType, Enc: salt, Wrapped: g.Seal(nil, make([]byte, g.NonceSize()), dek, ad)}, nil
}

func (k fileKey) Unwrap(r rwp.Recipient) ([]byte, error) {
	g, ad, err := k.seal(r.Enc)
	if err != nil {
		return nil, err
	}
	dek, err := g.Open(nil, make([]byte, g.NonceSize()), r.Wrapped, ad)
	if err != nil {
		return nil, errKey
	}
	return dek, nil
}

// ours says whether b is a file that lock made, before any work is done for it.
func ours(b []byte) error {
	h, err := rwp.ReadHeader(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("it is not a locked file, or damaged: %w", err)
	}
	if len(h.Recipients) != 1 || h.Recipients[0].Type != lockType || len(h.Recipients[0].Enc) != 16 {
		return errors.New("another program locked it; open it with that")
	}
	return nil
}

func openLocked(b []byte, k fileKey) ([]byte, error) {
	if err := ours(b); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if _, err := rwp.Decrypt(&out, bytes.NewReader(b), k); err != nil {
		if errors.Is(err, errKey) || errors.Is(err, rwp.ErrNotForMe) {
			return nil, errKey
		}
		return nil, fmt.Errorf("it is damaged or was changed: %w", err)
	}
	return out.Bytes(), nil
}

// person is who sits at the terminal; tests put another there.
type person interface {
	say(string)
	ask(prompt string, hidden bool) (string, error)
	secret(text string) error // shown until Enter, then gone
}

type terminal struct {
	f *os.File
	r *bufio.Reader
}

func atTerminal() (*terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("this needs a person at a terminal")
	}
	return &terminal{f, bufio.NewReader(f)}, nil
}

func (t *terminal) say(s string) { fmt.Fprintln(t.f, s) }

func (t *terminal) ask(prompt string, hidden bool) (string, error) {
	fmt.Fprint(t.f, prompt)
	if hidden {
		back, err := shield.Quiet(t.f)
		if err != nil {
			return "", err
		}
		defer func() { back(); fmt.Fprintln(t.f) }()
	}
	s, err := t.r.ReadString('\n')
	return strings.TrimSpace(s), err
}

func (t *terminal) secret(text string) error {
	fmt.Fprint(t.f, "\x1b[?1049h\x1b[2J\x1b[H") // a screen that is not kept
	defer fmt.Fprint(t.f, "\x1b[2J\x1b[?1049l")
	_, err := t.ask(text+"\n\nWritten down? Press Enter; it is not shown again. ", true)
	return err
}

func (a *app) lockCommand(what, file string) error {
	if os.Getenv("TRICKDRILL_SHIELD") != "" {
		return errors.New("not behind the guard")
	}
	t, err := atTerminal()
	if err != nil {
		return err
	}
	defer t.f.Close()
	// Ctrl-C while a file is being replaced would leave half of the work.
	// While it asks, it ends the program and changes nothing.
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	l := &locker{who: t, busy: make(chan struct{}, 1)}
	go func() {
		<-c
		l.busy <- struct{}{} // waits for the end of what must not be cut
		l.clean()
		shield.Loud(t.f)
		fmt.Fprintln(t.f, "\x1b[?1049l\nStopped.")
		os.Exit(130)
	}()
	if what == "lock" {
		return l.lock(file)
	}
	return l.unlock(file)
}

type locker struct {
	who  person
	busy chan struct{} // full while files are being replaced
	dir  string        // its folder
	temp string        // to be removed if it stops
	step func(string)  // for tests
}

func (l *locker) at(s string) {
	if l.step != nil {
		l.step(s)
	}
}

func (l *locker) clean() {
	if l.dir == "" {
		return
	}
	// Only what this made. A readable file that was put aside stays, with its folder.
	if l.temp != "" {
		os.Remove(l.temp)
	}
	os.Remove(filepath.Join(l.dir, ".gitignore2"))
	if es, err := os.ReadDir(l.dir); err == nil && (len(es) == 0 || len(es) == 1 && es[0].Name() == ".gitignore") {
		os.Remove(filepath.Join(l.dir, ".gitignore"))
		os.Remove(l.dir)
	}
}

// take reads a file that is safe to replace.
func take(file string) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, nil, fmt.Errorf("%s is a link; name the file itself", file)
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return nil, nil, fmt.Errorf("%s is not an ordinary file", file)
	case !ok || int(st.Uid) != os.Getuid():
		return nil, nil, fmt.Errorf("%s belongs to someone else", file)
	case st.Nlink != 1:
		return nil, nil, fmt.Errorf("%s has a second name somewhere (a hard link); that one would stay readable", file)
	case fi.Size() > lockSize:
		return nil, nil, fmt.Errorf("%s is larger than 1 MB; this is for small files with secrets", file)
	}
	b, err := io.ReadAll(io.LimitReader(f, lockSize+1))
	if err == nil && len(b) > lockSize {
		err = fmt.Errorf("%s is larger than 1 MB", file)
	}
	return b, fi, err
}

// room makes a folder beside file for the time of the work. In it files keep
// their names, so that whatever hides the file hides them too.
func (l *locker) room(file string) error {
	dir, err := os.MkdirTemp(filepath.Dir(file), shield.LockFolder)
	if err != nil {
		return err
	}
	l.dir = dir
	probe := filepath.Join(dir, ".gitignore")
	if err := os.WriteFile(probe, []byte("*\n"), 0o600); err != nil {
		return err
	}
	if err := os.Link(probe, probe+"2"); err != nil { // before any key is shown
		return fmt.Errorf("this disk cannot do it without a risk for the file (no hard links): %w", err)
	}
	return os.Remove(probe + "2")
}

// write puts b into that folder, on the disk.
func (l *locker) write(file string, b []byte) error {
	l.temp = filepath.Join(l.dir, filepath.Base(file))
	f, err := os.OpenFile(l.temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

func flushFolder(file string) error {
	d, err := os.Open(filepath.Dir(file))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (l *locker) askKey(prompt string, tries int, good func(fileKey) error) error {
	for {
		s, err := l.who.ask(prompt, true)
		if err != nil {
			return err
		}
		k, err := readKey(s)
		if err == nil {
			err = good(k)
		}
		if tries--; err == nil || tries < 1 {
			return err
		}
		l.who.say(err.Error() + ". Once more.")
	}
}

func (l *locker) lock(file string) error {
	defer l.clean()
	file = filepath.Clean(file)
	if strings.HasSuffix(file, locked) {
		return fmt.Errorf("%s is locked already", file)
	}
	target := file + locked
	plain, was, err := take(file)
	if err != nil {
		return err
	}
	if rwp.IsRWP(plain) {
		return fmt.Errorf("%s is locked already, under another name", file)
	}
	// Locked before: the same key can stay.
	var key fileKey
	older, olderInfo, err := take(target)
	switch {
	case err == nil:
		if err := ours(older); err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
		l.who.say(target + " is there from before. This will replace it with " + file + " as it is now.")
		if err := l.askKey("Its key: ", 3, func(k fileKey) error {
			_, err := openLocked(older, k)
			key = k
			return err
		}); err != nil {
			return fmt.Errorf("%s: %w. Nothing was changed. If its key is lost, move it away and lock again", target, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	fresh := key == ""
	if fresh {
		key = newKey()
	}
	var sealed bytes.Buffer
	if err := rwp.Encrypt(&sealed, bytes.NewReader(plain), rwp.EncryptOptions{Policy: "trickdrill-shield lock", Recipients: []rwp.Wrapper{key}}); err != nil {
		return err
	}
	if err := l.room(file); err != nil {
		return err
	}
	if err := l.write(target, sealed.Bytes()); err != nil {
		return err
	}
	l.at("written")
	proof := func(k fileKey) error {
		b, _, err := take(l.temp)
		if err != nil {
			return err
		}
		if b, err = openLocked(b, k); err == nil && !bytes.Equal(b, plain) {
			err = errors.New("what came back is not what went in")
		}
		return err
	}
	if fresh {
		if err := l.who.secret("The key for " + file + ":\n\n    " + key.String() + "\n\nWrite it down or put it in your password manager, not in a file here.\nWithout it nobody can open the file again: not you, and not us."); err != nil {
			return err
		}
		if err := l.askKey("Type the key, to be sure that you have it: ", 5, proof); err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
	} else if err := proof(key); err != nil {
		return err
	}
	for _, n := range stays(file) {
		l.who.say("Note: " + n)
	}
	yes, err := l.who.ask("Remove the readable "+file+" and keep "+target+"? [y/N] ", false)
	if err != nil || !strings.EqualFold(yes, "y") && !strings.EqualFold(yes, "yes") {
		return errors.New("nothing was changed")
	}

	l.start()
	defer l.end()
	if fresh {
		err = os.Link(l.temp, target) // never over another file
	} else if now, fi, e := take(target); e != nil || !os.SameFile(fi, olderInfo) || !bytes.Equal(now, older) {
		err = fmt.Errorf("%s changed in the meantime; nothing was changed by this", target)
	} else {
		err = os.Rename(l.temp, target)
	}
	if err == nil {
		err = flushFolder(target)
	}
	if err != nil {
		return err
	}
	l.at("placed")
	// The readable one is taken aside first: what is removed is what was read.
	aside := filepath.Join(l.dir, filepath.Base(file))
	if err := os.Rename(file, aside); err != nil {
		return fmt.Errorf("%s is written, but the readable one could not be removed: %w", target, err)
	}
	l.at("aside")
	now, fi, err := take(aside)
	if err != nil || !os.SameFile(fi, was) || !bytes.Equal(now, plain) {
		if e := os.Link(aside, file); e != nil {
			return fmt.Errorf("%s changed while this was asking. Its newer content is in %s, readable, and %s holds the older one", file, aside, target)
		}
		os.Remove(aside)
		return fmt.Errorf("%s changed while this was asking, so it stays, readable. %s holds the older content; lock it again", file, target)
	}
	if err := errors.Join(os.Remove(aside), flushFolder(file)); err != nil {
		return fmt.Errorf("the readable one is still there as %s: %w", aside, err)
	}
	if _, err := os.Lstat(file); err == nil {
		return fmt.Errorf("%s is locked, but another program has written %s again; close your editor and look", target, file)
	}
	l.who.say("Locked. To work with it: trickdrill-shield unlock " + target)
	return nil
}

func (l *locker) start() {
	if l.busy != nil {
		l.busy <- struct{}{}
	}
}

func (l *locker) end() {
	if l.busy != nil {
		<-l.busy
	}
}

func (l *locker) unlock(file string) error {
	defer l.clean()
	file = strings.TrimSuffix(filepath.Clean(file), locked)
	target := file + locked
	b, _, err := take(target)
	if err != nil {
		return err
	}
	if err := ours(b); err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	if _, err := os.Lstat(file); err == nil {
		return fmt.Errorf("%s is there already; move it away first", file)
	}
	if err := l.room(file); err != nil {
		return err
	}
	var plain []byte
	if err := l.askKey("The key for "+target+": ", 3, func(k fileKey) (err error) {
		plain, err = openLocked(b, k)
		return err
	}); err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	l.start()
	defer l.end()
	if err := l.write(file, plain); err != nil {
		return err
	}
	if err := os.Link(l.temp, file); err != nil {
		return err
	}
	if err := flushFolder(file); err != nil {
		return err
	}
	l.who.say(file + " is readable again, by you and by every program you run.\nWhen you are done: trickdrill-shield lock " + file + ", with the same key. " + target + " stays until then.")
	return nil
}

// stays says where else the content can still be read.
func stays(file string) []string {
	out := []string{"backups and snapshots, such as Time Machine, can still hold the readable one, and so can the disk itself. If a secret may have been seen, replace it: locking does not take it back"}
	said := func(args ...string) (string, error) {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		c := exec.CommandContext(ctx, "git", append([]string{"-c", "core.fsmonitor=false", "-C", filepath.Dir(file)}, args...)...)
		c.Env = shield.GitEnv()
		b, err := c.Output()
		return string(b), err
	}
	git := func(args ...string) error { _, err := said(args...); return err }
	if git("rev-parse", "--is-inside-work-tree") != nil {
		return out
	}
	name := "./" + filepath.Base(file)
	if git("ls-files", "--error-unmatch", "--", name) == nil {
		out = append(out, file+" is in git: every copy of the project and its history still hold it. Replace those secrets")
	} else if out2, err := said("rev-list", "--all", "-1", "--", name); err != nil {
		out = append(out, "git's history could not be read; it may still hold "+file)
	} else if out2 != "" {
		out = append(out, file+" is in git's history: every copy of the project still holds it. Replace those secrets")
	}
	if git("check-ignore", "-q", "--", name+locked) != nil {
		out = append(out, "git would take "+filepath.Base(file)+locked+" along. Put *"+locked+" in .gitignore, so that nobody can try keys on it")
	}
	return out
}
