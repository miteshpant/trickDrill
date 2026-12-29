package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/trickdrill/internal/decoy"
	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/sys"
)

const (
	label  = "com.trickdrill.watch"
	ours   = "Made by trickdrill start"
	settle = 5 * time.Second
)

// only one watch at a time; status asks the same lock.
func (a *app) watchLock() (*os.File, error) {
	if err := os.MkdirAll(a.store.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := sys.Open(filepath.Join(a.store.Dir, "watch.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if sys.TryLock(f) != nil {
		f.Close()
		return nil, errWatching
	}
	return f, nil
}

var errWatching = errors.New("TrickDrill is watching already; see: trickdrill status")

func (a *app) watching() bool {
	f, err := a.watchLock()
	if err == nil {
		f.Close()
	}
	return errors.Is(err, errWatching)
}

func (a *app) unit() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(a.home, "Library", "LaunchAgents", label+".plist")
	case "windows":
		return filepath.Join(a.store.Dir, "task.xml")
	}
	return filepath.Join(a.home, ".config", "systemd", "user", "trickdrill.service")
}

func (a *app) log() string { return filepath.Join(a.store.Dir, "watch.log") }

// settings the background program needs too
var settings = []string{"TRICKDRILL_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"}

func (a *app) env() [][2]string {
	out := [][2]string{}
	for _, k := range settings {
		if v := os.Getenv(k); v != "" {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

func systemdUnit(program string, env [][2]string) (string, error) {
	q := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(s) + `"`
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n[Unit]\nDescription=TrickDrill watches fake keys\n\n[Service]\nExecStart=%s watch\nRestart=on-failure\nRestartSec=10\nNice=5\n", ours, strings.ReplaceAll(q(program), "$", "$$"))
	for _, e := range env {
		fmt.Fprintf(&b, "Environment=%s\n", q(e[0]+"="+e[1]))
	}
	b.WriteString("\n[Install]\nWantedBy=default.target\n")
	return b.String(), noBreaks(program, env)
}

func noBreaks(program string, env [][2]string) error {
	s := program
	for _, e := range env {
		s += e[1]
	}
	if strings.ContainsAny(s, "\n\r\x00") {
		return errors.New("a path or setting holds a line break")
	}
	return nil
}

func plist(program, log string, env [][2]string) (string, error) {
	q := func(s string) string {
		var b bytes.Buffer
		xml.EscapeText(&b, []byte(s))
		return "<string>" + b.String() + "</string>"
	}
	var vars strings.Builder
	for _, e := range env {
		fmt.Fprintf(&vars, "<key>%s</key>%s", e[0], q(e[1]))
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- ` + ours + ` -->
<plist version="1.0"><dict>
<key>Label</key><string>` + label + `</string>
<key>ProgramArguments</key><array>` + q(program) + `<string>watch</string></array>
<key>EnvironmentVariables</key><dict>` + vars.String() + `</dict>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>10</integer>
<key>ProcessType</key><string>Background</string>
<key>StandardOutPath</key>` + q(log) + `
<key>StandardErrorPath</key>` + q(log) + `
</dict></plist>
`, noBreaks(program, env)
}

// taskName holds the user's own number: these names are shared by everyone on the
// computer.
func taskName() string {
	if u, err := user.Current(); err == nil {
		return "TrickDrill-" + u.Uid
	}
	return "TrickDrill"
}

// saved is where a Windows task's settings are. They can hold a proxy's password,
// and every program can read a command line.
func (a *app) saved() string { return filepath.Join(a.store.Dir, "watch.env") }

func (a *app) loadSettings() error {
	b, err := os.ReadFile(a.saved())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var env [][2]string
	if err == nil {
		err = json.Unmarshal(b, &env)
	}
	for _, e := range env {
		if slices.Contains(settings, e[0]) && e[0] != "TRICKDRILL_HOME" {
			os.Setenv(e[0], e[1])
		}
	}
	return err
}

func schtasks() string { return filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe") }

// task is for the Windows Task Scheduler. dir is our folder if it is not the usual one.
func task(program, user, dir string) (string, error) {
	q := func(s string) string {
		var b bytes.Buffer
		xml.EscapeText(&b, []byte(s))
		var out strings.Builder
		for _, r := range b.String() { // Windows would misread letters such as é in this file
			if r < 128 {
				out.WriteRune(r)
			} else {
				fmt.Fprintf(&out, "&#%d;", r)
			}
		}
		return out.String()
	}
	args := "watch --background"
	if dir != "" {
		if strings.Contains(dir, `"`) || strings.HasSuffix(dir, `\`) {
			return "", errors.New("TRICKDRILL_HOME holds a quotation mark or ends in a backslash")
		}
		args += ` --home "` + dir + `"`
	}
	return `<?xml version="1.0"?>
<!-- ` + ours + ` -->
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>` + q(user) + `</UserId></LogonTrigger></Triggers>
<Principals><Principal id="Author"><UserId>` + q(user) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
<StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority>
<RestartOnFailure><Interval>PT1M</Interval><Count>255</Count></RestartOnFailure></Settings>
<Actions Context="Author"><Exec><Command>` + q(program) + `</Command><Arguments>` + q(args) + `</Arguments></Exec></Actions>
</Task>
`, noBreaks(program+dir, nil)
}

// program is where this program will still be after an update: Homebrew and
// others keep a steady link to a folder that changes.
func program() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if p, err := exec.LookPath("trickdrill"); err == nil && filepath.IsAbs(p) {
		x, e1 := os.Stat(p)
		y, e2 := os.Stat(exe)
		if e1 == nil && e2 == nil && os.SameFile(x, y) {
			return p, nil
		}
	}
	if temporary(exe) || strings.Contains(exe, "/go-build") {
		return "", errors.New("this program is in a temporary folder; move it somewhere lasting first")
	}
	return exe, nil
}

// temporary compares real paths: on a Mac the usual one goes through a link.
func temporary(p string) bool {
	real := func(s string) string {
		if r, err := filepath.EvalSymlinks(s); err == nil {
			return r
		}
		return filepath.Clean(s)
	}
	p = real(p)
	return strings.HasPrefix(p, real(os.TempDir())+string(filepath.Separator)) || strings.HasPrefix(p, real("/tmp")+"/")
}

func system(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args[:min(3, len(args))], " "), err, printable(strings.TrimSpace(string(out))))
	}
	return nil
}

// isOurs refuses to touch a file that someone else wrote.
func isOurs(path string) (exists bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err == nil && !strings.Contains(string(b), ours) {
		err = fmt.Errorf("%s was not made by TrickDrill; it is left alone", path)
	}
	return true, err
}

func (a *app) start() error {
	n := 0
	if err := a.store.With(func(st *state.State, _ func() error) error { n = len(st.Decoys); return nil }); err != nil {
		return err
	}
	if n == 0 {
		return errors.New("plant the fake keys first: trickdrill plant")
	}
	exe, err := program()
	if err != nil {
		return err
	}
	exists, err := isOurs(a.unit())
	if err != nil {
		return err
	}
	if a.watching() && !exists {
		return errors.New("trickdrill watch is running in a window; stop it there first")
	}
	var text string
	switch runtime.GOOS {
	case "darwin":
		text, err = plist(exe, a.log(), a.env())
	case "windows":
		var b []byte
		if b, err = json.Marshal(a.env()); err == nil {
			err = state.WriteFile(a.saved(), b)
		}
		if err == nil {
			text, err = task(exe, a.owner, os.Getenv("TRICKDRILL_HOME"))
		}
	default:
		text, err = systemdUnit(exe, a.env())
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.unit()), 0o755); err != nil {
		return err
	}
	if err := state.WriteFile(a.unit(), []byte(text)); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		system(schtasks(), "/End", "/TN", taskName()) // an older one, with older settings; none is fine
		for end := time.Now().Add(settle); a.watching() && time.Now().Before(end); {
			time.Sleep(100 * time.Millisecond)
		}
		if a.watching() {
			return errors.New("the one that runs already did not stop; run: trickdrill stop")
		}
		if err = system(schtasks(), "/Create", "/F", "/TN", taskName(), "/XML", a.unit()); err == nil {
			err = system(schtasks(), "/Run", "/TN", taskName())
		}
	case "darwin":
		dom := "gui/" + strconv.Itoa(os.Getuid())
		system("/bin/launchctl", "bootout", dom+"/"+label) // an older one; none is fine
		for i := 0; ; i++ {                                // bootout ends a moment later
			if err = system("/bin/launchctl", "bootstrap", dom, a.unit()); err == nil || i == 10 {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	default:
		if err = system("systemctl", "--user", "daemon-reload"); err == nil {
			if err = system("systemctl", "--user", "enable", "trickdrill.service"); err == nil {
				err = system("systemctl", "--user", "restart", "trickdrill.service")
			}
		}
	}
	if err != nil {
		if !exists {
			os.Remove(a.unit())
		}
		return fmt.Errorf("could not start in the background (%w); trickdrill watch still works in a window", err)
	}
	for end := time.Now().Add(settle); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if a.watching() {
			fmt.Fprintln(a.out, "Watching in the background, also after you sign in again.\nSee what it found: trickdrill findings\nStop it: trickdrill stop")
			return nil
		}
	}
	return errors.New("it was started but is not watching; run trickdrill watch to see why")
}

func (a *app) stop() error {
	exists, err := isOurs(a.unit())
	if err != nil {
		return err
	}
	if !exists {
		if a.watching() {
			return errors.New("trickdrill watch is running in a window; stop it there with Ctrl+C")
		}
		fmt.Fprintln(a.out, "It is not running in the background.")
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		err = system("/bin/launchctl", "bootout", "gui/"+strconv.Itoa(os.Getuid())+"/"+label)
	case "windows":
		system(schtasks(), "/End", "/TN", taskName())
		if system(schtasks(), "/Query", "/TN", taskName()) == nil {
			if err := system(schtasks(), "/Delete", "/F", "/TN", taskName()); err != nil {
				return err
			}
		}
	default:
		err = system("systemctl", "--user", "disable", "--now", "trickdrill.service")
	}
	for end := time.Now().Add(settle); a.watching() && time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
	}
	if a.watching() {
		return fmt.Errorf("it did not stop: %v", err)
	}
	if err := os.Remove(a.unit()); err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		system("systemctl", "--user", "daemon-reload")
	}
	if err := a.store.With(func(st *state.State, _ func() error) error {
		st.Note("stopped", "", "", a.ownerNow(st), a.machine)
		st.Rested = true
		return nil
	}); err != nil {
		return err
	}
	a.tell(true)
	fmt.Fprintln(a.out, "Stopped. The fake keys are still there; remove them with: trickdrill unplant")
	return nil
}

func (a *app) status() error {
	exists, _ := isOurs(a.unit())
	how := "not watching; start it with: trickdrill start"
	if a.watching() {
		how = "yes, in a window"
		if exists {
			how = "yes, in the background"
		}
		if a.outdated() {
			how += ", but " + a.running() + " and not the one installed; run: trickdrill update"
		}
	} else if exists {
		how = "NO, although it should be; run: trickdrill start"
	}
	return a.store.With(func(st *state.State, _ func() error) error {
		n := 0
		for _, f := range st.Findings {
			if f.Severity != "info" {
				n++
			}
		}
		server := "none; findings stay on this laptop"
		if st.Link != nil {
			server = st.Link.URL
			if a.local(st) {
				server = "this laptop's own page; open it with: trickdrill up"
			}
			if st.Link.Gone {
				server += " (it removed this laptop)"
			} else if w := len(st.Findings) - st.Link.Sent; w > 0 {
				server += fmt.Sprintf(" (%d waiting to be sent)", w)
			}
		}
		fmt.Fprintf(a.out, "Watching    %s\nFake keys   %d\nFindings    %d\nServer      %s\n", how, decoy.Count(st.Decoys), n, server)
		return nil
	})
}

func (a *app) uninstall() error {
	if exists, err := isOurs(a.unit()); err != nil {
		return err
	} else if exists {
		if err := a.stop(); err != nil {
			return err
		}
	} else if a.watching() {
		return errors.New("trickdrill watch is running in a window; stop it there first")
	}
	if err := a.unplant(); err != nil {
		return err
	}
	if err := a.leave(); err != nil {
		return err
	}
	a.store.Forget()
	left, trapDir := 0, ""
	if err := a.store.With(func(st *state.State, _ func() error) error {
		left = len(st.Decoys)
		for _, d := range st.Litter { // of a drill that was killed
			decoy.Remove(d)
			if _, err := os.Lstat(d.Path); err == nil {
				left++
			}
		}
		if st.Trap != nil {
			trapDir = st.Trap.Dir
		}
		return nil
	}); err != nil {
		return err
	}
	if left > 0 {
		return errors.New("a fake key could not be removed, see above; the record of it is kept in " + a.store.Dir)
	}
	for _, f := range []string{"state.json", "state.json.good", "state.json.damaged", "send.lock", "lock", "watch.lock", "watch.log", "task.xml", "watch.env", "watch.build", "page.json", "page.ticket"} {
		if err := os.Remove(filepath.Join(a.store.Dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.RemoveAll(a.pageDir()); err != nil {
		return err
	}
	os.Remove(a.store.Dir) // only if nothing else is in it
	fmt.Fprintln(a.out, "Removed: the background program, the fake keys, the findings and the settings.")
	if trapDir != "" {
		fmt.Fprintln(a.out, "You can delete the trap project:", trapDir)
	}
	if exe, err := program(); err == nil {
		fmt.Fprintln(a.out, "Last step, remove the program itself:", exe)
	}
	return nil
}
