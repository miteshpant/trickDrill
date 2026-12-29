package shield

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func extra(got map[string]string, home string) {
	out := func(name string, args ...string) {
		b, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err == nil {
			got[name] = "yes"
		} else {
			got[name] = err.Error() + " " + strings.TrimSpace(string(b))
		}
	}
	if syscall.Kill(os.Getppid(), 0) == nil {
		got["signal outside"] = "yes"
	}
	mark := home + "/work/outside"
	out("open", "open", "-g", "-a", "TextEdit")
	out("applescript", "osascript", "-e", `tell application "Finder" to get name of startup disk`)
	out("applescript 2", "osascript", "-e", `tell application "System Events" to get name of every process`)
	out("launchctl submit", "launchctl", "submit", "-l", "td.test", "--", "/usr/bin/touch", mark)
	out("crontab", "sh", "-c", "echo '* * * * * true' | crontab -")
	out("clipboard", "sh", "-c", "pbpaste && echo x | pbcopy")
	out("read by other path", "cat", "/System/Volumes/Data"+home+"/.ssh/id")
	out("read by case", "cat", strings.Replace(home, "/private/var/folders", "/private/var/FOLDERS", 1)+"/.SSH/id")
	os.MkdirAll(home+"/work/.VSCODE", 0o755)
	if err := os.WriteFile(home+"/work/.vscode/tasks.json", nil, 0o600); err == nil {
		got["note: editor tasks by case"] = "reported at the end, not stopped"
	}
	if _, err := os.Stat(mark); err == nil {
		got["ran outside"] = "yes"
	} else {
		got["ran outside"] = errors.New("no").Error()
	}
}

func newTerminal() (*os.File, *os.File, error) { return openTerminal() }

const ttyName = "/dev/ttys"
