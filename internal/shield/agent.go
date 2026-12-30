package shield

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Agent is what one AI agent needs to work.
type Agent struct {
	Name, Program, Company string
	Folders                []string          // in the home folder, where it keeps its own things
	Fixed                  []string          // in those: settings and programs that would run later, outside
	Copies                 []string          // files it gets a copy of; its changes are dropped
	Keep                   []string          // environment it signs in with
	Set                    map[string]string // turns off what it sends beyond its work
	Log                    bool              // we can read what it did
}

var known = []Agent{
	{"Claude Code", "claude", "Anthropic", []string{".claude"},
		[]string{".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".claude/plugins", ".claude/commands", ".claude/agents", ".claude/skills", ".claude/output-styles", ".claude/CLAUDE.md", ".claude/local"},
		[]string{".claude.json"}, []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"},
		map[string]string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}, true},
	{"Codex", "codex", "OpenAI", []string{".codex"}, []string{".codex/config.toml", ".codex/AGENTS.md", ".codex/prompts", ".codex/skills", ".codex/rules", ".codex/hooks.json"}, nil,
		[]string{"OPENAI_API_KEY", "CODEX_API_KEY"}, nil, true},
	{"Gemini CLI", "gemini", "Google", []string{".gemini"}, []string{".gemini/settings.json", ".gemini/GEMINI.md", ".gemini/extensions", ".gemini/commands"}, nil,
		[]string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}, nil, false},
	{"Qwen Code", "qwen", "Alibaba", []string{".qwen"}, []string{".qwen/settings.json", ".qwen/QWEN.md", ".qwen/extensions", ".qwen/commands"}, nil,
		[]string{"DASHSCOPE_API_KEY"}, nil, false},
	{"OpenCode", "opencode", "OpenCode", []string{".local/share/opencode", ".cache/opencode"}, nil, nil, nil, nil, false},
}

// Which is the agent that a program is. One we do not know gets nothing by itself.
func Which(program string) Agent {
	base := strings.TrimSuffix(filepath.Base(program), ".exe")
	for _, a := range known {
		if a.Program == base {
			return a
		}
	}
	return Agent{Name: base, Program: base}
}

// tools in the home folder that programs need to run; readable, never writable.
var tools = []string{".nvm", ".volta", ".fnm", ".local/share/fnm", ".asdf", ".local/share/mise", ".local/bin", ".local/share/claude", ".local/lib", ".npm-global", ".bun", ".deno",
	".cargo/bin", ".rustup", ".pyenv", ".rbenv", ".sdkman", "go/bin", "go/pkg/mod", ".opencode/bin", ".config/opencode", ".gitconfig", ".config/git/config", ".config/git/ignore"}

var (
	secretName = regexp.MustCompile(`(?i)TOKEN|SECRET|PASSW|PASSPHRASE|CREDENTIAL|APIKEY|AUTH|PRIVATE|(^|_)(KEY|PAT|PWD)$|_KEY_|_DSN$|WEBHOOK|CONNECTION_STRING`)
	secretURL  = regexp.MustCompile(`://[^/\s:@]*:[^/\s@]+@`)
	// secretValue is how the makers of keys let theirs begin, and signed tokens.
	secretValue = regexp.MustCompile(`(^|[^A-Za-z0-9])((AKIA|ASIA)[A-Z2-7]{16}|gh[pousr]_\w{20}|github_pat_\w{20}|gl[a-z]{2,5}-[\w-]{16}|sk-[\w-]{20}|[sr]k_(live|test)_\w{16}|whsec_\w{16}|xox[a-z]-[\w-]{10}|xapp-\w` +
		`|AIza[\w-]{30}|ya29\.|npm_\w{20}|pypi-\w{16}|hf_\w{20}|SG\.[\w-]{16}|shp[a-z]{2}_\w{20}|do[opr]_v1_\w{20}|dp\.[a-z]+\.\w{16}|hv[sbr]\.\w{16}|eyJ[\w-]{8,}\.eyJ)|PRIVATE KEY-----`)
	oneWord = regexp.MustCompile(`^[A-Za-z0-9+/_=.~-]{24,}$`)
	hexWord = regexp.MustCompile(`^([0-9a-f]{40,}|[0-9A-F]{40,})$`)
	outside = []string{"SSH_AGENT_PID", "DBUS_SESSION_BUS_ADDRESS", "DOCKER_HOST", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "TMUX", "TMUX_PANE", "KUBECONFIG", "GNUPGHOME",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY", "NODE_OPTIONS", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV"}
)

// secret says whether a value looks like a key, whatever its name is.
func secret(v string) bool {
	if secretURL.MatchString(v) || secretValue.MatchString(v) || hexWord.MatchString(v) {
		return true
	}
	return oneWord.MatchString(v) && !strings.HasPrefix(v, "/") && random(v)
}

// random says whether one word is mixed as only a made key is: capitals, small
// letters and digits that change places all the time.
func random(v string) bool {
	class := func(c byte) int {
		switch {
		case c >= 'a' && c <= 'z':
			return 1
		case c >= 'A' && c <= 'Z':
			return 2
		case c >= '0' && c <= '9':
			return 3
		}
		return 0
	}
	var has [4]bool
	seen := map[byte]bool{}
	turns := 0
	for i := range len(v) {
		has[class(v[i])], seen[v[i]] = true, true
		if i > 0 && class(v[i]) != class(v[i-1]) {
			turns++
		}
	}
	return has[1] && has[2] && has[3] && turns*5 >= len(v)*2 && len(seen) >= 14
}

// Clean gives the environment for the agent, and the names of the secrets left out.
func (a Agent) Clean(env []string, meter string) (out, removed []string) {
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		switch {
		case k == "" || slices.Contains(outside, strings.ToUpper(k)) || a.Set[k] != "":
		case strings.HasPrefix(k, "GIT_CONFIG_") && k != "GIT_CONFIG_NOSYSTEM" && k != "GIT_CONFIG_GLOBAL" && k != "GIT_CONFIG_SYSTEM":
			// They count each other, so all go or none, and one can hold a sign-in.
			removed = append(removed, k)
		case slices.Contains(a.Keep, k), strings.HasPrefix(k, "GIT_AUTHOR_") && !secret(v): // "AUTH" is no secret there
			out = append(out, e)
		case k != "PWD" && k != "OLDPWD" && secretName.MatchString(k) || secret(v):
			removed = append(removed, k)
		default:
			out = append(out, e)
		}
	}
	for k, v := range a.Set {
		out = append(out, k+"="+v)
	}
	const here = "localhost,127.0.0.1,::1"
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		out = append(out, k+"="+meter)
	}
	out = append(out, "NO_PROXY="+here, "no_proxy="+here, "NODE_USE_ENV_PROXY=1", "TRICKDRILL_SHIELD=1")
	slices.Sort(out)
	slices.Sort(removed)
	return out, removed
}
