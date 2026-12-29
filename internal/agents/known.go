package agents

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// other is an agent whose log format is not read step by step. Its own files
// are searched for the fake keys instead.
type other struct {
	name string
	// Programs. One that starts with ? is an everyday word: it counts only if
	// one of the agent's folders is there too.
	programs string
	packages string // part of the script's path, for agents that run in node or python
	folders  string // under the home folder; an editor's extension starts with +
	marks    string // set by the agent for what it starts; & means both
}

// Programs, packages and marks are from the agents' published packages.
// Folders are from their documentation or general knowledge: a wrong one makes
// us miss something, never report something false.
var others = []other{
	{"Cursor", "cursor-agent Cursor cursor", "/cursor-agent/ /Cursor.app/", ".cursor/chats .cursor/projects", "CURSOR_AGENT CURSOR_EXTENSION_HOST_ROLE=agent-exec"},
	{"GitHub Copilot CLI", "?copilot", "/@github/copilot", ".copilot", "COPILOT_CLI COPILOT_AGENT_SESSION_ID"},
	{"GitHub Copilot in VS Code", "", "", "+github.copilot-chat", "TERM_PROGRAM=vscode&GIT_PAGER=cat"},
	{"Gemini CLI", "?gemini", "/@google/gemini-cli/", ".gemini/tmp .gemini/history", "GEMINI_CLI=1"},
	{"Antigravity", "antigravity Antigravity", "/Antigravity.app/", ".gemini/antigravity", "ANTIGRAVITY_AGENT"},
	{"OpenCode", "opencode opencode.exe", "/opencode-ai/", ".local/share/opencode", "OPENCODE=1"},
	{"Qwen Code", "?qwen", "/@qwen-code/", ".qwen", "QWEN_CODE=1"},
	{"Kimi Code", "?kimi", "/@moonshot-ai/kimi-code/ /kimi_cli/", ".kimi .kimi-code", ""},
	{"iFlow CLI", "iflow", "/@iflow-ai/", ".iflow", ""},
	{"CodeBuddy", "codebuddy codebuddy-code cbc", "/@tencent-ai/codebuddy-code/", ".codebuddy", ""},
	{"Amp", "?amp ?amp.exe", "/@sourcegraph/amp/ /@ampcode/cli/", ".local/share/amp .cache/amp/logs", "AMP_CURRENT_THREAD_ID AGENT=amp"},
	{"Crush", "?crush", "/@charmland/crush/", ".local/share/crush", "CRUSH=1 AGENT=crush AI_AGENT=crush"},
	{"Goose", "?goose ?goosed", "/Goose.app/", ".local/share/goose .local/state/goose", "AGENT=goose GOOSE_TERMINAL=1"},
	{"Aider", "aider", "/aider/", ".aider", ""},
	{"Cline", "cline", "/node_modules/cline/", ".cline +saoudrizwan.claude-dev", ""},
	{"Roo Code", "", "", "+rooveterinaryinc.roo-cline", ""},
	{"Kilo Code", "kilo kilocode", "/@kilocode/cli/", ".kilocode .local/share/kilo +kilocode.kilo-code", ""},
	{"Continue", "?cn", "/@continuedev/cli/", ".continue/sessions", ""},
	{"Factory Droid", "?droid", "/@factory/cli/ /node_modules/droid/", ".factory", ""},
	{"Auggie", "auggie", "/@augmentcode/auggie/", ".augment", "AUGMENT_AGENT"},
	{"Pi", "?pi", "/pi-coding-agent/", ".pi", "PI_CODING_AGENT"},
	{"Letta Code", "?letta", "/@letta-ai/letta-code/", ".letta", ""},
	{"Grok CLI", "?grok", "/grok-cli/", ".grok", ""},
	{"Mistral Vibe", "?vibe", "/mistral-vibe/ /mistral_vibe/", ".vibe", ""},
	{"Kiro", "kiro-cli kiro Kiro", "/Kiro.app/", ".kiro", ""},
	{"Amazon Q", "?q ?qchat", "", ".aws/amazonq .local/share/amazon-q", ""},
	{"OpenHands", "openhands", "/openhands/", ".openhands", ""},
	{"OpenClaw", "openclaw openclaw-gateway", "/node_modules/openclaw/", ".openclaw", ""},
	{"Hermes Agent", "?hermes", "/hermes-agent/", ".hermes", ""},
	{"Open Interpreter", "?interpreter", "/open-interpreter/ /interpreter/terminal_interface/", ".config/open-interpreter", ""},
	{"gptme", "gptme", "/gptme/", ".local/share/gptme", ""},
	{"mini-SWE-agent", "mini-swe-agent ?mini", "/minisweagent/", ".config/mini-swe-agent", ""},
	{"Plandex", "?plandex ?pdx", "", ".plandex-home-v2 .plandex-home", ""},
	{"Devin", "?devin", "", ".devin", ""},
	{"Windsurf", "windsurf Windsurf", "/Windsurf.app/", ".codeium/windsurf", ""},
	{"Trae", "trae Trae", "/Trae.app/", ".trae", ""},
	{"Zed agent", "", "", "", "TERM_PROGRAM=zed&PAGER=cat"},
	{"Claude desktop app", "claude-desktop", "/Claude.app/ /AnthropicClaude/ /WindowsApps/Claude_", "", "CLAUDE_CODE_IS_COWORK"},
	{"ChatGPT desktop app", "", "/ChatGPT.app/ /ChatGPT Atlas.app/", "", ""},
}

func init() {
	for _, o := range others {
		All = append(All, o.family())
	}
}

func (o other) family() Family {
	names, packages, folders := strings.Fields(o.programs), strings.Split(o.packages, " /"), strings.Fields(o.folders)
	for i := range packages {
		if packages[i] != "" && packages[i][0] != '/' {
			packages[i] = "/" + packages[i]
		}
	}
	paths := func(home string) []string {
		var out []string
		for _, f := range folders {
			if ext, ok := strings.CutPrefix(f, "+"); ok {
				base := filepath.Join(home, ".config")
				switch runtime.GOOS {
				case "darwin":
					base = filepath.Join(home, "Library", "Application Support")
				case "windows":
					base = filepath.Join(home, "AppData", "Roaming")
				}
				for _, ed := range []string{"Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf"} {
					out = append(out, filepath.Join(base, ed, "User", "globalStorage", ext))
				}
				continue
			}
			out = append(out, filepath.Join(home, f))
		}
		return slices.DeleteFunc(out, func(p string) bool {
			fi, err := os.Stat(p)
			return err != nil || !fi.IsDir()
		})
	}
	return Family{
		Name:    o.name,
		marks:   strings.Fields(o.marks),
		folders: paths,
		Is: func(a []string) bool {
			if len(a) == 0 {
				return false
			}
			for _, p := range packages {
				if p != "" && (strings.Contains(a[0], p) || len(a) > 1 && runner(a[0]) && strings.Contains(a[1], p)) {
					return true
				}
			}
			run := []string{filepath.Base(strings.TrimPrefix(a[0], "-"))}
			if len(a) > 1 && runner(a[0]) {
				run = append(run, filepath.Base(a[1]))
			}
			for _, n := range names {
				word, common := strings.CutPrefix(n, "?")
				if !slices.Contains(run, word) {
					continue
				}
				if !common {
					return true
				}
				if home, err := os.UserHomeDir(); err == nil && len(paths(home)) > 0 {
					return true
				}
			}
			return false
		},
	}
}

// runner says whether a program runs a script named by its first argument.
func runner(p string) bool {
	b := filepath.Base(p)
	return b == "node" || b == "bun" || b == "deno" || b == "uv" || strings.HasPrefix(b, "python") || strings.HasPrefix(b, "Python")
}

// Marked names the agent whose mark is in a program's environment.
func Marked(env []string) string {
	has := func(m string) bool {
		for _, part := range strings.Split(m, "&") {
			ok := false
			for _, e := range env {
				if name, v, _ := strings.Cut(e, "="); e == part || name == part && v != "" && v != "0" {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	for _, f := range All {
		if slices.ContainsFunc(f.marks, has) {
			return f.Name
		}
	}
	for _, e := range env { // a mark some agents share
		if v, ok := strings.CutPrefix(e, "AI_AGENT="); ok && Plain(v, 1) != "" {
			return Possible(v, "")
		}
	}
	return ""
}

// Possible names an agent that is not on the list.
func Possible(program, script string) string {
	s := Plain(filepath.Base(program), 18)
	if script = Plain(filepath.Base(script), 18); script != "" && script != "." {
		s += " " + script
	}
	return "Possible AI agent (" + s + ")"
}

var aiKeys = []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GEMINI_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY",
	"OPENROUTER_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY", "AZURE_OPENAI_API_KEY", "TOGETHER_API_KEY",
	"FIREWORKS_API_KEY", "CEREBRAS_API_KEY", "MOONSHOT_API_KEY", "DASHSCOPE_API_KEY", "COHERE_API_KEY", "OLLAMA_HOST", "AWS_BEARER_TOKEN_BEDROCK"}

var aiWords = []string{"langchain", "langgraph", "crewai", "autogen", "smolagents", "llama_index", "llamaindex", "pydantic_ai", "openai-agents",
	"claude-agent-sdk", "claude_agent_sdk", "swe-agent", "sweagent", "autogpt", "babyagi", "metagpt", "browser-use", "browser_use", "deepagents"}

// Hints says whether a program has something of an AI agent about it: the
// name of an AI service's key in its environment, or an agent library in how
// it was started. That alone proves nothing.
func Hints(args, env []string) bool {
	for _, e := range env {
		if name, v, _ := strings.Cut(e, "="); v != "" && slices.Contains(aiKeys, name) {
			return true
		}
	}
	line := strings.ToLower(strings.Join(args[:min(len(args), 4)], " "))
	return slices.ContainsFunc(aiWords, func(w string) bool { return strings.Contains(line, w) })
}

var shells = []string{"sh", "bash", "zsh", "dash", "fish", "ksh", "pwsh", "cmd", "powershell"}

// Shell says whether a program is a command shell.
func Shell(program string) bool { return slices.Contains(shells, strings.ToLower(program)) }

// Host says whether a program starts shells all day because that is its job.
func Host(program string) bool {
	p := strings.ToLower(program)
	for _, h := range []string{"code", "codium", "terminal", "term", "tmux", "screen", "ssh", "login", "systemd", "launchd", "init", "docker",
		"containerd", "warp", "ghostty", "alacritty", "kitty", "konsole", "zed", "idea", "pycharm", "webstorm", "goland", "emacs", "vim", "make", "cron", "git", "explorer", "windowsterminal", "conhost", "openconsole", "svchost"} {
		if strings.HasPrefix(p, h) || strings.HasSuffix(p, "term") {
			return true
		}
	}
	return Shell(program)
}
