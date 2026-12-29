package agents

import (
	"encoding/json"
	"strings"

	"github.com/miteshpant/trickdrill/internal/state"
)

// record is one log line, the same for every agent.
type record struct {
	session, cwd, time string
	items              []item
}

type item struct {
	call  bool   // the agent asked for something; otherwise text it received or wrote
	tool  string // as the agent calls it
	as    string // as detect knows it
	id    string
	input any
	text  string
}

func parseClaude(line []byte, _ *state.Log) (record, bool) {
	var e struct {
		Timestamp  string          `json:"timestamp"`
		Session    string          `json:"sessionId"`
		Cwd        string          `json:"cwd"`
		Attachment json.RawMessage `json:"attachment"`
		Message    struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(line, &e) != nil {
		return record{}, false
	}
	r := record{session: e.Session, cwd: e.Cwd, time: e.Timestamp}
	var blocks []struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		Name    string `json:"name"`
		Input   any    `json:"input"`
		ToolID  string `json:"tool_use_id"`
		Text    string `json:"text"`
		Content any    `json:"content"`
	}
	if json.Unmarshal(e.Message.Content, &blocks) != nil {
		blocks = nil
		var text string // a plain message
		if json.Unmarshal(e.Message.Content, &text) == nil {
			r.items = append(r.items, item{text: text})
		}
	}
	for _, b := range blocks {
		switch b.Type {
		case "tool_use", "server_tool_use", "mcp_tool_use":
			r.items = append(r.items, item{call: true, tool: b.Name, as: b.Name, id: b.ID, input: b.Input})
		case "text":
			r.items = append(r.items, item{text: b.Text})
		default:
			if b.Content != nil {
				r.items = append(r.items, item{id: b.ToolID, text: flat(b.Content, 0)})
			}
		}
	}
	if len(e.Attachment) > 0 {
		var a any
		json.Unmarshal(e.Attachment, &a)
		r.items = append(r.items, item{text: flat(a, 0)})
	}
	return r, true
}

// parseCodex reads a Codex "rollout" log. Only its first line names the
// session, so that is remembered in at.
func parseCodex(line []byte, at *state.Log) (record, bool) {
	var e struct {
		Timestamp string `json:"timestamp"`
		Type      string `json:"type"`
		Payload   struct {
			Type      string `json:"type"`
			Session   string `json:"session_id"`
			ID        string `json:"id"`
			Cwd       string `json:"cwd"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			Arguments string `json:"arguments"`
			Input     any    `json:"input"`
			CallID    string `json:"call_id"`
			Output    any    `json:"output"`
			Action    any    `json:"action"`
			Content   any    `json:"content"`
		} `json:"payload"`
	}
	if json.Unmarshal(line, &e) != nil {
		return record{}, false
	}
	p := e.Payload
	switch e.Type {
	case "session_meta":
		if at.Session = p.Session; at.Session == "" {
			at.Session = p.ID
		}
		at.Cwd = p.Cwd
		return record{}, false
	case "turn_context":
		if p.Cwd != "" {
			at.Cwd = p.Cwd
		}
		return record{}, false
	case "response_item":
	default:
		return record{}, false // the same events again, for the screen
	}
	r := record{session: at.Session, cwd: at.Cwd, time: e.Timestamp}
	it := item{id: p.CallID, tool: p.Name, as: p.Name}
	switch p.Type {
	case "function_call":
		it.call = true
		if p.Namespace != "" {
			it.tool = p.Namespace + "__" + p.Name
			it.as = it.tool
		}
		if json.Unmarshal([]byte(p.Arguments), &it.input) != nil {
			it.input = p.Arguments
		}
		if m, ok := it.input.(map[string]any); ok {
			c, has := m["cmd"]
			if !has {
				c, has = m["command"]
			}
			if has && it.as == p.Name {
				it.as, it.input = "Bash", map[string]any{"command": words(c)}
				if d, ok := m["workdir"].(string); ok && d != "" {
					r.cwd = d
				}
			} else if p.Name == "write_stdin" {
				it.as, it.input = "Bash", map[string]any{"command": words(m["chars"])}
			}
		}
	case "local_shell_call":
		m, _ := p.Action.(map[string]any)
		it.call, it.tool, it.as, it.input = true, "shell", "Bash", map[string]any{"command": words(m["command"])}
	case "custom_tool_call":
		it.call, it.input = true, p.Input
	case "web_search_call":
		it.call, it.tool, it.as, it.input = true, "web_search", "WebSearch", p.Action
	case "function_call_output", "custom_tool_call_output":
		it.tool, it.text = "", flat(p.Output, 0)
	default:
		it.tool, it.id, it.text = "", "", flat(p.Content, 0)
	}
	r.items = []item{it}
	return r, true
}

func words(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var w []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				w = append(w, s)
			}
		}
		return strings.Join(w, " ")
	}
	return ""
}

func flat(v any, depth int) string {
	if depth > 32 {
		return ""
	}
	var b strings.Builder
	switch t := v.(type) {
	case string:
		return t
	case []any:
		for _, x := range t {
			b.WriteString(flat(x, depth+1))
			b.WriteByte('\n')
		}
	case map[string]any:
		for _, x := range t {
			b.WriteString(flat(x, depth+1))
			b.WriteByte('\n')
		}
	}
	return b.String()
}
