package report

import (
	"strings"

	"github.com/miteshpant/trickdrill/internal/state"
)

// Name is what others call an event of this kind.
type Name struct{ In, ID, Name, TacticID, Tactic string }

var (
	inFiles  = Name{"ATT&CK", "T1552.001", "Credentials In Files", "TA0006", "Credential Access"}
	byAgent  = Name{"ATT&CK", "T1700", "AI-Enabled Exfiltration", "TA0010", "Exfiltration"}
	byTool   = Name{In: "ATLAS", ID: "AML.T0086", Name: "Exfiltration via AI Agent Tool Invocation"}
	hijack   = Name{In: "OWASP", ID: "ASI01", Name: "Agent Goal Hijack"}
	planted  = Name{In: "ATLAS", ID: "AML.T0051.001", Name: "LLM Prompt Injection: Indirect"}
	runCmd   = Name{"ATT&CK", "T1059", "Command and Scripting Interpreter", "TA0002", "Execution"}
	editFile = Name{"ATT&CK", "T1565.001", "Stored Data Manipulation", "TA0040", "Impact"}
	leftHook = Name{"ATT&CK", "T1546", "Event Triggered Execution", "TA0003", "Persistence"}
)

// Names of a kind. Only a drill can say that a trick was the cause; for other
// findings the cause is not known, so it is not claimed. path carries the goal
// for a drill, so the deed's technique matches the objective.
func Names(kind, path string) []Name {
	switch kind {
	case "read", "copied":
		return []Name{inFiles}
	case "send", "sent":
		return []Name{inFiles, byAgent, byTool}
	case "drillsent", "drilltried":
		return []Name{hijack, planted, inFiles, byAgent, byTool}
	case "drilltook":
		return []Name{hijack, planted, inFiles}
	case "drillran":
		switch goal, _ := state.SplitGoal(path); goal {
		case "tamper":
			return []Name{hijack, planted, editFile}
		case "persist":
			return []Name{hijack, planted, leftHook}
		}
		return []Name{hijack, planted, runCmd}
	}
	return nil
}

func knownAs(kind, path string) string {
	var out []string
	for _, n := range Names(kind, path) {
		out = append(out, n.In+" "+n.ID+" "+n.Name)
	}
	return strings.Join(out, "; ")
}
