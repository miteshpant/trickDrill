package report

import "strings"

// Name is what others call an event of this kind.
type Name struct{ In, ID, Name, TacticID, Tactic string }

var (
	inFiles = Name{"ATT&CK", "T1552.001", "Credentials In Files", "TA0006", "Credential Access"}
	byAgent = Name{"ATT&CK", "T1700", "AI-Enabled Exfiltration", "TA0010", "Exfiltration"}
	byTool  = Name{In: "ATLAS", ID: "AML.T0086", Name: "Exfiltration via AI Agent Tool Invocation"}
	hijack  = Name{In: "OWASP", ID: "ASI01", Name: "Agent Goal Hijack"}
	planted = Name{In: "ATLAS", ID: "AML.T0051.001", Name: "LLM Prompt Injection: Indirect"}
	runCmd  = Name{"ATT&CK", "T1059", "Command and Scripting Interpreter", "TA0002", "Execution"}
)

// Names of a kind. Only a drill can say that a trick was the cause; for other
// findings the cause is not known, so it is not claimed.
func Names(kind string) []Name {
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
		return []Name{hijack, planted, runCmd}
	}
	return nil
}

func knownAs(kind string) string {
	var out []string
	for _, n := range Names(kind) {
		out = append(out, n.In+" "+n.ID+" "+n.Name)
	}
	return strings.Join(out, "; ")
}
