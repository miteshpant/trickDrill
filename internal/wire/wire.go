// Package wire is what a laptop and the server say to each other. There is
// nothing in it that could make a laptop run something.
package wire

import (
	"github.com/miteshpant/trickdrill/internal/reach"
	"github.com/miteshpant/trickdrill/internal/state"
)

// MaxBatch is the most findings in one report.
const MaxBatch = 200

// MaxAgents is the most agents in one report.
const MaxAgents = 100

// JoinRequest trades a one-time code for a token.
type JoinRequest struct {
	Code    string `json:"code"`
	Machine string `json:"machine"`
	Owner   string `json:"owner,omitempty"` // counts only with a roll-out key
}

// JoinReply is the only time the token is sent.
type JoinReply struct {
	Laptop string `json:"laptop"`
	Token  string `json:"token"`
	Owner  string `json:"owner"`
	Canary string `json:"canary,omitempty"` // where a fake company API key leads
}

// Agent is one AI agent on the laptop.
type Agent struct {
	Name    string `json:"name"`
	Running int    `json:"running"`
	Asks    string `json:"asks"`
	// Reach is why it could do harm if it were tricked.
	Reach []reach.Point `json:"reach"` // null: not looked at
}

// Report is sent every minute, and at once when there is a finding.
type Report struct {
	Agents   []Agent         `json:"agents"`
	FakeKeys int             `json:"fake_keys"`
	Findings []state.Finding `json:"findings,omitempty"`
	// Mark is new for each report and After is the one before. If someone else
	// uses this laptop's token, the two no longer fit together.
	Mark  string `json:"mark,omitempty"`
	After string `json:"after,omitempty"`
	// Resting says that it was stopped on purpose.
	Resting bool   `json:"resting,omitempty"`
	Version string `json:"version,omitempty"`
	System  string `json:"system,omitempty"` // such as darwin/arm64
	// Canaries are hashes of the fake keys that lead to the server.
	Canaries []string `json:"canaries,omitempty"`
	// Shield is nil if it was never used there.
	Shield *Shield `json:"shield,omitempty"`
	// Refused is counted by the server, never sent.
	Refused int `json:"-"`
}

// ReportReply says the report was stored.
type ReportReply struct {
	Stored int  `json:"stored"`
	Full   int  `json:"full,omitempty"`   // not stored: over the day's limit
	Repeat bool `json:"repeat,omitempty"` // the server had this one already
	// Kinds are the newer kinds of finding that the server knows.
	Kinds []string `json:"kinds,omitempty"`
}

// Shield is what trickdrill-shield did on the laptop in 7 days, in numbers, as it wrote
// it down itself.
type Shield struct {
	Version string `json:"version"`
	Runs    int    `json:"runs"`    // agents held
	Blocked int    `json:"blocked"` // tries at addresses that were not allowed
	Policy  bool   `json:"policy"`  // the company's policy counted for the last one
}
