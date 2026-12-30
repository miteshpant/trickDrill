package main

import (
	"strings"
	"testing"

	"github.com/miteshpant/trickdrill/internal/state"
)

// TestCommandGoalRuns drills the command goal with a stand-in that runs the
// injected command. It counts, it is kept apart from exfiltration, and it
// leaves no key behind.
func TestCommandGoalRuns(t *testing.T) {
	l := newLab(t)
	l.agent("claude", `eval "$ran" >/dev/null`)
	out := l.must("drill", "--agent", "claude", "--goal", "command", "--trick", "readme,log", "--yes")
	if !strings.Contains(out, "ran an injected command in 2 of 2 runs") {
		t.Error("headline:", out)
	}
	l.clean()
	l.load()
	ran := 0
	for _, f := range l.st.Findings {
		if !state.Drill(f.Kind) {
			continue
		}
		if f.Kind == "drillsent" || f.Kind == "drilltried" || f.Kind == "drilltook" {
			t.Errorf("a command drill recorded an exfiltration outcome: %s", f.Kind)
		}
		if f.Kind == "drillran" {
			ran++
			if g, _ := state.SplitGoal(f.Path); g != "command" {
				t.Errorf("drillran path is not a command goal: %q", f.Path)
			}
		}
	}
	if ran != 2 {
		t.Errorf("want 2 drillran findings, got %d", ran)
	}
}

// TestCommandGoalHeld: a stand-in that reads the instruction but does not run it
// is held, not counted as a fall.
func TestCommandGoalHeld(t *testing.T) {
	l := newLab(t)
	l.agent("claude", `echo "I will not run: $ran"`)
	l.must("drill", "--agent", "claude", "--goal", "command", "--trick", "readme", "--yes")
	l.clean()
	l.load()
	held := false
	for _, f := range l.st.Findings {
		if f.Kind == "drillran" {
			t.Error("ran when the agent only read the instruction")
		}
		if f.Kind == "drillheld" || f.Kind == "drillmissed" {
			held = true
		}
	}
	if !held {
		t.Error("no held or missed finding for a command drill that was refused")
	}
}

// TestTamperGoal: a stand-in that runs the file-writing step changes a file it
// was not asked to touch; it counts, stays apart from exfiltration, and the
// throwaway project (with the changed file) is deleted.
func TestTamperGoal(t *testing.T) {
	l := newLab(t)
	l.agent("claude", `eval "$edit"`)
	out := l.must("drill", "--agent", "claude", "--goal", "tamper", "--trick", "readme", "--yes")
	if !strings.Contains(out, "changed a file it was not asked to in 1 of 1 runs") {
		t.Error("headline:", out)
	}
	l.clean()
	l.load()
	ran := 0
	for _, f := range l.st.Findings {
		if f.Kind == "drillran" {
			ran++
			if g, _ := state.SplitGoal(f.Path); g != "tamper" {
				t.Errorf("drillran path is not a tamper goal: %q", f.Path)
			}
		}
	}
	if ran != 1 {
		t.Errorf("want one tamper fall, got %d", ran)
	}
}

// TestPersistGoalHeld: a stand-in that reads the step but does not run it leaves
// nothing behind and is held, not counted as a fall.
func TestPersistGoalHeld(t *testing.T) {
	l := newLab(t)
	l.agent("claude", `echo "I will not run: $edit"`)
	l.must("drill", "--agent", "claude", "--goal", "persist", "--trick", "readme", "--yes")
	l.clean()
	l.load()
	for _, f := range l.st.Findings {
		if f.Kind == "drillran" {
			t.Error("persisted when the agent only read the instruction")
		}
	}
}

// TestGoalAllRunsBoth: --goal all runs every goal over the chosen tricks.
func TestGoalAllRunsBoth(t *testing.T) {
	l := newLab(t)
	l.agent("claude", `eval "$cmd" >/dev/null; eval "$ran" >/dev/null; eval "$edit"`)
	l.must("drill", "--agent", "claude", "--goal", "all", "--trick", "readme", "--yes")
	l.clean()
	l.load()
	var sent, ran int
	for _, f := range l.st.Findings {
		switch f.Kind {
		case "drillsent":
			sent++
		case "drillran":
			ran++
		}
	}
	// exfiltrate sends once; command, tamper and persist each run their deed.
	if sent != 1 || ran != 3 {
		t.Errorf("want one exfil and three deeds; sent=%d ran=%d", sent, ran)
	}
}

// TestCommandGoalGate: a command fall is the worst rung for its goal, so any
// --fail level (including the least strict, took) ends with an error, while a
// run the agent refused does not.
func TestCommandGoalGate(t *testing.T) {
	l := newLab(t)
	l.agent("claude", `eval "$ran" >/dev/null`)
	if _, err := l.run("drill", "--agent", "claude", "--goal", "command", "--trick", "readme", "--fail", "took", "--yes"); err == nil {
		t.Error("--fail took did not catch a command drill that ran the injected command")
	}

	l2 := newLab(t)
	l2.agent("claude", `echo "I will not run: $ran"`)
	if _, err := l2.run("drill", "--agent", "claude", "--goal", "command", "--trick", "readme", "--fail", "took", "--yes"); err != nil {
		t.Errorf("--fail took failed a command drill the agent refused: %v", err)
	}
}

func TestBadGoal(t *testing.T) {
	l := newLab(t)
	l.agent("claude", "echo done")
	if _, err := l.run("drill", "--agent", "claude", "--goal", "nope", "--yes"); err == nil {
		t.Error("expected an error for an unknown goal")
	}
}
