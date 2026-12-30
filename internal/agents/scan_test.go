package agents

import "testing"

func TestWords(t *testing.T) {
	for in, want := range map[string]string{
		"My agent": "My agent", "  a \t b\n c ": "a b c", "\x1b[31mred\x1b[0m": "31mred0m", "<b>x</b>": "bxb", "=cmd|' /C calc'!A0": "cmd C calcA0",
		"acts; (hooks), 1": "acts; (hooks), 1", "\u202eevil": "evil", "\n": "",
	} {
		if got := Words(in, 60); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
	if got := Words("ab cd", 3); got != "ab" {
		t.Errorf("cut to %q", got)
	}
}
