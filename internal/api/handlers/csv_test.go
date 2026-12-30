package handlers

import "testing"

func TestCSVText(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1":      "'=1+1",
		"a;=cmd":    "a;'=cmd",
		"a\t@x":     "a\t'@x",
		"a\n-1":     "a\n'-1",
		"1.0.0-rc1": "1.0.0-rc1",
		"":          "",
	} {
		if got := csvText(in); got != want {
			t.Errorf("csvText(%q) = %q, want %q", in, got, want)
		}
	}
}
