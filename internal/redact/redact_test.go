package redact

import (
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	token := "glpat-" + "abcdefghij0123456789"
	for in, want := range map[string]string{
		"git+https://bot:pw@host/o/r.git":             "git+https://[redacted]@host/o/r.git",
		"https://host/r.git?access_token=abc#v1.2.0":  "https://host/r.git?access_token=[redacted]#v1.2.0",
		"see 'https://u:p@host/a.tgz?k=1&s=2' here":   "see 'https://[redacted]@host/a.tgz?k=[redacted]&s=[redacted]' here",
		"git+https://host/r.git#v1.0.0":               "git+https://host/r.git#v1.0.0",
		"^4.17.20":                                    "^4.17.20",
		"Why? Because a=b.":                           "Why? Because a=b.",
		"pkg-" + token:                                "pkg-glpat-…[redacted]",
		"ghp_" + strings.Repeat("a1", 18):             "ghp_…[redacted]",
		"Secret AKIA…[redacted] in AKIAvalanche.json": "Secret AKIA…[redacted] in AKIAvalanche.json",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}
