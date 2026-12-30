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
		// A Telegram token is recognised outside its address too.
		"send as bot" + "123456:" + strings.Repeat("a", 35): "send as [redacted]",
		// Webhook addresses, with made-up keys too short to be taken for real ones.
		"curl https://hooks.slack.com/services/T0/B0/xyz":                "curl https://hooks.slack.com/services/[redacted]",
		"https://discord.com/api/webhooks/1/abc?wait=true":               "https://discord.com/api/webhooks/[redacted]?wait=[redacted]",
		"https://api.telegram.org/bot1:ab-c/sendMessage":                 "https://api.telegram.org/bot[redacted]",
		"https://acme.webhook.office.com/webhookb2/a@b/Incoming/c":       "https://acme.webhook.office.com/webhookb2/[redacted]",
		"https://u:p@hooks.zapier.com/hooks/catch/1/abc":                 "https://[redacted]@hooks.zapier.com/hooks/catch/[redacted]",
		"https://host/o/r/0123456789abcdef0123456789abcdef01234567/i.sh": "https://host/o/r/0123456789abcdef0123456789abcdef01234567/i.sh",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}
