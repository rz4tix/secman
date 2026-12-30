// Package redact removes secret values from text before it is stored.
package redact

import (
	"regexp"
	"strings"
)

var urlCredentials = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s'"]+@`)

var (
	// A URL that has a query string. A "#ref" after it is left alone, because it
	// says which version of a dependency is used.
	urlWithQuery = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s'"?#]*\?[^\s'"#]*`)
	queryValue   = regexp.MustCompile(`=[^&]+`)
	// Chat and automation webhooks are secrets as a whole: whoever holds the
	// address can use it. The group is kept, the rest of the path is not.
	webhookURL = regexp.MustCompile(`(?i)\b(https?://(?:[^/\s'"]*@)?(?:` +
		`hooks\.slack\.com(?::\d+)?/[a-z]+/|` +
		`(?:[a-z]+\.)?discord(?:app)?\.com(?::\d+)?/api/(?:v\d+/)?webhooks/|` +
		`api\.telegram\.org(?::\d+)?/(?:file/)?bot|` +
		`[a-z0-9\-]+\.webhook\.office\.com(?::\d+)?/webhookb2/|` +
		`outlook\.office\.com(?::\d+)?/webhook/|` +
		`hooks\.zapier\.com(?::\d+)?/hooks/catch/|` +
		`maker\.ifttt\.com(?::\d+)?/trigger/[^/\s'"]+/with/key/))` +
		`[^\s'"?#]+`)
	// Tokens that are recognisable wherever they appear.
	knownToken = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}\b|github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|gl(?:pat|ptt)-[A-Za-z0-9_\-]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|bot\d{6,}:[A-Za-z0-9_\-]{30,})`)
)

// Text removes the secrets that can be recognised in free text: the user and
// password part of URLs, the values in their query strings, the paths of known
// webhooks, and tokens with a known prefix.
func Text(s string) string {
	s = urlCredentials.ReplaceAllString(s, "${1}[redacted]@")
	s = urlWithQuery.ReplaceAllStringFunc(s, func(u string) string {
		base, query, _ := strings.Cut(u, "?")
		return base + "?" + queryValue.ReplaceAllString(query, "=[redacted]")
	})
	s = webhookURL.ReplaceAllString(s, "${1}[redacted]")
	return knownToken.ReplaceAllStringFunc(s, Mask)
}

// Older scans stored the match itself: "Found potential X in f at line 3: '...'".
var storedSecret = regexp.MustCompile(`(?s)^(Found potential .*? in .*? at line \d+).*$`)

// SecretDescription rewrites the description of a stored secret finding so that
// it no longer contains any part of the secret.
func SecretDescription(description string) string {
	if storedSecret.MatchString(description) {
		return storedSecret.ReplaceAllString(description, "${1} (value redacted)")
	}
	return "Secret found (value redacted)"
}

// Prefixes that identify the kind of a token without revealing any of it.
var publicPrefix = regexp.MustCompile(`(?i)\b(AKIA|github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|glptt-|xoxb-|xoxa-|xoxp-|xoxr-|xoxs-)`)

// Mask describes a secret value without disclosing it.
func Mask(value string) string {
	if loc := publicPrefix.FindStringIndex(value); loc != nil && loc[0] == 0 {
		return value[:loc[1]] + "…[redacted]"
	}
	return "[redacted]"
}
