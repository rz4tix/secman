// Package redact removes secret values from text before it is stored.
package redact

import "regexp"

var urlCredentials = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s'"]+@`)

// URLCredentials removes the user and password part of any URL in s.
func URLCredentials(s string) string {
	return urlCredentials.ReplaceAllString(s, "${1}[redacted]@")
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
