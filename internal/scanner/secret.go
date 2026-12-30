package scanner

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/rz4tix/secman/internal/models"
	"github.com/rz4tix/secman/internal/redact"
)

// secretPattern defines a regex that detects a secret. When the pattern has a
// capture group, group 1 is the secret itself; otherwise the whole match is.
type secretPattern struct {
	Name       string
	Pattern    *regexp.Regexp
	Severity   models.Severity
	ConfigOnly bool // applies only to key=value configuration files
}

var secretPatterns = []secretPattern{
	{
		Name:     "AWS Access Key",
		Pattern:  regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "AWS Secret Key",
		Pattern:  regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['"]([A-Za-z0-9\/+=]{40})['"]`),
		Severity: models.SeverityCritical,
	},
	{
		Name:     "Private SSH Key",
		Pattern:  regexp.MustCompile(`-----BEGIN[ A-Z0-9]*PRIVATE\s*KEY(?:\s+BLOCK)?-----`),
		Severity: models.SeverityCritical,
	},
	{
		Name:     "GitHub Token",
		Pattern:  regexp.MustCompile(`(?i)(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{50,})`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "GitLab Token",
		Pattern:  regexp.MustCompile(`(?i)(?:glpat-|glptt-)[A-Za-z0-9\-_]{20,}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Slack Token",
		Pattern:  regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z\-]{10,}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Generic API Key",
		Pattern:  regexp.MustCompile(`(?i)(?:api[_-]?key|apikey)\s*[:=]\s*['"]([A-Za-z0-9_\-]{16,})['"]`),
		Severity: models.SeverityMedium,
	},
	{
		Name:     "Password",
		Pattern:  regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"]{6,})['"]`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "JWT Token",
		Pattern:  regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`),
		Severity: models.SeverityMedium,
	},
	{
		Name:     "Google Service Account",
		Pattern:  regexp.MustCompile(`"type":\s*"service_account"`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Authorization Header",
		Pattern:  regexp.MustCompile(`(?i)Authorization:\s*(?:Basic|Bearer)\s+([A-Za-z0-9_\-\.=+\/]{10,})`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Connection String",
		Pattern:  regexp.MustCompile(`(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|rediss|amqps?|https?|git)://[^\s'"/:@]*:([^\s'"/]+)@[^\s'"]+`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Heroku API Key",
		Pattern:  regexp.MustCompile(`(?i)heroku[a-z_]*key\s*[:=]\s*['"]([A-Za-z0-9\-]{20,})['"]`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Slack Webhook URL",
		Pattern:  regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Generic Secret",
		Pattern:  regexp.MustCompile(`(?i)(?:secret|token|key|pass|credential)\s*[:=]\s*['"]([A-Za-z0-9_\-\.\/+=]{20,})['"]`),
		Severity: models.SeverityMedium,
	},
	{
		Name:       "Unquoted Secret",
		Pattern:    regexp.MustCompile(`(?i)^\s*(?:export\s+)?[A-Z0-9_.\-]*(?:password|passwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key)[A-Z0-9_.\-]*\s*=\s*([^\s'"#;]{8,})`),
		Severity:   models.SeverityMedium,
		ConfigOnly: true,
	},
}

// secretFileExtensions lists file extensions to scan for secrets.
var secretFileExtensions = map[string]bool{
	".go": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true,
	".py": true, ".rb": true, ".java": true, ".scala": true, ".kt": true, ".php": true, ".cs": true,
	".swift": true, ".rs": true, ".c": true, ".cpp": true, ".h": true,
	".yml": true, ".yaml": true, ".json": true, ".toml": true, ".xml": true, ".env": true,
	".sh": true, ".bash": true, ".zsh": true, ".ps1": true, ".sql": true,
	".config": true, ".ini": true, ".cfg": true, ".conf": true, ".properties": true,
	".tf": true, ".tfvars": true, ".gradle": true, ".pem": true, ".key": true, ".ppk": true,
}

// commonSecretFiles lists filenames likely to contain secrets.
var commonSecretFiles = map[string]bool{
	"credentials.json": true, "service-account.json": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true, "id_rsa.pub": true,
	".netrc": true, ".npmrc": true, ".pypirc": true, ".htpasswd": true, ".git-credentials": true,
	".dockercfg": true, ".dockerconfigjson": true, "dockerfile": true, "jenkinsfile": true,
}

// shouldScanForSecrets reports whether a file, given by its base name, is
// checked for secrets.
func shouldScanForSecrets(name string) bool {
	lower := strings.ToLower(name)
	// .env, .env.local, .env.production, .envrc and so on
	if strings.HasPrefix(lower, ".env") {
		return true
	}
	return commonSecretFiles[lower] || secretFileExtensions[path.Ext(lower)]
}

func isConfigFile(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".env") {
		return true
	}
	switch path.Ext(lower) {
	case ".env", ".properties", ".ini", ".cfg", ".conf", ".toml":
		return true
	}
	return false
}

var placeholderMarkers = []string{"your-", "your_", "xxxx", "***", "example", "sample", "changeme", "change-me", "placeholder"}

// A value that only names a variable, such as ${DB_PASSWORD} or %TOKEN%.
var variableReference = regexp.MustCompile(`^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|\{\{.*\}\}|<.*>|\$\(.*\))$`)

// Settings such as TOKEN_TTL=604800 or SECRET_PATH=/run/secrets/db.
var notASecret = regexp.MustCompile(`^(?:\d+[smhd]?|true|false|\.?\.?/.*|.*://.*)$`)

// isPlaceholder reports whether a matched value is clearly not a real secret.
// Only the value is examined, so text elsewhere on the line cannot hide it.
func isPlaceholder(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range placeholderMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return variableReference.MatchString(value)
}

// A file that would produce more findings than this is noise or an attempt to
// flood the database.
const maxFindingsPerFile = 100

// findSecrets returns a finding for each secret in a file. The secret itself is
// not included: the description holds a mask, and fingerprint identifies it.
// truncated reports that the file holds more than maxFindingsPerFile of them.
func findSecrets(filePath string, content []byte, fingerprint func(...string) string) (findings []models.Finding, truncated bool) {
	if bytes.IndexByte(content[:min(len(content), 8000)], 0) >= 0 {
		return nil, false // binary file
	}
	configFile := isConfigFile(path.Base(filePath))

	occurrences := map[string]int{}
	for lineNum, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSuffix(line, "\r")
		for _, pattern := range secretPatterns {
			if pattern.ConfigOnly && !configFile {
				continue
			}
			for _, match := range pattern.Pattern.FindAllStringSubmatch(line, -1) {
				value := match[0]
				if len(match) > 1 {
					value = match[1]
				}
				if isPlaceholder(value) || (pattern.ConfigOnly && notASecret.MatchString(value)) {
					continue
				}
				if len(findings) >= maxFindingsPerFile {
					return findings, true
				}
				key := pattern.Name + "\x00" + value
				occurrences[key]++
				findings = append(findings, models.Finding{
					Type:     findingSecret,
					Severity: pattern.Severity,
					Title:    fmt.Sprintf("Hardcoded %s", pattern.Name),
					Description: fmt.Sprintf("Found potential %s in %s at line %d (value: %s)",
						pattern.Name, filePath, lineNum+1, redact.Mask(value)),
					FilePath:   filePath,
					LineNumber: lineNum + 1,
					Status:     models.FindingStatusOpen,
					Fingerprint: fingerprint(findingSecret, pattern.Name, filePath, value,
						strconv.Itoa(occurrences[key])),
				})
			}
		}
	}

	return findings, false
}
