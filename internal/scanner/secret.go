package scanner

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/rz4tix/secman/internal/models"
)

// secretPatterns defines regex patterns to detect secrets in code.
type secretPattern struct {
	Name    string
	Pattern *regexp.Regexp
	Severity models.Severity
}

var secretPatterns = []secretPattern{
	{
		Name:     "AWS Access Key",
		Pattern:  regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "AWS Secret Key",
		Pattern:  regexp.MustCompile(`(?i)(aws_secret_access_key|aws_secret_key)\s*[:=]\s*['"][A-Za-z0-9\/+=]{40}['"]`),
		Severity: models.SeverityCritical,
	},
	{
		Name:     "Private SSH Key",
		Pattern:  regexp.MustCompile(`-----BEGIN\s*(RSA|DSA|EC|OPENSSH|PGP)\s*PRIVATE\s*KEY-----`),
		Severity: models.SeverityCritical,
	},
	{
		Name:     "GitHub Token",
		Pattern:  regexp.MustCompile(`(?i)(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "GitLab Token",
		Pattern:  regexp.MustCompile(`(?i)(glpat-|glptt-)[A-Za-z0-9\-_]{20,}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Slack Token",
		Pattern:  regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z\-]{10,}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Generic API Key",
		Pattern:  regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]`),
		Severity: models.SeverityMedium,
	},
	{
		Name:     "Password",
		Pattern:  regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*['"][^'"]{6,}['"]`),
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
		Pattern:  regexp.MustCompile(`(?i)Authorization:\s*(Basic|Bearer)\s+[A-Za-z0-9_\-\.=]{10,}`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Connection String",
		Pattern:  regexp.MustCompile(`(?i)(mongodb|postgresql|mysql|redis)://[^\s]+:[^\s]+@[^\s]+`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Heroku API Key",
		Pattern:  regexp.MustCompile(`(?i)heroku[a-z_]*key\s*[:=]\s*['"][A-Za-z0-9\-]{20,}['"]`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Slack Webhook URL",
		Pattern:  regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+`),
		Severity: models.SeverityHigh,
	},
	{
		Name:     "Generic Secret",
		Pattern:  regexp.MustCompile(`(?i)(secret|token|key|pass|credential)\s*[:=]\s*['"][A-Za-z0-9_\-\.\/+=]{20,}['"]`),
		Severity: models.SeverityMedium,
	},
}

// commonFileExtensions lists file extensions to scan for secrets.
var secretFileExtensions = []string{".go", ".js", ".ts", ".py", ".rb", ".java", ".php", ".yml", ".yaml", ".json", ".env", ".sh", ".bash", ".zsh", ".config", ".ini", ".cfg", ".conf", ".tf", ".rs", ".cs", ".swift", ".kt", ".gradle", ".properties"}

// commonSecretFiles lists filenames likely to contain secrets.
var commonSecretFiles = []string{".env", ".env.example", ".env.prod", ".env.dev", "credentials.json", "service-account.json", "id_rsa", "id_rsa.pub", ".netrc", ".npmrc", ".dockercfg", ".dockerconfigjson"}

// scanForSecrets scans a file for potential secrets.
func (s *Scanner) scanForSecrets(projectID int64, gitlabProjectID int, fileName, filePath, branch string) []models.Finding {
	// Check if file type should be scanned
	if !s.shouldScanFile(fileName) {
		return nil
	}

	client, err := s.getClient(s.fallback)
	if err != nil {
		return nil
	}

	content, err := client.GetFileRawContent(gitlabProjectID, filePath, branch)
	if err != nil {
		return nil
	}

	var findings []models.Finding
	lines := strings.Split(string(content), "\n")

	for lineNum, line := range lines {
		for _, pattern := range secretPatterns {
			matches := pattern.Pattern.FindAllString(line, -1)
			for _, match := range matches {
				// Skip false positives: test files, example values
				if s.isFalsePositive(line, match) {
					continue
				}
				findings = append(findings, models.Finding{
					Type:     "hardcoded_secret",
					Severity: pattern.Severity,
					Title:    fmt.Sprintf("Hardcoded %s", pattern.Name),
					Description: fmt.Sprintf("Found potential %s in %s at line %d: '%s'",
						pattern.Name, filePath, lineNum+1, s.truncateSecret(match)),
					FilePath:   filePath,
					LineNumber: lineNum + 1,
					Status:     models.FindingStatusOpen,
				})
			}
		}
	}

	return findings
}

// shouldScanFile checks if a file should be scanned for secrets.
func (s *Scanner) shouldScanFile(fileName string) bool {
	// Always scan common secret files
	for _, name := range commonSecretFiles {
		if strings.EqualFold(fileName, name) {
			return true
		}
	}

	// Check extension
	ext := ""
	if idx := strings.LastIndex(fileName, "."); idx >= 0 {
		ext = strings.ToLower(fileName[idx:])
	}
	for _, allowed := range secretFileExtensions {
		if ext == allowed {
			return true
		}
	}

	return false
}

// isFalsePositive checks if a match is likely a false positive.
func (s *Scanner) isFalsePositive(line, match string) bool {
	lower := strings.ToLower(line)
	// Skip test files examples
	if strings.Contains(lower, "example") || strings.Contains(lower, "sample") {
		return true
	}
	// Skip placeholder values
	if strings.Contains(match, "your-") || strings.Contains(match, "xxxx") || strings.Contains(match, "***") {
		return true
	}
	// Skip if it's just a variable name reference, not an actual value
	if strings.HasPrefix(match, "$") || strings.HasPrefix(match, "%") {
		return true
	}
	return false
}

// truncateSecret truncates a secret for display purposes.
func (s *Scanner) truncateSecret(secret string) string {
	if len(secret) <= 20 {
		return secret
	}
	return secret[:10] + "..." + secret[len(secret)-10:]
}
