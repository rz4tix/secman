package scanner

import (
"fmt"
"log"
"net/url"
"path/filepath"
"regexp"
"strings"
"time"

"github.com/rz4tix/secman/internal/database"
"github.com/rz4tix/secman/internal/gitlab"
"github.com/rz4tix/secman/internal/models"
)

// ExternalSourceScanner detects external (non-company) source dependencies.
type ExternalSourceScanner struct {
db        *database.DB
client    *gitlab.Client
allowlist map[string]bool
}

// trustedRegistries lists well-known official package registries that should NOT be flagged.
var trustedRegistries = []string{
"registry.npmjs.org", "npmjs.org",
"repo1.maven.org", "repo.maven.apache.org", "maven.org",
"pypi.org", "pypi.python.org", "pythonhosted.org",
"api.nuget.org", "nuget.org", "nuget.mirror",
"proxy.golang.org", "golang.org",
"rubygems.org", "rubygems",
"crates.io",
"packagist.org", "getcomposer.org",
"github.com/actions", "github.com/orgs", "github.com/github", "github.com/microsoft",
}

var knownDevEnvPatterns = []string{
"localhost", "127.0.0.1", ".local", "docker.local", ".internal", "example.com", "test.com",
}

func NewExternalSourceScanner(db *database.DB, client *gitlab.Client) *ExternalSourceScanner {
s := &ExternalSourceScanner{
db:        db,
client:    client,
allowlist: make(map[string]bool),
}
s.loadAllowlist()
return s
}

func (s *ExternalSourceScanner) loadAllowlist() {
s.allowlist = map[string]bool{
"code.mia.gov.az": true,
"repo.mia.gov.az": true,
"git.mia.gov.az":  true,
}
rows, err := s.db.Query("SELECT host FROM external_source_allowlist")
if err != nil {
log.Printf("[ExtSource] Error loading allowlist: %v", err)
return
}
defer rows.Close()
for rows.Next() {
var host string
if err := rows.Scan(&host); err != nil {
continue
}
s.allowlist[strings.ToLower(host)] = true
}
log.Printf("[ExtSource] Loaded %d allowlist entries", len(s.allowlist))
}

func (s *ExternalSourceScanner) isAllowed(host string) bool {
host = strings.ToLower(strings.TrimSpace(host))
if s.allowlist[host] {
return true
}
for allowed := range s.allowlist {
if strings.HasSuffix(host, "."+allowed) {
return true
}
}
return false
}

func (s *ExternalSourceScanner) isTrustedRegistry(host string) bool {
host = strings.ToLower(strings.TrimSpace(host))
for _, trusted := range trustedRegistries {
if host == trusted || strings.HasSuffix(host, "."+trusted) {
return true
}
}
return false
}

func (s *ExternalSourceScanner) isDevEnv(host string) bool {
host = strings.ToLower(strings.TrimSpace(host))
for _, pattern := range knownDevEnvPatterns {
if strings.Contains(host, pattern) {
return true
}
}
return false
}

func extractDomain(rawURL string) string {
rawURL = strings.TrimSpace(rawURL)
rawURL = strings.Trim(rawURL, "'\"")
if strings.Contains(rawURL, "@") && !strings.Contains(rawURL, "://") {
if parts := strings.SplitN(rawURL, "@", 2); len(parts) == 2 {
if pathParts := strings.SplitN(parts[1], ":", 2); len(pathParts) >= 1 {
return strings.ToLower(strings.TrimSpace(pathParts[0]))
}
}
}
if !strings.Contains(rawURL, "://") && strings.Count(rawURL, "/") >= 1 {
first := strings.SplitN(rawURL, "/", 2)[0]
if strings.Contains(first, ".") {
return strings.ToLower(first)
}
}
u, err := url.Parse(rawURL)
if err != nil {
return ""
}
return strings.ToLower(u.Hostname())
}

func extractOwnerFromURL(rawURL string) string {
rawURL = strings.TrimSpace(rawURL)
rawURL = strings.Trim(rawURL, "'\"")
if strings.Contains(rawURL, "@") && strings.Contains(rawURL, ":") {
if parts := strings.SplitN(rawURL, ":", 2); len(parts) == 2 {
path := strings.TrimSuffix(parts[1], ".git")
if pathParts := strings.SplitN(path, "/", 2); len(pathParts) >= 1 {
return pathParts[0]
}
}
}
if strings.Contains(rawURL, "://") {
if u, err := url.Parse(rawURL); err == nil {
pathParts := strings.Split(strings.Trim(u.Path, "/"), "/")
if len(pathParts) >= 2 {
return pathParts[0]
}
}
}
if strings.Count(rawURL, "/") >= 1 {
parts := strings.SplitN(rawURL, "/", 3)
if len(parts) >= 2 && strings.Contains(parts[0], ".") {
return parts[1]
}
}
return ""
}

func extractOwnerWithoutDomain(path string) string {
parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
if len(parts) >= 2 {
return parts[1]
}
return ""
}

// ScanExternalSources is the entry point called by the worker for external source scan jobs.
func (s *ExternalSourceScanner) ScanExternalSources(projectID int64, jobID int64, gitlabProjectID int, branch string) ([]models.ExternalSourceFinding, error) {
	return s.ScanProject(projectID, jobID, gitlabProjectID, branch)
}

func (s *ExternalSourceScanner) ScanProject(projectID int64, jobID int64, gitlabProjectID int, branch string) ([]models.ExternalSourceFinding, error) {
log.Printf("[ExtSource] Starting scan for project %d (GitLab ID: %d, branch: %s)", projectID, gitlabProjectID, branch)
s.loadAllowlist()
tree, err := s.client.GetRepositoryTree(gitlabProjectID, "", branch)
if err != nil {
return nil, fmt.Errorf("failed to get repository tree: %w", err)
}
var findings []models.ExternalSourceFinding
for _, file := range tree {
if file.Type != "blob" {
continue
}
content, err := s.client.GetFileRawContent(gitlabProjectID, file.Path, branch)
if err != nil {
continue
}
fileFindings := s.scanFile(projectID, jobID, file.Path, branch, content)
findings = append(findings, fileFindings...)
}
return findings, nil
}

func (s *ExternalSourceScanner) scanFile(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
name := filepath.Base(filePath)
switch {
case name == "go.mod":
return s.scanGoMod(projectID, jobID, filePath, branch, content)
case name == "go.sum":
return s.scanGoSum(projectID, jobID, filePath, branch, content)
case name == "package.json":
return s.scanPackageJSON(projectID, jobID, filePath, branch, content)
case name == "package-lock.json" || name == "yarn.lock":
return s.scanPackageLock(projectID, jobID, filePath, branch, content)
case strings.ToUpper(name) == "DOCKERFILE" || name == "Dockerfile":
return s.scanDockerfile(projectID, jobID, filePath, branch, content)
case name == ".gitlab-ci.yml" || name == ".gitlab-ci.yaml":
return s.scanGitlabCI(projectID, jobID, filePath, branch, content)
case name == ".gitmodules":
return s.scanGitmodules(projectID, jobID, filePath, branch, content)
case name == ".npmrc":
return s.scanNpmrc(projectID, jobID, filePath, branch, content)
case name == "pip.conf" || name == "pip.ini":
return s.scanPipConf(projectID, jobID, filePath, branch, content)
case name == "composer.json":
return s.scanComposerJSON(projectID, jobID, filePath, branch, content)
case name == "nuget.config":
return s.scanNugetConfig(projectID, jobID, filePath, branch, content)
case name == "pom.xml":
return s.scanPomXML(projectID, jobID, filePath, branch, content)
case strings.HasSuffix(name, ".gradle") || strings.HasSuffix(name, ".gradle.kts") || name == "settings.gradle":
return s.scanGradle(projectID, jobID, filePath, branch, content)
case strings.HasPrefix(name, "requirements") && (strings.HasSuffix(name, ".txt") || name == "requirements.txt"):
return s.scanRequirements(projectID, jobID, filePath, branch, content)
case name == "pyproject.toml":
return s.scanPyprojectToml(projectID, jobID, filePath, branch, content)
case strings.HasSuffix(name, ".csproj"):
return s.scanCsproj(projectID, jobID, filePath, branch, content)
default:
if strings.HasSuffix(filePath, "requirements.txt") || strings.HasSuffix(filePath, "requirements-dev.txt") {
return s.scanRequirements(projectID, jobID, filePath, branch, content)
}
return nil
}
}

// isExternalPublicGitHubOrGitLab checks if the source URL points to a public
// GitHub or GitLab repository (personal or organizational on the public platform).
// These are considered higher risk compared to company-hosted GitLab instances.
func (s *ExternalSourceScanner) isExternalPublicGitHubOrGitLab(sourceURL string) bool {
    domain := extractDomain(sourceURL)
    if domain == "" {
        return false
    }
    // Check for public GitHub and GitLab instances
    if domain == "github.com" || domain == "gitlab.com" {
        // Double-check it's not in the allowlist (e.g., company exceptions)
        if s.isAllowed(domain) {
            return false
        }
        return true
    }
    return false
}

func (s *ExternalSourceScanner) makeFinding(projectID, jobID int64, filePath, branch string, lineNum int, sourceURL, owner, sourceType, riskLevel, reason string) *models.ExternalSourceFinding {
    // Upgrade risk level from medium to high if the dependency is from a personal/public
    // GitHub or GitLab account, as these are not company-controlled.
    if s.isExternalPublicGitHubOrGitLab(sourceURL) {
        if riskLevel == "medium" {
            riskLevel = "high"
            reason = "[External Public VCS] " + reason
        }
    }
    return &models.ExternalSourceFinding{
        ProjectID:  projectID,
        ScanJobID:  jobID,
        Branch:     branch,
        FilePath:   filePath,
        LineNumber: lineNum,
        SourceURL:  sourceURL,
        Owner:      owner,
        SourceType: sourceType,
        RiskLevel:  riskLevel,
        RiskReason: reason,
    }
}

func extractURLs(line string) []string {
var urls []string
re := regexp.MustCompile(`(?:https?://|git://|git@|git\\+https?://|ssh://)[^\s"'<>]+`)
matches := re.FindAllString(line, -1)
for _, m := range matches {
m = strings.TrimRight(m, ".,;:)\"'")
urls = append(urls, m)
}
return urls
}

// isJobCancelled checks if the scan job was cancelled.
func (s *ExternalSourceScanner) isJobCancelled(jobID int64) bool {
	var status string
	query := "SELECT status FROM scan_jobs WHERE id = ?"
	if s.db.Type == "postgres" {
		query = "SELECT status FROM scan_jobs WHERE id = $1"
	}
	err := s.db.QueryRow(query, jobID).Scan(&status)
	if err != nil {
		return false
	}
	return status == "cancelled"
}

// updateJobStatus updates the scan job status.
func (s *ExternalSourceScanner) updateJobStatus(jobID int64, status string, completedAt *time.Time, errMsg string) {
	var err error
	if s.db.Type == "postgres" {
		if completedAt != nil {
			_, err = s.db.Exec(
				"UPDATE scan_jobs SET status = $1, completed_at = $2, error_message = $3 WHERE id = $4",
				status, *completedAt, errMsg, jobID)
		} else {
			_, err = s.db.Exec(
				"UPDATE scan_jobs SET status = $1, error_message = $2 WHERE id = $3",
				status, errMsg, jobID)
		}
	} else {
		if completedAt != nil {
			_, err = s.db.Exec(
				"UPDATE scan_jobs SET status = ?, completed_at = ?, error_message = ? WHERE id = ?",
				status, *completedAt, errMsg, jobID)
		} else {
			_, err = s.db.Exec(
				"UPDATE scan_jobs SET status = ?, error_message = ? WHERE id = ?",
				status, errMsg, jobID)
		}
	}
	if err != nil {
		log.Printf("[ExtSource] Error updating job %d: %v", jobID, err)
	}
}

// SeedDefaultAllowlist inserts default allowed hosts if the table is empty.
func SeedDefaultAllowlist(db *database.DB) error {
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM external_source_allowlist").Scan(&count)
	if err != nil {
		// Table may not exist yet
		return nil
	}
	if count > 0 {
		return nil
	}
	defaults := []struct{ host, label string }{
		{"code.mia.gov.az", "Internal code repository"},
		{"repo.mia.gov.az", "Internal package repository"},
	}
	for _, d := range defaults {
		if db.Type == "postgres" {
			_, err = db.Exec(
				"INSERT INTO external_source_allowlist (host, label) VALUES ($1, $2) ON CONFLICT DO NOTHING",
				d.host, d.label)
		} else {
			_, err = db.Exec(
				"INSERT OR IGNORE INTO external_source_allowlist (host, label) VALUES (?, ?)",
				d.host, d.label)
		}
		if err != nil {
			log.Printf("[ExtSource] Error seeding allowlist: %v", err)
		}
	}
	log.Printf("[ExtSource] Seeded default allowlist entries")
	return nil
}

