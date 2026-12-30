package scanner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rz4tix/secman/internal/gitlab"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

// Scanner handles scanning repositories for security issues.
type Scanner struct {
	db       *database.DB
	fallback *gitlab.Client
	timeout  time.Duration
}

// DepFileInfo holds information about a parsed dependency file.
type DepFileInfo struct {
	Path      string
	Ecosystem string
}

// VulnEntry is a known vulnerable package entry.
type VulnEntry struct {
	Package    string `json:"package"`
	Ecosystem  string `json:"ecosystem"`
	MaxVersion string `json:"max_version"`
	Severity   string `json:"severity"`
	Summary    string `json:"summary"`
	CVE        string `json:"cve,omitempty"`
}

// depFilePatterns maps dependency file names to their ecosystem.
var depFilePatterns = []DepFileInfo{
	{Path: "package.json", Ecosystem: "npm"},
	{Path: "package-lock.json", Ecosystem: "npm"},
	{Path: "yarn.lock", Ecosystem: "npm"},
	{Path: "go.mod", Ecosystem: "go"},
	{Path: "go.sum", Ecosystem: "go"},
	{Path: "requirements.txt", Ecosystem: "pip"},
	{Path: "Pipfile", Ecosystem: "pip"},
	{Path: "Pipfile.lock", Ecosystem: "pip"},
	{Path: "Gemfile", Ecosystem: "rubygems"},
	{Path: "Gemfile.lock", Ecosystem: "rubygems"},
	{Path: "Cargo.toml", Ecosystem: "cargo"},
	{Path: "Cargo.lock", Ecosystem: "cargo"},
	{Path: "pom.xml", Ecosystem: "maven"},
	{Path: "build.gradle", Ecosystem: "gradle"},
	{Path: "composer.json", Ecosystem: "composer"},
	{Path: "composer.lock", Ecosystem: "composer"},
	{Path: "nuget.config", Ecosystem: "nuget"},
	{Path: "packages.config", Ecosystem: "nuget"},
}

// knownVulns is a minimal database of known vulnerable packages.
var knownVulns = []VulnEntry{
	{Package: "lodash", Ecosystem: "npm", MaxVersion: "4.17.20", Severity: "high", Summary: "Prototype Pollution in lodash", CVE: "CVE-2020-8203"},
	{Package: "axios", Ecosystem: "npm", MaxVersion: "0.21.1", Severity: "medium", Summary: "Server-Side Request Forgery in axios", CVE: "CVE-2021-3749"},
	{Package: "minimist", Ecosystem: "npm", MaxVersion: "1.2.2", Severity: "high", Summary: "Prototype Pollution in minimist", CVE: "CVE-2021-44906"},
	{Package: "node-fetch", Ecosystem: "npm", MaxVersion: "2.6.6", Severity: "medium", Summary: "URL length denial of service in node-fetch", CVE: "CVE-2022-2596"},
	{Package: "glob-parent", Ecosystem: "npm", MaxVersion: "5.1.1", Severity: "low", Summary: "Regular expression denial of service in glob-parent", CVE: "CVE-2020-28469"},
	{Package: "ansi-regex", Ecosystem: "npm", MaxVersion: "5.0.0", Severity: "medium", Summary: "Regular expression denial of service in ansi-regex", CVE: "CVE-2021-3807"},
	{Package: "nokogiri", Ecosystem: "rubygems", MaxVersion: "1.13.6", Severity: "high", Summary: "XML External Entity injection in nokogiri", CVE: "CVE-2022-29181"},
	{Package: "rack", Ecosystem: "rubygems", MaxVersion: "2.2.3", Severity: "medium", Summary: "Denial of service in Rack", CVE: "CVE-2022-30122"},
	{Package: "golang.org/x/text", Ecosystem: "go", MaxVersion: "0.3.7", Severity: "high", Summary: "Out-of-bounds read in golang.org/x/text", CVE: "CVE-2022-32149"},
	{Package: "gopkg.in/yaml.v2", Ecosystem: "go", MaxVersion: "2.2.7", Severity: "medium", Summary: "Denial of service via YAML parser", CVE: "CVE-2022-3064"},
	{Package: "requests", Ecosystem: "pip", MaxVersion: "2.28.1", Severity: "medium", Summary: "Certificate verification issue in requests", CVE: "CVE-2022-30115"},
	{Package: "urllib3", Ecosystem: "pip", MaxVersion: "1.26.12", Severity: "high", Summary: "Authentication bypass in urllib3", CVE: "CVE-2022-36016"},
}

// New creates a new Scanner.
func New(db *database.DB, client *gitlab.Client, timeout time.Duration) *Scanner {
	return &Scanner{
		db:       db,
		fallback: client,
		timeout:  timeout,
	}
}

// getClient creates a GitLab client from the database connection.
// Falls back to the provided client parameter from New() if DB has no connections.
func (s *Scanner) getClient(fallback *gitlab.Client) (*gitlab.Client, error) {
	client, err := gitlab.NewClientFromDB(s.db)
	if err == nil {
		return client, nil
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, err
}

// ScanProject scans a single project's branch by processing its files from GitLab.
func (s *Scanner) ScanProject(projectID int64, jobID int64, gitlabProjectID int, branch string) ([]models.Finding, error) {
	log.Printf("[Scanner] Starting scan for project %d (GitLab ID: %d, branch: %s)", projectID, gitlabProjectID, branch)

	// Get GitLab client from database (or fallback)
	client, err := s.getClient(s.fallback)
	if err != nil {
		s.updateJobStatus(jobID, "failed", nil, fmt.Sprintf("No GitLab client available: %v", err))
		return nil, fmt.Errorf("no GitLab client available: %w", err)
	}

	// Update job status to scanning
	s.updateJobStatus(jobID, "scanning", nil, "")

	// Check if cancelled
	if s.isJobCancelled(jobID) {
		log.Printf("[Scanner] Job %d cancelled before scanning started", jobID)
		return nil, nil
	}

	// Get repository tree at root level
	tree, err := client.GetRepositoryTree(gitlabProjectID, "", branch)
	if err != nil {
		s.updateJobStatus(jobID, "failed", nil, fmt.Sprintf("Failed to get repository tree: %v", err))
		return nil, fmt.Errorf("failed to get repository tree: %w", err)
	}

	var allFindings []models.Finding
	var depFindings []models.DependencyFinding

	// Initialize dependency scanner for extended analysis
	depScanner := NewDependencyScanner(s.db)

	// Process all files from the root tree
	fileCheckCounter := 0
	for _, file := range tree {
		if file.Type != "blob" {
			continue
		}

		// Periodic cancellation check — every 10 files
		fileCheckCounter++
		if fileCheckCounter%10 == 0 {
			if s.isJobCancelled(jobID) {
				log.Printf("[Scanner] Job %d cancelled during scan — stopping", jobID)
				now := time.Now()
				s.updateRepoStatus(projectID, "cancelled", &now)
				s.updateJobStatus(jobID, "cancelled", &now, "Cancelled by user")
				return nil, nil
			}
		}

		// Check if it's a dependency file
		depEcosystem := s.matchDepFile(file.Name)
		if depEcosystem != "" {
			findings := s.scanDependencyFile(projectID, gitlabProjectID, file.Path, depEcosystem, branch)
			allFindings = append(allFindings, findings...)

			// Also run through the dependency scanner for malicious/typosquatting checks
			content, err := client.GetFileRawContent(gitlabProjectID, file.Path, branch)
			if err == nil {
				depResults := depScanner.ScanFile(projectID, jobID, file.Path, content)
				depFindings = append(depFindings, depResults...)
			}
		}

		// Scan source code files for inline imports and suspicious dependencies
		if isSourceFile(filepath.Ext(file.Name)) {
			content, err := client.GetFileRawContent(gitlabProjectID, file.Path, branch)
			if err == nil {
				depResults := depScanner.ScanFile(projectID, jobID, file.Path, content)
				depFindings = append(depFindings, depResults...)
			}
		}

		// Scan for secrets in files
		findings := s.scanForSecrets(projectID, gitlabProjectID, file.Name, file.Path, branch)
		allFindings = append(allFindings, findings...)
	}

	// Also check common dependency lock files
	for _, dep := range depFilePatterns {
		if containsLockFile(tree, dep.Path) {
			content, err := client.GetFileRawContent(gitlabProjectID, dep.Path, branch)
			if err != nil {
				continue
			}
			parseFindings := s.parseDepFile(projectID, dep.Path, dep.Ecosystem, content)
			allFindings = append(allFindings, parseFindings...)

			// Also run dependency scanner on it
			depResults := depScanner.ScanFile(projectID, jobID, dep.Path, content)
			depFindings = append(depFindings, depResults...)
		}
	}

	// Delete old findings for this project + branch before inserting fresh ones
	if err := s.deleteFindingsByProjectAndBranch(projectID, branch); err != nil {
		log.Printf("[Scanner] Error deleting old findings: %v", err)
	}
	// Insert findings into database
	for i := range allFindings {
		allFindings[i].ProjectID = projectID
		allFindings[i].Branch = branch
	}

	if err := s.insertFindings(allFindings); err != nil {
		log.Printf("[Scanner] Error inserting findings: %v", err)
	}

	// Delete old dependency findings for this scan job before inserting fresh ones
	if err := s.deleteDependencyFindingsByJob(jobID); err != nil {
		log.Printf("[Scanner] Error deleting old dependency findings: %v", err)
	}
	// Insert dependency findings
	if err := depScanner.InsertDependencyFindings(depFindings); err != nil {
		log.Printf("[Scanner] Error inserting dependency findings: %v", err)
	}

	// Update repository scan status
	now := time.Now()
	s.updateRepoStatus(projectID, "completed", &now)
	s.updateJobStatus(jobID, "completed", &now, "")

	log.Printf("[Scanner] Completed scan for project %d: %d findings", projectID, len(allFindings))
	return allFindings, nil
}

// matchDepFile checks if a filename matches a known dependency file pattern.
func (s *Scanner) matchDepFile(filename string) string {
	for _, dep := range depFilePatterns {
		if strings.HasSuffix(filename, dep.Path) || filename == dep.Path {
			return dep.Ecosystem
		}
	}
	return ""
}

// scanDependencyFile scans a specific dependency file for vulnerabilities.
func (s *Scanner) scanDependencyFile(projectID int64, gitlabProjectID int, filePath, ecosystem, branch string) []models.Finding {
	client, err := s.getClient(s.fallback)
	if err != nil {
		return nil
	}
	content, err := client.GetFileRawContent(gitlabProjectID, filePath, branch)
	if err != nil {
		return nil
	}
	return s.parseDepFile(projectID, filePath, ecosystem, content)
}

// parseDepFile parses dependency file content and checks against known vulnerabilities.
func (s *Scanner) parseDepFile(projectID int64, filePath, ecosystem string, content []byte) []models.Finding {
	if len(content) == 0 {
		return nil
	}

	var findings []models.Finding

	switch ecosystem {
	case "npm":
		findings = s.parseNPM(filePath, content)
	case "go":
		findings = s.parseGoMod(filePath, content)
	case "pip":
		findings = s.parseRequirements(filePath, content)
	case "rubygems":
		findings = s.parseGemfile(filePath, content)
	default:
		findings = s.parseGeneric(filePath, ecosystem, content)
	}

	return findings
}

// parseNPM parses package.json for dependencies.
func (s *Scanner) parseNPM(filePath string, content []byte) []models.Finding {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(content, &pkg); err != nil {
		return nil
	}

	var findings []models.Finding
	allDeps := make(map[string]string)
	for k, v := range pkg.Dependencies {
		allDeps[k] = v
	}
	for k, v := range pkg.DevDependencies {
		allDeps[k] = v
	}

	for name, version := range allDeps {
		cleanVer := strings.TrimLeft(version, "^~>=<! ")
		for _, vuln := range knownVulns {
			if vuln.Ecosystem != "npm" {
				continue
			}
			if strings.EqualFold(name, vuln.Package) {
				if compareVersions(cleanVer, vuln.MaxVersion) <= 0 {
					findings = append(findings, models.Finding{
						Type:        "vulnerable_dependency",
						Severity:    models.Severity(vuln.Severity),
						Title:       fmt.Sprintf("%s: %s", vuln.CVE, vuln.Summary),
						Description: fmt.Sprintf("Package %s@%s in %s is vulnerable. Fixed in version %s.", name, version, filePath, vuln.MaxVersion),
						FilePath:    filePath,
						Status:      models.FindingStatusOpen,
					})
				}
			}
		}
	}
	return findings
}

// parseGoMod parses go.mod for dependencies.
func (s *Scanner) parseGoMod(filePath string, content []byte) []models.Finding {
	var findings []models.Finding
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "require (") || strings.HasPrefix(line, "require ") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			name := parts[0]
			version := strings.TrimSuffix(parts[len(parts)-1], "// indirect")
			version = strings.TrimSpace(version)
			for _, vuln := range knownVulns {
				if vuln.Ecosystem != "go" {
					continue
				}
				if strings.Contains(name, vuln.Package) {
					if compareVersions(version, vuln.MaxVersion) <= 0 {
						findings = append(findings, models.Finding{
							Type:        "vulnerable_dependency",
							Severity:    models.Severity(vuln.Severity),
							Title:       fmt.Sprintf("%s: %s", vuln.CVE, vuln.Summary),
							Description: fmt.Sprintf("Package %s@%s in %s is vulnerable. Fixed in version %s.", name, version, filePath, vuln.MaxVersion),
							FilePath:    filePath,
							Status:      models.FindingStatusOpen,
						})
					}
				}
			}
		}
	}
	return findings
}

// parseRequirements parses pip requirements.txt.
func (s *Scanner) parseRequirements(filePath string, content []byte) []models.Finding {
	var findings []models.Finding
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		parts := strings.SplitN(line, "==", 2)
		if len(parts) == 2 {
			name := strings.TrimSpace(parts[0])
			version := strings.TrimSpace(parts[1])
			for _, vuln := range knownVulns {
				if vuln.Ecosystem != "pip" {
					continue
				}
				if strings.EqualFold(name, vuln.Package) {
					if compareVersions(version, vuln.MaxVersion) <= 0 {
						findings = append(findings, models.Finding{
							Type:        "vulnerable_dependency",
							Severity:    models.Severity(vuln.Severity),
							Title:       fmt.Sprintf("%s: %s", vuln.CVE, vuln.Summary),
							Description: fmt.Sprintf("Package %s@%s in %s is vulnerable. Fixed in version %s.", name, version, filePath, vuln.MaxVersion),
							FilePath:    filePath,
							Status:      models.FindingStatusOpen,
						})
					}
				}
			}
		}
	}
	return findings
}

// parseGemfile parses Gemfile for dependencies.
func (s *Scanner) parseGemfile(filePath string, content []byte) []models.Finding {
	var findings []models.Finding
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "gem ") {
			parts := strings.Split(line, ",")
			if len(parts) >= 1 {
				name := strings.Trim(strings.TrimPrefix(parts[0], "gem "), "'\" ")
				version := ""
				if len(parts) >= 2 {
					version = strings.Trim(strings.TrimPrefix(parts[1], "'"), "'\" ")
				}
				for _, vuln := range knownVulns {
					if vuln.Ecosystem != "rubygems" {
						continue
					}
					if strings.EqualFold(name, vuln.Package) && version != "" {
						if compareVersions(version, vuln.MaxVersion) <= 0 {
							findings = append(findings, models.Finding{
								Type:        "vulnerable_dependency",
								Severity:    models.Severity(vuln.Severity),
								Title:       fmt.Sprintf("%s: %s", vuln.CVE, vuln.Summary),
								Description: fmt.Sprintf("Gem %s (%s) in %s is vulnerable. Fixed in version %s.", name, version, filePath, vuln.MaxVersion),
								FilePath:    filePath,
								Status:      models.FindingStatusOpen,
							})
						}
					}
				}
			}
		}
	}
	return findings
}

// parseGeneric performs basic line-level scanning for any dep file.
func (s *Scanner) parseGeneric(filePath, ecosystem string, content []byte) []models.Finding {
	var findings []models.Finding
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			name := parts[0]
			version := parts[len(parts)-1]
			for _, vuln := range knownVulns {
				if vuln.Ecosystem != ecosystem {
					continue
				}
				if strings.Contains(strings.ToLower(name), strings.ToLower(vuln.Package)) {
					if compareVersions(version, vuln.MaxVersion) <= 0 {
						findings = append(findings, models.Finding{
							Type:        "vulnerable_dependency",
							Severity:    models.Severity(vuln.Severity),
							Title:       fmt.Sprintf("%s: %s", vuln.CVE, vuln.Summary),
							Description: fmt.Sprintf("Package %s@%s in %s is vulnerable. Fixed in version %s.", name, version, filePath, vuln.MaxVersion),
							FilePath:    filePath,
							Status:      models.FindingStatusOpen,
						})
					}
				}
			}
		}
	}
	return findings
}

// containsLockFile checks if a lock file exists in the tree.
func containsLockFile(tree []gitlab.FileInfo, name string) bool {
	for _, f := range tree {
		if f.Name == name && f.Type == "blob" {
			return true
		}
	}
	return false
}

// compareVersions compares two semver-ish versions. Returns -1 if v1 < v2, 0 if equal, 1 if v1 > v2.
func compareVersions(v1, v2 string) int {
	v1 = strings.TrimLeft(v1, "^~>=<! ")
	v2 = strings.TrimLeft(v2, "^~>=<! ")

	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")

	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}

	for i := 0; i < maxLen; i++ {
		var n1, n2 int
		fmt.Sscanf(partOrZero(parts1, i), "%d", &n1)
		fmt.Sscanf(partOrZero(parts2, i), "%d", &n2)
		if n1 < n2 {
			return -1
		}
		if n1 > n2 {
			return 1
		}
	}
	return 0
}

func partOrZero(parts []string, idx int) string {
	if idx < len(parts) {
		re := regexp.MustCompile(`^(\d+)`)
		m := re.FindString(parts[idx])
		if m != "" {
			return m
		}
		return "0"
	}
	return "0"
}

// isJobCancelled checks if a scan job has been cancelled.
func (s *Scanner) isJobCancelled(jobID int64) bool {
	var status string
	err := s.db.QueryRow("SELECT status FROM scan_jobs WHERE id = $1", jobID).Scan(&status)
	if err != nil {
		return false
	}
	return status == "cancelled"
}

// updateJobStatus updates the status of a scan job.
func (s *Scanner) updateJobStatus(jobID int64, status string, completedAt *time.Time, errMsg string) {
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
		log.Printf("[Scanner] Error updating job %d: %v", jobID, err)
	}
}

// updateRepoStatus updates the scan status of a repository record.
func (s *Scanner) updateRepoStatus(projectID int64, status string, lastScannedAt *time.Time) {
	var err error
	if s.db.Type == "postgres" {
		_, err = s.db.Exec(
			"UPDATE repositories SET scan_status = $1, last_scanned_at = $2, updated_at = CURRENT_TIMESTAMP WHERE project_id = $3",
			status, lastScannedAt, projectID)
	} else {
		_, err = s.db.Exec(
			"UPDATE repositories SET scan_status = ?, last_scanned_at = ?, updated_at = CURRENT_TIMESTAMP WHERE project_id = ?",
			status, lastScannedAt, projectID)
	}
	if err != nil {
		log.Printf("[Scanner] Error updating repo status for project %d: %v", projectID, err)
	}
}

// deleteFindingsByProjectAndBranch removes all findings for a project+branch before a fresh scan.
func (s *Scanner) deleteFindingsByProjectAndBranch(projectID int64, branch string) error {
	var err error
	if s.db.Type == "postgres" {
		_, err = s.db.Exec(
			`DELETE FROM findings WHERE project_id = $1 AND branch = $2`,
			projectID, branch,
		)
	} else {
		_, err = s.db.Exec(
			`DELETE FROM findings WHERE project_id = ? AND branch = ?`,
			projectID, branch,
		)
	}
	if err != nil {
		log.Printf("[Scanner] Error deleting existing findings for project %d branch %s: %v", projectID, branch, err)
		return err
	}
	return nil
}

// deleteDependencyFindingsByJob removes all dependency findings for a scan job before inserting fresh ones.
func (s *Scanner) deleteDependencyFindingsByJob(jobID int64) error {
	var err error
	if s.db.Type == "postgres" {
		_, err = s.db.Exec(
			`DELETE FROM dependency_findings WHERE scan_job_id = $1`,
			jobID,
		)
	} else {
		_, err = s.db.Exec(
			`DELETE FROM dependency_findings WHERE scan_job_id = ?`,
			jobID,
		)
	}
	if err != nil {
		log.Printf("[Scanner] Error deleting existing dependency findings for job %d: %v", jobID, err)
		return err
	}
	return nil
}

// insertFindings inserts findings into the database.
func (s *Scanner) insertFindings(findings []models.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	for _, f := range findings {
		var depID interface{}
		if f.DependencyID != nil {
			depID = *f.DependencyID
		}
		var err error
		if s.db.Type == "postgres" {
			_, err = s.db.Exec(
				`INSERT INTO findings (project_id, dependency_id, type, severity, title, description, file_path, line_number, branch, status)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
 ON CONFLICT DO NOTHING`,
				f.ProjectID, depID, f.Type, f.Severity, f.Title, f.Description, f.FilePath, f.LineNumber, f.Branch, f.Status,
			)
		} else {
			_, err = s.db.Exec(
				`INSERT OR IGNORE INTO findings (project_id, dependency_id, type, severity, title, description, file_path, line_number, branch, status)
 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				f.ProjectID, depID, f.Type, f.Severity, f.Title, f.Description, f.FilePath, f.LineNumber, f.Branch, f.Status,
			)
		}
		if err != nil {
			log.Printf("[Scanner] Error inserting finding: %v", err)
		}
	}
	return nil
}
