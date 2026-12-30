package scanner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/gitlab"
	"github.com/rz4tix/secman/internal/models"
)

// Finding types this scanner produces.
const (
	findingSecret     = "hardcoded_secret"
	findingVulnerable = "vulnerable_dependency"
)

// Limits on a single scan.
const (
	maxTreeEntries        = 50000
	maxFindingsPerScan    = 5000 // secrets and vulnerable dependencies are counted apart
	maxDependenciesScan   = 20000
	defaultMaxRepoSizeMiB = 500
)

// Scanner handles scanning repositories for security issues.
type Scanner struct {
	db       *database.DB
	fallback *gitlab.Client
	timeout  time.Duration // for one scan; zero means no limit
	maxBytes int64         // of file content read by one scan
	osv      *osvClient    // nil when OSV lookups are off
}

// New creates a new Scanner.
func New(db *database.DB, client *gitlab.Client, timeout time.Duration) *Scanner {
	return &Scanner{
		db:       db,
		fallback: client,
		timeout:  timeout,
		maxBytes: defaultMaxRepoSizeMiB << 20,
	}
}

// SetMaxRepoSize limits how many mebibytes of file content one scan reads.
func (s *Scanner) SetMaxRepoSize(mib int) {
	if mib > 0 {
		s.maxBytes = int64(mib) << 20
	}
}

// EnableOSV looks dependencies up in the OSV database, which sends their names
// and versions to api.osv.dev.
func (s *Scanner) EnableOSV() {
	s.osv = newOSVClient("https://api.osv.dev")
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

// scanResult collects what one scan saw.
type scanResult struct {
	findings     []models.Finding
	dependencies []models.DependencyFinding
	packages     []packageRef

	read    map[string]bool // files whose content was examined
	present map[string]bool // files in the tree; nil if the listing was cut short
	// Files in which a limit cut a check short. What an earlier scan found
	// there is kept, because it was not looked for this time.
	secretsCut      map[string]bool
	dependenciesCut map[string]bool
	notes           []string // files or checks that were skipped
	stopped         string   // why the scan ended early, if it did
	// vulnerabilities could not be fully checked, so earlier ones are kept
	keepVulnerabilities bool
}

func newScanResult() *scanResult {
	return &scanResult{read: map[string]bool{}, secretsCut: map[string]bool{}, dependenciesCut: map[string]bool{}}
}

var vendoredDirectories = map[string]bool{
	"node_modules": true, "vendor": true, "third_party": true, "bower_components": true, "dist": true, "build": true,
}

func isVendored(filePath string) bool {
	for _, dir := range strings.Split(path.Dir(filePath), "/") {
		if vendoredDirectories[dir] {
			return true
		}
	}
	return false
}

// scanOrder puts a project's own files first, shallowest first, so that a scan
// which runs out of time or size has covered what matters most.
func scanOrder(a, b gitlab.FileInfo) int {
	if av, bv := isVendored(a.Path), isVendored(b.Path); av != bv {
		if av {
			return 1
		}
		return -1
	}
	if d := strings.Count(a.Path, "/") - strings.Count(b.Path, "/"); d != 0 {
		return d
	}
	return strings.Compare(a.Path, b.Path)
}

func needsContent(name string) bool {
	return detectEcosystem(name) != "" || isSourceFile(path.Ext(name)) ||
		shouldScanForSecrets(name) || strings.HasSuffix(name, "package.json") ||
		strings.HasSuffix(name, "requirements.txt")
}

// examine runs every check on one file. A file that makes a parser fail is
// reported as an error and does not stop the scan.
func (s *Scanner) examine(r *scanResult, deps *DependencyScanner, projectID, jobID int64, filePath string, content []byte) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[Scanner] Failed on %q: %v\n%s", filePath, p, debug.Stack())
			err = fmt.Errorf("parser failed on %s", filePath)
		}
	}()

	base := path.Base(filePath)
	if len(r.dependencies) < maxDependenciesScan {
		r.dependencies = append(r.dependencies, deps.ScanFile(projectID, jobID, filePath, content)...)
	} else if detectEcosystem(base) != "" || isSourceFile(path.Ext(base)) {
		r.dependenciesCut[filePath] = true
	}
	r.packages = append(r.packages, extractPackages(filePath, content)...)
	if shouldScanForSecrets(base) {
		if len(r.findings) >= maxFindingsPerScan {
			r.secretsCut[filePath] = true
		} else {
			found, truncated := findSecrets(filePath, content, s.db.Fingerprint)
			r.findings = append(r.findings, found...)
			if truncated {
				r.secretsCut[filePath] = true
			}
		}
	}
	return nil
}

// readRepository reads and examines the files of a branch. It returns nil when
// the job was cancelled.
func (s *Scanner) readRepository(ctx context.Context, client *gitlab.Client, projectID, jobID int64, gitlabProjectID int, branch string) (*scanResult, error) {
	files, truncated, err := client.ListRepositoryFiles(gitlabProjectID, branch, maxTreeEntries)
	if err != nil {
		return nil, fmt.Errorf("failed to list repository files: %w", err)
	}
	slices.SortFunc(files, scanOrder)

	r := newScanResult()
	if truncated {
		r.stopped = fmt.Sprintf("only the first %d entries of the repository tree were listed", maxTreeEntries)
	} else {
		r.present = map[string]bool{}
		for _, f := range files {
			r.present[f.Path] = true
		}
	}

	deps := NewDependencyScanner(s.db)
	var used int64
	var tooLarge, failed int
	for i, file := range files {
		if i%10 == 0 && s.isJobCancelled(jobID) {
			return nil, nil
		}
		if ctx.Err() != nil {
			r.stopped = fmt.Sprintf("timed out after %s with %d of %d files checked", s.timeout, i, len(files))
			break
		}
		if !needsContent(path.Base(file.Path)) {
			continue
		}

		content, err := client.GetFileRawContent(gitlabProjectID, file.Path, branch)
		if errors.Is(err, gitlab.ErrTooLarge) {
			tooLarge++
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				r.stopped = fmt.Sprintf("timed out after %s with %d of %d files checked", s.timeout, i, len(files))
				break
			}
			log.Printf("[Scanner] Error reading %q: %v", file.Path, err)
			failed++
			continue
		}
		if used += int64(len(content)); used > s.maxBytes {
			r.stopped = fmt.Sprintf("reached the %d MB size limit with %d of %d files checked", s.maxBytes>>20, i, len(files))
			break
		}

		if err := s.examine(r, deps, projectID, jobID, file.Path, content); err != nil {
			failed++
			continue
		}
		r.read[file.Path] = true
	}

	if tooLarge > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d file(s) over %d MB were not checked", tooLarge, gitlab.MaxFileSize>>20))
	}
	if failed > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d file(s) could not be read", failed))
	}
	if n := len(r.secretsCut); n > 0 {
		r.notes = append(r.notes, fmt.Sprintf("not every secret was reported in %d file(s): the limit is %d a file and %d a scan",
			n, maxFindingsPerFile, maxFindingsPerScan))
	}
	if n := len(r.dependenciesCut); n > 0 {
		r.notes = append(r.notes, fmt.Sprintf("the limit of %d dependency findings was reached, %d file(s) were not checked",
			maxDependenciesScan, n))
	}
	return r, nil
}

// addVulnerabilities turns the collected packages into findings.
func (s *Scanner) addVulnerabilities(ctx context.Context, r *scanResult) {
	var matches [][]vulnerability
	if s.osv != nil && len(r.packages) > 0 {
		var err error
		if matches, err = s.osv.lookup(ctx, r.packages); err != nil {
			log.Printf("[Scanner] OSV lookup failed: %v", err)
			r.notes = append(r.notes, "the OSV lookup failed, only the built-in list was checked")
			r.keepVulnerabilities = true
			matches = nil
		}
	}
	if matches == nil {
		for _, p := range r.packages {
			matches = append(matches, matchKnown(p))
		}
	}

	added := 0
	for i, p := range r.packages {
		for _, v := range matches[i] {
			if added >= maxFindingsPerScan {
				r.notes = append(r.notes, fmt.Sprintf("only the first %d vulnerable dependencies were reported", maxFindingsPerScan))
				r.keepVulnerabilities = true
				return
			}
			added++
			advice := "No fixed version is listed."
			if v.Fixed != "" {
				advice = fmt.Sprintf("Fixed in version %s.", v.Fixed)
			}
			r.findings = append(r.findings, models.Finding{
				Type:        findingVulnerable,
				Severity:    models.Severity(v.Severity),
				Title:       fmt.Sprintf("%s: %s", v.ID, v.Summary),
				Description: fmt.Sprintf("Package %s@%s in %s is affected. %s", p.Name, p.Declared, p.File, advice),
				FilePath:    p.File,
				Status:      models.FindingStatusOpen,
				Fingerprint: s.db.Fingerprint(findingVulnerable, v.ID, p.File, p.Name),
			})
		}
	}
}

// ScanProject scans a single project's branch by processing its files from GitLab.
func (s *Scanner) ScanProject(projectID int64, jobID int64, gitlabProjectID int, branch string) ([]models.Finding, error) {
	log.Printf("[Scanner] Starting scan for project %d (GitLab ID: %d, branch: %s)", projectID, gitlabProjectID, branch)

	fail := func(err error) ([]models.Finding, error) {
		s.finish(projectID, jobID, "failed", err.Error())
		return nil, err
	}

	// Get GitLab client from database (or fallback)
	client, err := s.getClient(s.fallback)
	if err != nil {
		return fail(fmt.Errorf("no GitLab client available: %w", err))
	}

	if s.isJobCancelled(jobID) {
		log.Printf("[Scanner] Job %d cancelled before scanning started", jobID)
		return nil, nil
	}
	s.updateJobStatus(jobID, "scanning", nil, "")

	ctx := context.Background()
	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}

	r, err := s.readRepository(ctx, client.WithContext(ctx), projectID, jobID, gitlabProjectID, branch)
	if err != nil {
		return fail(err)
	}
	if r == nil || s.isJobCancelled(jobID) {
		log.Printf("[Scanner] Job %d cancelled during scan — stopping", jobID)
		s.finish(projectID, jobID, "cancelled", "Cancelled by user")
		return nil, nil
	}
	s.addVulnerabilities(ctx, r)

	if err := s.store(projectID, jobID, branch, r); err != nil {
		return fail(fmt.Errorf("failed to store results: %w", err))
	}

	// A scan that ended early is shown as failed, so it is not taken for a
	// clean result. What it did find is kept.
	status, message := "completed", strings.Join(r.notes, "; ")
	if r.stopped != "" {
		status, message = "failed", strings.Join(append([]string{r.stopped}, r.notes...), "; ")
	}
	if message != "" {
		message = "Incomplete scan: " + message
	}
	s.finish(projectID, jobID, status, message)

	log.Printf("[Scanner] Finished scan for project %d: %d findings", projectID, len(r.findings))
	return r.findings, nil
}

// finish records the outcome on both the job and the project.
func (s *Scanner) finish(projectID, jobID int64, status, message string) {
	now := time.Now()
	scanned := &now
	if status == "cancelled" {
		scanned = nil // the time of the last real scan stands
	}
	s.updateRepoStatus(projectID, status, scanned)
	s.updateJobStatus(jobID, status, &now, message)
}

// isJobCancelled checks if a scan job has been cancelled.
func (s *Scanner) isJobCancelled(jobID int64) bool {
	var status string
	err := s.db.QueryRow(s.db.Rebind("SELECT status FROM scan_jobs WHERE id = ?"), jobID).Scan(&status)
	if err != nil {
		return false
	}
	return status == "cancelled"
}

// updateJobStatus updates the status of a scan job. A cancelled job stays
// cancelled, even if the scan of it was already under way.
func (s *Scanner) updateJobStatus(jobID int64, status string, completedAt *time.Time, errMsg string) {
	_, err := s.db.Exec(
		s.db.Rebind("UPDATE scan_jobs SET status = ?, completed_at = ?, error_message = ? WHERE id = ? AND status <> 'cancelled'"),
		status, completedAt, errMsg, jobID)
	if err != nil {
		log.Printf("[Scanner] Error updating job %d: %v", jobID, err)
	}
}

// updateRepoStatus updates the scan status of a repository record.
func (s *Scanner) updateRepoStatus(projectID int64, status string, lastScannedAt *time.Time) {
	_, err := s.db.Exec(
		s.db.Rebind("UPDATE repositories SET scan_status = ?, last_scanned_at = COALESCE(?, last_scanned_at), updated_at = CURRENT_TIMESTAMP WHERE project_id = ?"),
		status, lastScannedAt, projectID)
	if err != nil {
		log.Printf("[Scanner] Error updating repo status for project %d: %v", projectID, err)
	}
}
