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
	"github.com/rz4tix/secman/internal/deps"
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
	db              *database.DB
	fallback        *gitlab.Client
	timeout         time.Duration // for one scan; zero means no limit
	maxBytes        int64         // of file content read by one scan
	osv             *osvClient    // nil when OSV lookups are off
	lookups         *deps.Client  // nil when dependencies are not looked up
	dependencyStore *deps.Store
}

// New creates a new Scanner.
func New(db *database.DB, client *gitlab.Client, timeout time.Duration) *Scanner {
	return &Scanner{
		db:              db,
		fallback:        client,
		timeout:         timeout,
		maxBytes:        defaultMaxRepoSizeMiB << 20,
		dependencyStore: deps.NewStore(db),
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
	findings []models.Finding
	packages []packageRef

	files        []deps.Result     // what each dependency file says
	dependencies []deps.Dependency // what the files say taken together
	manifests    int               // files in the tree that declare dependencies
	problems     []string          // dependency files that were not understood
	// sendable says which package names may be sent to a public service. It is
	// nil when none may.
	sendable func(ecosystem, name string) bool

	read    map[string]bool // files whose content was examined
	present map[string]bool // files in the tree; nil if the listing was cut short
	// Files in which a limit cut a check short. What an earlier scan found
	// there is kept, because it was not looked for this time.
	secretsCut      map[string]bool
	dependenciesCut map[string]bool
	notes           []string // files or checks that were skipped
	stopped         string   // why the scan ended early, if it did
	complete        bool     // every file that matters was read
	empty           bool     // the commit has no files
	// vulnerabilities could not be fully checked, so earlier ones are kept
	keepVulnerabilities bool
	// unasked are the declarations whose names OSV may not be sent. What was
	// reported about one stays for as long as it is declared the same.
	unasked map[string]bool
	// unfollowed says that a limit may have left an included file unread.
	unfollowed bool
}

// declaration names a package as it is declared, the way the description of a
// vulnerability finding starts.
func declaration(name, declared, file string) string {
	return fmt.Sprintf("Package %s@%s in %s", name, declared, file)
}

func newScanResult() *scanResult {
	return &scanResult{read: map[string]bool{}, secretsCut: map[string]bool{}, dependenciesCut: map[string]bool{},
		unasked: map[string]bool{}}
}

// outcome sums a scan up. Only "completed" may be taken to mean that there is
// nothing to find beyond what was reported.
func (r *scanResult) outcome() (outcome, message string) {
	outcome = models.OutcomeCompleted
	switch {
	case r.stopped != "" && len(r.read) == 0:
		outcome = models.OutcomeFailed
	case r.stopped != "" || len(r.notes) > 0:
		outcome = models.OutcomePartial
	case r.empty:
		outcome = models.OutcomeSkippedEmpty
	case r.manifests == 0:
		outcome = models.OutcomeNoManifests
	}

	notes := r.notes
	if r.stopped != "" {
		notes = append([]string{r.stopped}, notes...)
	}
	switch {
	case len(notes) > 0:
		message = "Incomplete scan: " + strings.Join(notes, "; ")
	case outcome == models.OutcomeSkippedEmpty:
		message = "The repository has no files on this branch"
	case outcome == models.OutcomeNoManifests:
		message = "No supported manifest or lockfile was found"
	}
	return outcome, message
}

var vendoredDirectories = map[string]bool{
	"node_modules": true, "vendor": true, "third_party": true, "bower_components": true, "dist": true, "build": true,
	".venv": true,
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

// needsContent reports whether any check reads the file.
func needsContent(filePath string) bool {
	if kind := dependencyFile(filePath); kind == deps.Manifest || kind == deps.Config {
		return true
	}
	base := path.Base(filePath)
	return shouldScanForSecrets(base) || (!isVendored(filePath) && strings.HasSuffix(base, "package.json"))
}

// examine runs every check on one file. A file that makes a parser fail is
// reported as an error and does not stop the scan.
func (s *Scanner) examine(r *scanResult, filePath string, content []byte) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[Scanner] Failed on %q: %v\n%s", filePath, p, debug.Stack())
			err = fmt.Errorf("parser failed on %s", filePath)
		}
	}()

	if kind := dependencyFile(filePath); kind == deps.Manifest || kind == deps.Config {
		r.addDependencyFile(filePath, content)
	}
	if !isVendored(filePath) {
		r.packages = append(r.packages, extractPackages(filePath, content)...)
	}
	// Secrets are looked for in copies of other projects too.
	if shouldScanForSecrets(path.Base(filePath)) {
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

// readRepository reads and examines the files of one commit. It returns nil
// when the job was cancelled.
func (s *Scanner) readRepository(ctx context.Context, client *gitlab.Client, jobID int64, gitlabProjectID int, commit string) (*scanResult, error) {
	files, truncated, err := client.ListRepositoryFiles(gitlabProjectID, commit, maxTreeEntries)
	if err != nil {
		return nil, fmt.Errorf("failed to list repository files: %w", err)
	}
	slices.SortFunc(files, scanOrder)

	r := newScanResult()
	r.empty = len(files) == 0 && !truncated
	if truncated {
		r.stopped = fmt.Sprintf("only the first %d entries of the repository tree were listed", maxTreeEntries)
	} else {
		r.present = map[string]bool{}
		for _, f := range files {
			r.present[f.Path] = true
		}
	}

	reader := &fileReader{client: client, project: gitlabProjectID, ref: commit, left: s.maxBytes}
	for i, file := range files {
		if i%10 == 0 && s.isJobCancelled(jobID) {
			return nil, nil
		}
		if ctx.Err() != nil {
			r.stopped = fmt.Sprintf("timed out after %s with %d of %d files checked", s.timeout, i, len(files))
			break
		}
		if r.read[file.Path] { // a listing that repeats itself
			continue
		}
		kind := dependencyFile(file.Path)
		if kind == deps.Manifest || kind == deps.Unsupported {
			r.manifests++
		}
		if kind == deps.Unsupported {
			r.addDependencyFile(file.Path, nil) // reported as not supported
		}
		if !needsContent(file.Path) {
			continue
		}

		content, err := reader.read(file.Path)
		if errors.Is(err, errSizeLimit) {
			r.stopped = fmt.Sprintf("reached the %d MB size limit with %d of %d files checked", s.maxBytes>>20, i, len(files))
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				r.stopped = fmt.Sprintf("timed out after %s with %d of %d files checked", s.timeout, i, len(files))
				break
			}
			continue // the reader has counted it
		}

		if err := s.examine(r, file.Path, content); err != nil {
			reader.failed++
			continue
		}
		r.read[file.Path] = true
	}
	if r.stopped == "" {
		r.followIncludes(ctx, reader)
	}

	if reader.tooLarge > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d file(s) over %d MB were not checked", reader.tooLarge, gitlab.MaxFileSize>>20))
	}
	if reader.failed > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d file(s) could not be read", reader.failed))
	}
	if n := len(r.secretsCut); n > 0 {
		r.notes = append(r.notes, fmt.Sprintf("not every secret was reported in %d file(s): the limit is %d a file and %d a scan",
			n, maxFindingsPerFile, maxFindingsPerScan))
	}
	r.complete = r.stopped == "" && reader.tooLarge == 0 && reader.failed == 0 && !r.unfollowed
	return r, nil
}

// addVulnerabilities turns the collected packages into findings. Only names
// that are known to be public are sent to OSV; the others are checked against
// the built-in list.
func (s *Scanner) addVulnerabilities(ctx context.Context, r *scanResult) {
	matches := make([][]vulnerability, len(r.packages))
	answered := make([]bool, len(r.packages))
	if s.osv != nil {
		var ask []packageRef
		var positions []int
		for i, p := range r.packages {
			if r.sendable != nil && r.sendable(p.Ecosystem, p.Name) {
				ask = append(ask, p)
				positions = append(positions, i)
			} else {
				r.unasked[declaration(p.Name, p.Declared, p.File)] = true
			}
		}
		if len(ask) > 0 {
			found, err := s.osv.lookup(ctx, ask)
			if err != nil {
				log.Printf("[Scanner] OSV lookup failed: %v", err)
				r.notes = append(r.notes, "the OSV lookup failed, only the built-in list was checked")
				r.keepVulnerabilities = true
			} else {
				for j, i := range positions {
					matches[i], answered[i] = found[j], true
				}
			}
		}
	}
	for i, p := range r.packages {
		if !answered[i] {
			matches[i] = matchKnown(p)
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
				Description: declaration(p.Name, p.Declared, p.File) + " is affected. " + advice,
				FilePath:    p.File,
				Status:      models.FindingStatusOpen,
				Fingerprint: s.db.Fingerprint(findingVulnerable, v.ID, p.File, p.Name),
			})
		}
	}
}

// ScanProject scans one branch of a project, reading everything from one commit.
func (s *Scanner) ScanProject(projectID int64, jobID int64, gitlabProjectID int, branch string) ([]models.Finding, error) {
	log.Printf("[Scanner] Starting scan for project %d (GitLab ID: %d, branch: %s)", projectID, gitlabProjectID, branch)

	fail := func(err error) ([]models.Finding, error) {
		s.finish(projectID, jobID, models.OutcomeFailed, err.Error())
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
	client = client.WithContext(ctx)

	// An empty repository has no commit to read. If the project cannot be
	// looked up, reading the branch says what is wrong.
	if project, err := client.GetProject(gitlabProjectID); err == nil && project.EmptyRepo {
		s.finish(projectID, jobID, models.OutcomeSkippedEmpty, "The repository has no files on this branch")
		return nil, nil
	}

	commit, err := client.ResolveCommit(gitlabProjectID, branch)
	if err != nil {
		return fail(fmt.Errorf("failed to read the branch: %w", err))
	}
	if _, err := s.db.Exec(s.db.Rebind("UPDATE scan_jobs SET commit_sha = ? WHERE id = ?"), commit, jobID); err != nil {
		log.Printf("[Scanner] Error recording the commit of job %d: %v", jobID, err)
	}

	r, err := s.readRepository(ctx, client, jobID, gitlabProjectID, commit)
	if err != nil {
		return fail(err)
	}
	if r == nil || s.isJobCancelled(jobID) {
		log.Printf("[Scanner] Job %d cancelled during scan — stopping", jobID)
		s.cancelled(projectID)
		return nil, nil
	}
	s.analyzeDependencies(ctx, r)
	s.addVulnerabilities(ctx, r)

	if err := s.store(projectID, jobID, branch, r); err != nil {
		return fail(fmt.Errorf("failed to store results: %w", err))
	}

	outcome, message := r.outcome()
	s.finish(projectID, jobID, outcome, message)

	log.Printf("[Scanner] Finished scan for project %d: %d findings, %d dependencies", projectID, len(r.findings), len(r.dependencies))
	return r.findings, nil
}

// jobStatus is the status a job ends in. What the scan covered is told by its
// outcome.
func jobStatus(outcome string) string {
	switch outcome {
	case models.OutcomeFailed:
		return "failed"
	case models.OutcomeSkippedEmpty:
		return "skipped"
	}
	return "completed"
}

// finish records the outcome on both the job and the project.
func (s *Scanner) finish(projectID, jobID int64, outcome, message string) {
	now := time.Now()
	status := jobStatus(outcome)
	s.updateRepoStatus(projectID, status, &now)
	_, err := s.db.Exec(s.db.Rebind(`UPDATE scan_jobs SET status = ?, outcome = ?, completed_at = ?, error_message = ?
		WHERE id = ? AND status <> 'cancelled'`), status, outcome, now, message, jobID)
	if err != nil {
		log.Printf("[Scanner] Error updating job %d: %v", jobID, err)
	}
}

// cancelled records on the project that its scan was cancelled. The job says so
// already, and the time of the last real scan stands.
func (s *Scanner) cancelled(projectID int64) {
	s.updateRepoStatus(projectID, "cancelled", nil)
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
