package scanner

// External source scans list where a repository takes code, packages, images
// and scripts from, other than the official registries and the hosts on the
// allowlist.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"path"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/gitlab"
	"github.com/rz4tix/secman/internal/models"
	"github.com/rz4tix/secman/internal/redact"
)

// Official package registries. Using them is not reported.
var trustedRegistries = []string{
	"registry.npmjs.org", "npmjs.org", "registry.yarnpkg.com",
	"repo1.maven.org", "repo.maven.apache.org", "maven.org",
	"pypi.org", "pypi.python.org", "pythonhosted.org",
	"api.nuget.org", "nuget.org",
	"proxy.golang.org", "golang.org",
	"rubygems.org",
	"crates.io",
	"packagist.org", "getcomposer.org",
}

// Addresses that only mean something on a developer's machine or in examples.
var devHosts = []string{"localhost", "127.0.0.1", "local", "internal", "example.com", "test.com"}

// hostMatches reports whether host is domain or below it.
func hostMatches(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Shorthands npm and Bundler accept for public code hosts.
var hostShorthands = map[string]string{"github:": "github.com", "gitlab:": "gitlab.com", "bitbucket:": "bitbucket.org"}

// The digest that pins a container image. It is not part of the address.
var imageDigest = regexp.MustCompile(`@sha(?:256|512):[0-9a-fA-F]+$`)

// bareAddress removes what surrounds an address as written in a file.
func bareAddress(address string) string {
	return imageDigest.ReplaceAllString(strings.Trim(strings.TrimSpace(address), `'"`), "")
}

// scpAddress splits git's "[user@]host:path" form. As git does, it ends the host
// at the first ":" that has no "/" before it, so an "@" further on belongs to the
// path and names no host.
func scpAddress(address string) (host, repository string, ok bool) {
	head, repository, found := strings.Cut(address, ":")
	// "python:3.12" and "workspace:*" are not addresses.
	if !found || strings.Contains(address, "://") || strings.Contains(head, "/") ||
		!(strings.Contains(head, ".") || strings.Contains(address, "@")) {
		return "", "", false
	}
	return strings.ToLower(head[strings.LastIndex(head, "@")+1:]), repository, true
}

// extractDomain returns the host an address points at, or "".
func extractDomain(address string) string {
	address = bareAddress(address)
	for prefix, host := range hostShorthands {
		if strings.HasPrefix(address, prefix) {
			return host
		}
	}
	if host, _, ok := scpAddress(address); ok {
		return host
	}
	if !strings.Contains(address, "://") {
		// host/path, as in Go modules and container images
		first, _, ok := strings.Cut(address, "/")
		if ok && strings.Contains(first, ".") {
			host, _, _ := strings.Cut(first, ":")
			return strings.ToLower(host)
		}
	}
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// extractOwner returns the account or group an address belongs to, or "".
func extractOwner(address string) string {
	address = bareAddress(address)
	for prefix := range hostShorthands {
		if rest, ok := strings.CutPrefix(address, prefix); ok {
			owner, _, _ := strings.Cut(rest, "/")
			return owner
		}
	}
	if strings.Contains(address, "://") {
		u, err := url.Parse(address)
		if err != nil {
			return ""
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 {
			return parts[0]
		}
		return ""
	}
	// Without a user, "host:5000/image" is a port, not an owner.
	if _, repository, ok := scpAddress(address); ok && strings.Contains(address, "@") {
		owner, _, _ := strings.Cut(repository, "/")
		return owner
	}
	parts := strings.Split(address, "/")
	if len(parts) >= 2 && strings.Contains(parts[0], ".") {
		return parts[1]
	}
	return ""
}

// externalScan collects the external sources found in one file.
type externalScan struct {
	allowed          map[string]bool
	projectID, jobID int64
	file, branch     string
	found            []models.ExternalSourceFinding
}

// external returns the host of an address and whether it should be reported.
func (e *externalScan) external(address string) (string, bool) {
	host := extractDomain(address)
	if host == "" {
		return "", false
	}
	for allowed := range e.allowed {
		if hostMatches(host, allowed) {
			return host, false
		}
	}
	for _, trusted := range trustedRegistries {
		if hostMatches(host, trusted) {
			return host, false
		}
	}
	for _, dev := range devHosts {
		if hostMatches(host, dev) {
			return host, false
		}
	}
	return host, true
}

// report records an external source. Code taken from a public GitHub or GitLab
// account is under nobody's control here, so it counts for more.
func (e *externalScan) report(line int, source, owner, sourceType, risk, reason string) {
	// One more than can be stored, so that the scan can say it left some out.
	if len(e.found) > maxFindingsPerScan {
		return
	}
	if host := extractDomain(source); risk == "medium" && (host == "github.com" || host == "gitlab.com") {
		risk, reason = "high", "[External Public VCS] "+reason
	}
	// Addresses and reasons can carry credentials, which are not stored. The owner
	// is taken from the address: if redaction removed it there, it was part of a
	// secret, as a Telegram bot token is.
	safe := redact.Text(source)
	if !strings.Contains(strings.ToLower(safe), strings.ToLower(owner)) {
		owner = ""
	}
	e.found = append(e.found, models.ExternalSourceFinding{
		ProjectID:  e.projectID,
		ScanJobID:  e.jobID,
		Branch:     e.branch,
		FilePath:   e.file,
		LineNumber: line,
		SourceURL:  boundedText(safe),
		Owner:      boundedText(redact.Text(owner)),
		SourceType: sourceType,
		RiskLevel:  risk,
		RiskReason: boundedText(redact.Text(reason)),
	})
}

// externalSourceFile reports whether a file can say where something comes from.
func externalSourceFile(name string) bool {
	switch strings.ToLower(name) {
	case "go.mod", "go.sum", "package.json", "package-lock.json", "yarn.lock", ".gitlab-ci.yml", ".gitlab-ci.yaml",
		".gitmodules", ".npmrc", "pip.conf", "pip.ini", "composer.json", "nuget.config", "pom.xml", "pyproject.toml",
		"dockerfile":
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".gradle") ||
		strings.HasSuffix(lower, ".gradle.kts") || strings.HasSuffix(lower, ".csproj") ||
		(strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt"))
}

// Copies of other people's projects. Their manifests are not this project's.
func isThirdParty(filePath string) bool {
	for _, dir := range strings.Split(path.Dir(filePath), "/") {
		switch dir {
		case "node_modules", "vendor", "third_party", "bower_components":
			return true
		}
	}
	return false
}

// externalAllowlist reads the hosts that are trusted.
func externalAllowlist(db *database.DB) (map[string]bool, error) {
	rows, err := db.Query("SELECT host FROM external_source_allowlist")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	allowed := map[string]bool{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		allowed[strings.ToLower(host)] = true
	}
	return allowed, rows.Err()
}

// parseExternalSources runs the parser for a file. A file that makes it fail is
// reported as an error and does not stop the scan.
func parseExternalSources(e *externalScan, content []byte) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[ExtSource] Failed on %q: %v\n%s", e.file, p, debug.Stack())
			err = fmt.Errorf("parser failed on %s", e.file)
		}
	}()
	e.parse(content)
	return nil
}

// ScanExternalSources runs an external source scan of one branch. The outcome is
// recorded on the job only: it says nothing about the project's security scan.
func (s *Scanner) ScanExternalSources(projectID, jobID int64, gitlabProjectID int, branch string) {
	end := func(status, message string) {
		now := time.Now()
		s.updateJobStatus(jobID, status, &now, message)
	}
	fail := func(err error) {
		log.Printf("[ExtSource] Scan of project %d failed: %v", projectID, err)
		end("failed", err.Error())
	}

	client, err := s.getClient(s.fallback)
	if err != nil {
		fail(fmt.Errorf("no GitLab client available: %w", err))
		return
	}
	allowed, err := externalAllowlist(s.db)
	if err != nil {
		fail(fmt.Errorf("failed to read the allowlist: %w", err))
		return
	}
	if s.isJobCancelled(jobID) {
		return
	}
	s.updateJobStatus(jobID, "scanning", nil, "")

	ctx := context.Background()
	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	client = client.WithContext(ctx)

	files, truncated, err := client.ListRepositoryFiles(gitlabProjectID, branch, maxTreeEntries)
	if err != nil {
		fail(fmt.Errorf("failed to list repository files: %w", err))
		return
	}
	slices.SortFunc(files, scanOrder)

	var stopped string
	var present map[string]bool
	if truncated {
		stopped = fmt.Sprintf("only the first %d entries of the repository tree were listed", maxTreeEntries)
	} else {
		present = map[string]bool{}
		for _, f := range files {
			present[f.Path] = true
		}
	}

	var found []models.ExternalSourceFinding
	read := map[string]bool{}
	var used int64
	var tooLarge, failed int
	for i, file := range files {
		if i%10 == 0 && s.isJobCancelled(jobID) {
			return
		}
		if isThirdParty(file.Path) || !externalSourceFile(path.Base(file.Path)) {
			continue
		}
		if ctx.Err() != nil {
			stopped = fmt.Sprintf("timed out after %s", s.timeout)
			break
		}
		if len(found) >= maxFindingsPerScan {
			stopped = fmt.Sprintf("only the first %d external sources were reported", maxFindingsPerScan)
			break
		}

		content, err := client.GetFileRawContent(gitlabProjectID, file.Path, branch)
		if errors.Is(err, gitlab.ErrTooLarge) {
			tooLarge++
			continue
		}
		if err != nil {
			log.Printf("[ExtSource] Error reading %q: %v", file.Path, err)
			failed++
			continue
		}
		if used += int64(len(content)); used > s.maxBytes {
			stopped = fmt.Sprintf("reached the %d MB size limit", s.maxBytes>>20)
			break
		}

		e := &externalScan{allowed: allowed, projectID: projectID, jobID: jobID, file: file.Path, branch: branch}
		if err := parseExternalSources(e, content); err != nil {
			failed++
			continue
		}
		read[file.Path] = true
		found = append(found, e.found...)
	}
	if s.isJobCancelled(jobID) {
		return
	}
	if len(found) > maxFindingsPerScan {
		found = found[:maxFindingsPerScan]
		stopped = fmt.Sprintf("only the first %d external sources were reported", maxFindingsPerScan)
	}

	superseded := func(file string) bool { return read[file] || (present != nil && !present[file]) }
	if err := s.storeExternalSources(projectID, branch, found, superseded); err != nil {
		fail(fmt.Errorf("failed to store results: %w", err))
		return
	}

	var notes []string
	if stopped != "" {
		notes = append(notes, stopped)
	}
	if tooLarge > 0 {
		notes = append(notes, fmt.Sprintf("%d file(s) over %d MB were not checked", tooLarge, gitlab.MaxFileSize>>20))
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("%d file(s) could not be read", failed))
	}
	status, message := "completed", strings.Join(notes, "; ")
	if stopped != "" {
		status = "failed"
	}
	if message != "" {
		message = "Incomplete scan: " + message
	}
	end(status, message)
}

// storeExternalSources replaces the branch's earlier results in the files this
// scan has a current answer for.
func (s *Scanner) storeExternalSources(projectID int64, branch string, found []models.ExternalSourceFinding, superseded func(string) bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.Query(s.db.Rebind("SELECT id, file_path FROM external_source_findings WHERE project_id = ? AND branch = ?"),
		projectID, branch)
	if err != nil {
		return err
	}
	var stale []int64
	for rows.Next() {
		var id int64
		var file string
		if err := rows.Scan(&id, &file); err != nil {
			rows.Close()
			return err
		}
		if superseded(file) {
			stale = append(stale, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range stale {
		if _, err := tx.Exec(s.db.Rebind("DELETE FROM external_source_findings WHERE id = ?"), id); err != nil {
			return err
		}
	}

	type key struct{ file, source, kind string }
	seen := map[key]bool{}
	for _, f := range found {
		k := key{f.FilePath, f.SourceURL, f.SourceType}
		if seen[k] {
			continue
		}
		seen[k] = true
		if _, err := tx.Exec(s.db.Rebind(`INSERT INTO external_source_findings (project_id, scan_job_id, branch, file_path,
			line_number, source_url, owner, source_type, risk_level, risk_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			f.ProjectID, f.ScanJobID, f.Branch, f.FilePath, f.LineNumber,
			f.SourceURL, f.Owner, f.SourceType, f.RiskLevel, f.RiskReason); err != nil {
			return err
		}
	}
	return tx.Commit()
}
