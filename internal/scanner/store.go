package scanner

import (
	"database/sql"
	"fmt"

	"github.com/rz4tix/secman/internal/models"
	"github.com/rz4tix/secman/internal/redact"
)

// superseded reports whether this scan has the current answer for a file: it
// examined it, or knows the file no longer exists.
func (r *scanResult) superseded(filePath string) bool {
	return r.read[filePath] || (r.present != nil && !r.present[filePath])
}

type storedFinding struct {
	id          int64
	kind        string
	title       string
	file        string
	line        int
	fingerprint string
	matched     bool
}

// match finds the stored row describing the same problem as f.
func match(existing []*storedFinding, f *models.Finding) *storedFinding {
	for _, e := range existing {
		if !e.matched && f.Fingerprint != "" && e.fingerprint == f.Fingerprint {
			return e
		}
	}
	// Rows written before fingerprints existed.
	for _, e := range existing {
		if !e.matched && e.fingerprint == "" && e.kind == f.Type && e.title == f.Title &&
			e.file == f.FilePath && e.line == f.LineNumber {
			return e
		}
	}
	return nil
}

// store replaces the branch's earlier results with this scan's. A finding seen
// before keeps its row, and therefore its status.
func (s *Scanner) store(projectID, jobID int64, branch string, r *scanResult) error {
	var defaultBranch string
	err := s.db.QueryRow(
		s.db.Rebind("SELECT COALESCE(default_branch, 'main') FROM gitlab_projects WHERE id = ?"), projectID,
	).Scan(&defaultBranch)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := s.storeFindings(tx, projectID, branch, r); err != nil {
		return fmt.Errorf("findings: %w", err)
	}
	if err := s.storeDependencies(tx, projectID, jobID, branch, branch == defaultBranch, r); err != nil {
		return fmt.Errorf("dependencies: %w", err)
	}
	return tx.Commit()
}

func (s *Scanner) storeFindings(tx *sql.Tx, projectID int64, branch string, r *scanResult) error {
	rows, err := tx.Query(s.db.Rebind(`SELECT id, type, title, COALESCE(file_path, ''), line_number, fingerprint
		FROM findings WHERE project_id = ? AND branch = ?`), projectID, branch)
	if err != nil {
		return err
	}
	var existing []*storedFinding
	for rows.Next() {
		e := &storedFinding{}
		if err := rows.Scan(&e.id, &e.kind, &e.title, &e.file, &e.line, &e.fingerprint); err != nil {
			rows.Close()
			return err
		}
		existing = append(existing, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	seen := map[string]bool{}
	for i := range r.findings {
		f := &r.findings[i]
		f.ProjectID, f.Branch = projectID, branch
		f.Title = redact.Text(f.Title)
		f.Description = redact.Text(f.Description)
		if f.Fingerprint != "" {
			if seen[f.Fingerprint] {
				continue
			}
			seen[f.Fingerprint] = true
		}

		if e := match(existing, f); e != nil {
			e.matched = true
			_, err = tx.Exec(s.db.Rebind(`UPDATE findings SET severity = ?, title = ?, description = ?,
				line_number = ?, fingerprint = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`),
				f.Severity, f.Title, f.Description, f.LineNumber, f.Fingerprint, e.id)
		} else {
			_, err = tx.Exec(s.db.Rebind(`INSERT INTO findings (project_id, type, severity, title, description,
				file_path, line_number, branch, status, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
				f.ProjectID, f.Type, f.Severity, f.Title, f.Description,
				f.FilePath, f.LineNumber, f.Branch, f.Status, f.Fingerprint)
		}
		if err != nil {
			return err
		}
	}

	for _, e := range existing {
		if e.matched || !r.superseded(e.file) {
			continue
		}
		if e.kind == findingVulnerable && r.keepVulnerabilities {
			continue
		}
		if e.kind == findingSecret && r.secretsCut[e.file] {
			continue
		}
		if e.kind != findingSecret && e.kind != findingVulnerable {
			continue
		}
		if _, err := tx.Exec(s.db.Rebind("DELETE FROM findings WHERE id = ?"), e.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Scanner) storeDependencies(tx *sql.Tx, projectID, jobID int64, branch string, isDefault bool, r *scanResult) error {
	// Dependency findings have no branch column; their scan job says which
	// branch they came from. Jobs without one scanned the default branch.
	condition := "sj.branch = ?"
	if isDefault {
		condition = "(sj.branch = ? OR COALESCE(sj.branch, '') = '')"
	}
	rows, err := tx.Query(s.db.Rebind(`SELECT df.id, df.file_path FROM dependency_findings df
		JOIN scan_jobs sj ON sj.id = df.scan_job_id WHERE df.project_id = ? AND `+condition), projectID, branch)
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
		if r.superseded(file) && !r.dependenciesCut[file] {
			stale = append(stale, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range stale {
		if _, err := tx.Exec(s.db.Rebind("DELETE FROM dependency_findings WHERE id = ?"), id); err != nil {
			return err
		}
	}

	insert := s.db.Rebind(`INSERT INTO dependency_findings (project_id, scan_job_id, file_path, line_number,
		dependency_name, dependency_type, version_specified, risk_level, risk_reason, is_malicious,
		known_malicious_match) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	type key struct {
		file, name, version, reason string
		line                        int
	}
	seen := map[key]bool{}
	for _, d := range r.dependencies {
		k := key{d.FilePath, d.DependencyName, d.VersionSpecified, d.RiskReason, d.LineNumber}
		if seen[k] {
			continue
		}
		seen[k] = true
		if _, err := tx.Exec(insert, d.ProjectID, d.ScanJobID, d.FilePath, d.LineNumber,
			redact.Text(d.DependencyName), d.DependencyType,
			redact.Text(d.VersionSpecified), d.RiskLevel, redact.Text(d.RiskReason),
			d.IsMalicious, redact.Text(d.KnownMaliciousMatch)); err != nil {
			return err
		}
	}
	return nil
}
