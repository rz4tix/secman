package scanner

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/rz4tix/secman/internal/deps"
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
	description string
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

// store replaces the branch's earlier results with this scan's. A finding or
// dependency seen before keeps its row, and a finding therefore its status.
func (s *Scanner) store(projectID, jobID int64, branch string, r *scanResult) error {
	// Taken before the transaction: while the policy is applied again, its
	// verdicts must not be overwritten with ones of the policy before.
	defer deps.LockPolicy()()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := s.storeFindings(tx, projectID, branch, r); err != nil {
		return fmt.Errorf("findings: %w", err)
	}
	scan := deps.Scan{ProjectID: projectID, JobID: jobID, Branch: branch}
	if err := s.dependencyStore.Save(tx, scan, r.dependencies, r.supersededDependencies); err != nil {
		return fmt.Errorf("dependencies: %w", err)
	}
	return tx.Commit()
}

func (s *Scanner) storeFindings(tx *sql.Tx, projectID int64, branch string, r *scanResult) error {
	rows, err := tx.Query(s.db.Rebind(`SELECT id, type, title, COALESCE(file_path, ''), line_number, fingerprint,
		COALESCE(description, '') FROM findings WHERE project_id = ? AND branch = ?`), projectID, branch)
	if err != nil {
		return err
	}
	var existing []*storedFinding
	for rows.Next() {
		e := &storedFinding{}
		if err := rows.Scan(&e.id, &e.kind, &e.title, &e.file, &e.line, &e.fingerprint, &e.description); err != nil {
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
		if about, _, _ := strings.Cut(e.description, " is affected."); e.kind == findingVulnerable &&
			(r.keepVulnerabilities || r.unasked[about]) {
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
