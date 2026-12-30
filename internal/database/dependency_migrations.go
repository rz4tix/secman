package database

import "fmt"

// Tables of the dependency source analysis and its policy. Every statement can
// be run again: tables and indexes are only created when they are missing.

// statements runs each statement on its own, which both drivers accept.
func statements(sql ...string) func(*DB) error {
	return func(db *DB) error {
		for _, statement := range sql {
			if _, err := db.Exec(statement); err != nil {
				return err
			}
		}
		return nil
	}
}

// markIncompleteScans gives the scans recorded before outcomes existed the one
// their message describes, so that they do not look clean.
const markIncompleteScans = `UPDATE scan_jobs SET outcome = 'partial'
	WHERE outcome = '' AND status = 'completed' AND scan_type = 'standard' AND error_message LIKE 'Incomplete scan:%'`

func createDependencyRecords(dbType string) func(*DB) error {
	return statements(fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS dependency_records (
			id %s PRIMARY KEY,
			project_id INTEGER NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			scan_job_id INTEGER NOT NULL DEFAULT 0,
			branch TEXT NOT NULL DEFAULT '',
			fingerprint TEXT NOT NULL,
			ecosystem TEXT NOT NULL,
			name TEXT NOT NULL,
			spec TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			source_type TEXT NOT NULL,
			source_url TEXT NOT NULL DEFAULT '',
			extra_sources TEXT NOT NULL DEFAULT '[]',
			file_path TEXT NOT NULL,
			line_number INTEGER NOT NULL DEFAULT 0,
			direct BOOLEAN NOT NULL DEFAULT FALSE,
			scope TEXT NOT NULL DEFAULT '',
			replaces TEXT NOT NULL DEFAULT '',
			git_ref TEXT NOT NULL DEFAULT '',
			pinned BOOLEAN NOT NULL DEFAULT FALSE,
			outside_repo BOOLEAN NOT NULL DEFAULT FALSE,
			note TEXT NOT NULL DEFAULT '',
			lookup_state TEXT NOT NULL DEFAULT '',
			advisories TEXT NOT NULL DEFAULT '[]',
			own_package BOOLEAN NOT NULL DEFAULT FALSE,
			private_scope BOOLEAN NOT NULL DEFAULT FALSE,
			severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
			severity_rank INTEGER NOT NULL,
			category TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			rule_id INTEGER NOT NULL DEFAULT 0,
			created_at %[2]s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %[2]s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(project_id, branch, fingerprint)
		)`, integerType(dbType), timestampType(dbType)),
		"CREATE INDEX IF NOT EXISTS idx_dependency_records_severity ON dependency_records (severity_rank, project_id)")
}

func createDependencyRulesTable(dbType string) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS dependency_rules (
			id %s PRIMARY KEY,
			action TEXT NOT NULL CHECK(action IN ('allow', 'deny')),
			ecosystem TEXT NOT NULL DEFAULT '',
			match_type TEXT NOT NULL,
			value TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			project_id INTEGER REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			reason TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_by_id INTEGER NOT NULL DEFAULT 0,
			expires_at %[2]s,
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			lapsed BOOLEAN NOT NULL DEFAULT FALSE,
			created_at %[2]s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %[2]s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, integerType(dbType), timestampType(dbType))
}

func createInternalPackagesTable(dbType string) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS internal_packages (
			id %s PRIMARY KEY,
			ecosystem TEXT NOT NULL DEFAULT '',
			pattern TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(ecosystem, pattern)
		)`, integerType(dbType), timestampType(dbType))
}

const createDependencySettingsTable = `
	CREATE TABLE IF NOT EXISTS dependency_settings (
		name TEXT PRIMARY KEY,
		value TEXT NOT NULL
	)`

func createPolicyAuditTable(dbType string) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS policy_audit (
			id %s PRIMARY KEY,
			user_id INTEGER NOT NULL DEFAULT 0,
			username TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, integerType(dbType), timestampType(dbType))
}
