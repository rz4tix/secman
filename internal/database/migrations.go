package database

import (
	"fmt"
	"log"
	"strings"

	"github.com/rz4tix/secman/internal/redact"
)

type migration struct {
	name string
	sql  string
	run  func(*DB) error // used when the change cannot be written as SQL
}

func (db *DB) appliedMigrations() (map[string]bool, error) {
	create := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS schema_migrations (
		name TEXT PRIMARY KEY,
		applied_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`, timestampType(db.Type))
	if _, err := db.Exec(create); err != nil {
		return nil, err
	}
	rows, err := db.Query("SELECT name FROM schema_migrations")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applied := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		applied[name] = true
	}
	return applied, rows.Err()
}

// RunMigrations executes database migrations to ensure the schema is up-to-date.
func (db *DB) RunMigrations() error {
	log.Println("[DB] Running migrations...")

	migrations := []migration{
		{
			name: "001_create_users_table",
			sql:  createUsersTable(db.Type),
		},
		{
			name: "002_create_sessions_table",
			sql:  createSessionsTable(db.Type),
		},
		{
			name: "003_create_gitlab_groups_table",
			sql:  createGitLabGroupsTable(db.Type),
		},
		{
			name: "004_create_gitlab_projects_table",
			sql:  createGitLabProjectsTable(db.Type),
		},
		{
			name: "005_create_repositories_table",
			sql:  createRepositoriesTable(db.Type),
		},
		{
			name: "006_create_dependencies_table",
			sql:  createDependenciesTable(db.Type),
		},
		{
			name: "007_create_project_dependencies_table",
			sql:  createProjectDependenciesTable(db.Type),
		},
		{
			name: "008_create_findings_table",
			sql:  createFindingsTable(db.Type),
		},
		{
			name: "009_create_scan_jobs_table",
			sql:  createScanJobsTable(db.Type),
		},
		{
			name: "010_create_webhooks_table",
			sql:  createWebhooksTable(db.Type),
		},
		{
			name: "011_create_gitlab_connections_table",
			sql:  createGitLabConnectionsTable(db.Type),
		},
		{
			name: "012_create_llm_providers_table",
			sql:  createLLMProvidersTable(db.Type),
		},
		{
			name: "013_add_branch_to_findings",
			sql:  addBranchToFindings(db.Type),
		},
		{
			name: "014_add_branch_to_scan_jobs",
			sql:  addBranchToScanJobs(db.Type),
		},
		{
			name: "015_create_dependency_findings_table",
			sql:  createDependencyFindingsTable(db.Type),
		},
		{
			name: "016_add_cancelled_status_and_is_empty",
			sql:  addCancelledStatusAndIsEmpty(db.Type),
		},
		{
			name: "017_add_verify_tls_to_llm_providers",
			sql:  addVerifyTLSToLLMProviders(db.Type),
		},
		{
			name: "018_add_sid_to_sessions",
			sql:  addColumn(db.Type, "sessions", "sid TEXT NOT NULL DEFAULT ''"),
		},
		{
			// Sessions written before 018 hold refresh tokens in plain text.
			name: "019_revoke_old_sessions",
			sql:  `DELETE FROM sessions`,
		},
		{
			name: "020_create_user_projects_table",
			sql:  createUserProjectsTable(db.Type),
		},
		{
			name: "021_add_fingerprint_to_findings",
			sql:  addColumn(db.Type, "findings", "fingerprint TEXT NOT NULL DEFAULT ''"),
		},
		{
			name: "022_redact_stored_secrets",
			run:  redactStoredSecrets,
		},
		{
			name: "023_create_external_source_findings",
			sql:  createExternalSourceFindingsTable(db.Type),
		},
		{
			name: "024_create_external_source_allowlist",
			run:  createExternalSourceAllowlist,
		},
		{
			name: "025_add_scan_type_to_scan_jobs",
			sql:  addColumn(db.Type, "scan_jobs", "scan_type TEXT NOT NULL DEFAULT 'standard'"),
		},
		{
			// Source URLs saved by the first version could carry credentials.
			name: "026_redact_external_sources",
			run:  redactExternalSources,
		},
		{
			name: "027_add_outcome_to_scan_jobs",
			sql:  addColumn(db.Type, "scan_jobs", "outcome TEXT NOT NULL DEFAULT ''"),
		},
		{
			name: "028_add_commit_sha_to_scan_jobs",
			sql:  addColumn(db.Type, "scan_jobs", "commit_sha TEXT NOT NULL DEFAULT ''"),
		},
		{
			name: "029_mark_incomplete_scans",
			sql:  markIncompleteScans,
		},
		{
			// The older dependency_findings table is kept as it is.
			name: "030_create_dependency_records",
			run:  createDependencyRecords(db.Type),
		},
		{
			name: "031_create_dependency_rules",
			sql:  createDependencyRulesTable(db.Type),
		},
		{
			name: "032_create_internal_packages",
			sql:  createInternalPackagesTable(db.Type),
		},
		{
			name: "033_create_dependency_settings",
			sql:  createDependencySettingsTable,
		},
		{
			name: "034_create_policy_audit",
			sql:  createPolicyAuditTable(db.Type),
		},
	}

	applied, err := db.appliedMigrations()
	if err != nil {
		return fmt.Errorf("failed to read migration history: %w", err)
	}

	for _, m := range migrations {
		if applied[m.name] {
			continue
		}
		var err error
		if m.run != nil {
			err = m.run(db)
		} else {
			_, err = db.Exec(m.sql)
		}
		// SQLite databases created before migrations were recorded already
		// have some of these columns.
		if err != nil && !(db.Type == "sqlite" && strings.Contains(err.Error(), "duplicate column name")) {
			return fmt.Errorf("migration %s failed: %w", m.name, err)
		}
		if _, err := db.Exec(db.Rebind("INSERT INTO schema_migrations (name) VALUES (?)"), m.name); err != nil {
			return fmt.Errorf("failed to record migration %s: %w", m.name, err)
		}
		log.Printf("[DB] Migration applied: %s", m.name)
	}

	log.Println("[DB] Schema is up to date")
	return nil
}

func addColumn(dbType, table, definition string) string {
	if dbType == "postgres" {
		return fmt.Sprintf("ALTER TABLE %s ADD COLUMN IF NOT EXISTS %s", table, definition)
	}
	return fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s", table, definition)
}

func createUserProjectsTable(dbType string) string {
	id := "INTEGER"
	if dbType == "postgres" {
		id = "BIGINT"
	}
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS user_projects (
			user_id %s NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			project_id %s NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			PRIMARY KEY (user_id, project_id)
		)`, id, id)
}

// redactStoredSecrets removes secret values that earlier scans copied into the
// database.
func redactStoredSecrets(db *DB) error {
	rows, err := db.Query("SELECT id, type, COALESCE(description, '') FROM findings")
	if err != nil {
		return err
	}
	changed := map[int64]string{}
	for rows.Next() {
		var id int64
		var kind, description string
		if err := rows.Scan(&id, &kind, &description); err != nil {
			rows.Close()
			return err
		}
		clean := description
		if kind == "hardcoded_secret" {
			clean = redact.SecretDescription(clean)
		}
		clean = redact.Text(clean)
		if clean != description {
			changed[id] = clean
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, description := range changed {
		if _, err := db.Exec(db.Rebind("UPDATE findings SET description = ? WHERE id = ?"), description, id); err != nil {
			return err
		}
	}

	type dependency struct {
		id                           int64
		name, version, reason, match string
	}
	rows, err = db.Query(`SELECT id, dependency_name, COALESCE(version_specified, ''), risk_reason,
		COALESCE(known_malicious_match, '') FROM dependency_findings`)
	if err != nil {
		return err
	}
	var dependencies []dependency
	for rows.Next() {
		var d dependency
		if err := rows.Scan(&d.id, &d.name, &d.version, &d.reason, &d.match); err != nil {
			rows.Close()
			return err
		}
		clean := dependency{
			id:      d.id,
			name:    redact.Text(d.name),
			version: redact.Text(d.version),
			reason:  redact.Text(d.reason),
			match:   redact.Text(d.match),
		}
		if clean != d {
			dependencies = append(dependencies, clean)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range dependencies {
		if _, err := db.Exec(db.Rebind(`UPDATE dependency_findings SET dependency_name = ?, version_specified = ?,
			risk_reason = ?, known_malicious_match = ? WHERE id = ?`), d.name, d.version, d.reason, d.match, d.id); err != nil {
			return err
		}
	}
	return nil
}

// integerType returns the appropriate integer type for the database.
func integerType(dbType string) string {
	if dbType == "sqlite" {
		return "INTEGER"
	}
	return "BIGSERIAL"
}

// timestampType returns the appropriate timestamp type for the database.
func timestampType(dbType string) string {
	if dbType == "sqlite" {
		return "DATETIME"
	}
	return "TIMESTAMPTZ"
}

func createUsersTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS users (
			id %s PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin', 'user')),
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createSessionsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS sessions (
			id %s PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			refresh_token TEXT NOT NULL UNIQUE,
			user_agent TEXT DEFAULT '',
			ip TEXT DEFAULT '',
			expires_at %s NOT NULL,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createGitLabGroupsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS gitlab_groups (
			id %s PRIMARY KEY,
			gitlab_id INTEGER NOT NULL UNIQUE,
			name TEXT NOT NULL,
			full_path TEXT NOT NULL,
			web_url TEXT NOT NULL,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createGitLabProjectsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS gitlab_projects (
			id %s PRIMARY KEY,
			gitlab_id INTEGER NOT NULL UNIQUE,
			group_id INTEGER NOT NULL REFERENCES gitlab_groups(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			path_with_namespace TEXT NOT NULL,
			web_url TEXT NOT NULL,
			default_branch TEXT NOT NULL DEFAULT 'main',
			description TEXT DEFAULT '',
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createRepositoriesTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS repositories (
			id %s PRIMARY KEY,
			project_id INTEGER NOT NULL UNIQUE REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			scan_status TEXT NOT NULL DEFAULT 'pending' CHECK(scan_status IN ('pending', 'scanning', 'completed', 'failed', 'skipped', 'cancelled')),
			last_scanned_at %s,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts, ts)
}

func createDependenciesTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS dependencies (
			id %s PRIMARY KEY,
			name TEXT NOT NULL,
			version TEXT NOT NULL,
			ecosystem TEXT NOT NULL,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(name, version, ecosystem)
		)`, serial, ts)
}

func createProjectDependenciesTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS project_dependencies (
			id %s PRIMARY KEY,
			project_id INTEGER NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			dependency_id INTEGER NOT NULL REFERENCES dependencies(id) ON DELETE CASCADE,
			version_spec TEXT NOT NULL,
			is_transitive BOOLEAN NOT NULL DEFAULT FALSE,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(project_id, dependency_id)
		)`, serial, ts)
}

func createFindingsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS findings (
			id %s PRIMARY KEY,
			project_id INTEGER NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			dependency_id INTEGER REFERENCES dependencies(id) ON DELETE SET NULL,
			type TEXT NOT NULL,
			severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
			title TEXT NOT NULL,
			description TEXT DEFAULT '',
			file_path TEXT DEFAULT '',
			line_number INTEGER DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'in_progress', 'resolved', 'false_positive', 'wont_fix')),
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createScanJobsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS scan_jobs (
			id %s PRIMARY KEY,
			project_id INTEGER NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
			status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'scanning', 'completed', 'failed', 'skipped', 'cancelled')),
			started_at %s,
			completed_at %s,
			error_message TEXT DEFAULT '',
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts, ts)
}

func createWebhooksTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS webhooks (
			id %s PRIMARY KEY,
			url TEXT NOT NULL,
			secret TEXT DEFAULT '',
			events TEXT NOT NULL DEFAULT '',
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createGitLabConnectionsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS gitlab_connections (
			id %s PRIMARY KEY,
			name TEXT NOT NULL,
			url TEXT NOT NULL,
			token TEXT NOT NULL,
			verify_tls BOOLEAN NOT NULL DEFAULT TRUE,
			page_size INTEGER NOT NULL DEFAULT 100,
			max_retries INTEGER NOT NULL DEFAULT 3,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func createLLMProvidersTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS llm_providers (
			id %s PRIMARY KEY,
			name TEXT NOT NULL,
			endpoint TEXT NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			api_key TEXT NOT NULL DEFAULT '',
			timeout INTEGER NOT NULL DEFAULT 30,
			enabled BOOLEAN NOT NULL DEFAULT FALSE,
			created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`, serial, ts, ts)
}

func addBranchToFindings(dbType string) string {
	if dbType == "postgres" {
		return `ALTER TABLE findings ADD COLUMN IF NOT EXISTS branch TEXT NOT NULL DEFAULT ''`
	}
	return `ALTER TABLE findings ADD COLUMN branch TEXT NOT NULL DEFAULT ''`
}

func addBranchToScanJobs(dbType string) string {
	if dbType == "postgres" {
		return `ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS branch TEXT NOT NULL DEFAULT ''`
	}
	return `ALTER TABLE scan_jobs ADD COLUMN branch TEXT NOT NULL DEFAULT ''`
}

func createDependencyFindingsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	chk := ""
	if dbType == "postgres" {
		chk = `CHECK(risk_level IN ('critical', 'high', 'medium', 'low'))`
	} else {
		chk = `CHECK(risk_level IN ('critical', 'high', 'medium', 'low'))`
	}
	return fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS dependency_findings (
id %s PRIMARY KEY,
project_id INTEGER NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
scan_job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
file_path TEXT NOT NULL,
line_number INTEGER DEFAULT 0,
dependency_name TEXT NOT NULL,
dependency_type TEXT NOT NULL,
version_specified TEXT DEFAULT '',
risk_level TEXT NOT NULL DEFAULT 'medium' %s,
risk_reason TEXT NOT NULL DEFAULT '',
is_malicious BOOLEAN NOT NULL DEFAULT FALSE,
known_malicious_match TEXT DEFAULT '',
created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
)`, serial, chk, ts)
}

func addCancelledStatusAndIsEmpty(dbType string) string {
	if dbType == "postgres" {
		return `
			ALTER TABLE scan_jobs DROP CONSTRAINT IF EXISTS scan_jobs_status_check;
			ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_status_check
				CHECK(status IN ('pending', 'scanning', 'completed', 'failed', 'skipped', 'cancelled'));
			ALTER TABLE repositories DROP CONSTRAINT IF EXISTS repositories_scan_status_check;
			ALTER TABLE repositories ADD CONSTRAINT repositories_scan_status_check
				CHECK(scan_status IN ('pending', 'scanning', 'completed', 'failed', 'skipped', 'cancelled'));
			ALTER TABLE gitlab_projects ADD COLUMN IF NOT EXISTS is_empty BOOLEAN NOT NULL DEFAULT FALSE;
		`
	}
	// SQLite — add column only; constraint changes are too complex for simple migrations
	return `
		ALTER TABLE gitlab_projects ADD COLUMN is_empty INTEGER NOT NULL DEFAULT 0;
	`
}

func addVerifyTLSToLLMProviders(dbType string) string {
	if dbType == "postgres" {
		return `ALTER TABLE llm_providers ADD COLUMN IF NOT EXISTS verify_tls BOOLEAN NOT NULL DEFAULT TRUE`
	}
	return `ALTER TABLE llm_providers ADD COLUMN verify_tls INTEGER NOT NULL DEFAULT 1`
}

func createExternalSourceFindingsTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS external_source_findings (
	id %s PRIMARY KEY,
	project_id INTEGER NOT NULL REFERENCES gitlab_projects(id) ON DELETE CASCADE,
	scan_job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
	branch TEXT NOT NULL DEFAULT '',
	file_path TEXT NOT NULL,
	line_number INTEGER DEFAULT 0,
	source_url TEXT NOT NULL,
	owner TEXT NOT NULL DEFAULT '',
	source_type TEXT NOT NULL,
	risk_level TEXT NOT NULL DEFAULT 'medium',
	risk_reason TEXT NOT NULL DEFAULT '',
	created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
)`, serial, ts)
}

func createExternalSourceAllowlistTable(dbType string) string {
	serial := integerType(dbType)
	ts := timestampType(dbType)
	return fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS external_source_allowlist (
	id %s PRIMARY KEY,
	host TEXT NOT NULL UNIQUE,
	label TEXT NOT NULL DEFAULT '',
	created_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
)`, serial, ts)
}

// Hosts that external source scans trust until an administrator removes them.
var defaultAllowedHosts = [][2]string{
	{"code.mia.gov.az", "Internal code repository"},
	{"repo.mia.gov.az", "Internal package repository"},
	{"git.mia.gov.az", "Internal Git server"},
}

// createExternalSourceAllowlist creates the table and, once, fills it.
func createExternalSourceAllowlist(db *DB) error {
	if _, err := db.Exec(createExternalSourceAllowlistTable(db.Type)); err != nil {
		return err
	}
	for _, host := range defaultAllowedHosts {
		if _, err := db.Exec(db.Rebind(`INSERT INTO external_source_allowlist (host, label) VALUES (?, ?)
			ON CONFLICT (host) DO NOTHING`), host[0], host[1]); err != nil {
			return err
		}
	}
	return nil
}

func redactExternalSources(db *DB) error {
	type source struct {
		id                 int64
		url, owner, reason string
	}
	rows, err := db.Query("SELECT id, source_url, owner, risk_reason FROM external_source_findings")
	if err != nil {
		return err
	}
	var changed []source
	for rows.Next() {
		var s source
		if err := rows.Scan(&s.id, &s.url, &s.owner, &s.reason); err != nil {
			rows.Close()
			return err
		}
		clean := source{s.id, redact.Text(s.url), redact.Text(s.owner), redact.Text(s.reason)}
		if clean != s {
			changed = append(changed, clean)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, s := range changed {
		if _, err := db.Exec(db.Rebind("UPDATE external_source_findings SET source_url = ?, owner = ?, risk_reason = ? WHERE id = ?"),
			s.url, s.owner, s.reason, s.id); err != nil {
			return err
		}
	}
	return nil
}
