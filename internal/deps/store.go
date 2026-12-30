package deps

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rz4tix/secman/internal/database"
)

var (
	// ErrNotFound is returned for a rule or pattern that does not exist.
	ErrNotFound = errors.New("not found")
	// ErrExists is returned for a pattern that is listed already.
	ErrExists = errors.New("already listed")
)

// policyLock keeps a scan from storing verdicts of a policy that is being
// applied again.
var policyLock sync.Mutex

// LockPolicy is held while verdicts are written.
func LockPolicy() (unlock func()) {
	policyLock.Lock()
	return policyLock.Unlock
}

// Store keeps dependencies and the policy in the database.
type Store struct {
	db *database.DB
}

// NewStore returns a store over the database.
func NewStore(db *database.DB) *Store { return &Store{db: db} }

// querier is a database or a transaction.
type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

func column(q querier, query string) ([]string, error) {
	rows, err := q.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

// Policy reads the policy in force.
func (s *Store) Policy() (*Policy, error) { return s.load(s.db) }

func (s *Store) load(q querier) (*Policy, error) {
	policy := &Policy{Now: time.Now().UTC()}
	var err error
	if policy.Mode, err = s.mode(q); err != nil {
		return nil, err
	}
	if policy.Rules, err = s.rules(q); err != nil {
		return nil, err
	}
	if policy.Internal, err = s.patterns(q); err != nil {
		return nil, err
	}
	// The trusted hosts of the external source scan are allowed here too.
	if policy.TrustedHosts, err = column(q, "SELECT host FROM external_source_allowlist"); err != nil {
		return nil, err
	}
	connections, err := column(q, "SELECT url FROM gitlab_connections")
	if err != nil {
		return nil, err
	}
	for _, address := range connections {
		if host := hostOf(address); host != "" {
			policy.PrivateHosts = append(policy.PrivateHosts, host)
		}
	}
	return policy, nil
}

// Mode returns the mode of the policy.
func (s *Store) Mode() (string, error) { return s.mode(s.db) }

func (s *Store) mode(q querier) (string, error) {
	var mode string
	err := q.QueryRow("SELECT value FROM dependency_settings WHERE name = 'mode'").Scan(&mode)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ModeMonitor, nil
	case err != nil:
		return "", err
	case mode == ModeStrict:
		return ModeStrict, nil
	}
	return ModeMonitor, nil
}

// SetMode changes the mode of the policy.
func (s *Store) SetMode(mode string) error {
	if mode != ModeMonitor && mode != ModeStrict {
		return errors.New("mode must be monitor or strict")
	}
	_, err := s.db.Exec(s.db.Rebind(
		"INSERT INTO dependency_settings (name, value) VALUES ('mode', ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value"), mode)
	return err
}

// Rules lists the rules.
func (s *Store) Rules() ([]Rule, error) { return s.rules(s.db) }

func (s *Store) rules(q querier) ([]Rule, error) {
	rows, err := q.Query(`SELECT r.id, r.action, r.ecosystem, r.match_type, r.value, r.version,
			COALESCE(r.project_id, 0), r.reason, r.created_by, r.expires_at, r.enabled, r.created_at,
			COALESCE(gp.name, '')
		FROM dependency_rules r LEFT JOIN gitlab_projects gp ON gp.id = r.project_id
		ORDER BY r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := []Rule{}
	for rows.Next() {
		var r Rule
		var expires sql.NullTime
		if err := rows.Scan(&r.ID, &r.Action, &r.Ecosystem, &r.MatchType, &r.Value, &r.Version,
			&r.ProjectID, &r.Reason, &r.CreatedBy, &expires, &r.Enabled, &r.CreatedAt, &r.ProjectName); err != nil {
			return nil, err
		}
		if expires.Valid {
			at := expires.Time.UTC()
			r.ExpiresAt = &at
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func projectReference(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func nullableTime(at *time.Time) any {
	if at == nil {
		return nil
	}
	return at.UTC()
}

// CreateRule stores a new rule and sets its ID.
func (s *Store) CreateRule(r *Rule, userID int64) error {
	now := time.Now().UTC()
	r.CreatedAt = now
	return s.db.QueryRow(s.db.Rebind(`INSERT INTO dependency_rules (action, ecosystem, match_type, value, version,
			project_id, reason, created_by, created_by_id, expires_at, enabled, lapsed, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`),
		r.Action, r.Ecosystem, r.MatchType, r.Value, r.Version, projectReference(r.ProjectID), r.Reason,
		r.CreatedBy, userID, nullableTime(r.ExpiresAt), r.Enabled, false, now, now).Scan(&r.ID)
}

// UpdateRule replaces a rule. Who created it is kept.
func (s *Store) UpdateRule(r *Rule) error {
	return changed(s.db.Exec(s.db.Rebind(`UPDATE dependency_rules SET action = ?, ecosystem = ?, match_type = ?,
			value = ?, version = ?, project_id = ?, reason = ?, expires_at = ?, enabled = ?, lapsed = ?, updated_at = ?
		WHERE id = ?`),
		r.Action, r.Ecosystem, r.MatchType, r.Value, r.Version, projectReference(r.ProjectID), r.Reason,
		nullableTime(r.ExpiresAt), r.Enabled, false, time.Now().UTC(), r.ID))
}

// DeleteRule removes a rule.
func (s *Store) DeleteRule(id int64) error {
	return changed(s.db.Exec(s.db.Rebind("DELETE FROM dependency_rules WHERE id = ?"), id))
}

// changed turns a statement that matched nothing into ErrNotFound.
func changed(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Patterns lists the internal package patterns.
func (s *Store) Patterns() ([]Pattern, error) { return s.patterns(s.db) }

func (s *Store) patterns(q querier) ([]Pattern, error) {
	rows, err := q.Query("SELECT id, ecosystem, pattern, note, created_by, created_at FROM internal_packages ORDER BY pattern, ecosystem")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	patterns := []Pattern{}
	for rows.Next() {
		var p Pattern
		if err := rows.Scan(&p.ID, &p.Ecosystem, &p.Pattern, &p.Note, &p.CreatedBy, &p.CreatedAt); err != nil {
			return nil, err
		}
		patterns = append(patterns, p)
	}
	return patterns, rows.Err()
}

// CreatePattern stores an internal package pattern and sets its ID.
func (s *Store) CreatePattern(p *Pattern) error {
	p.CreatedAt = time.Now().UTC()
	err := s.db.QueryRow(s.db.Rebind(`INSERT INTO internal_packages (ecosystem, pattern, note, created_by, created_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT (ecosystem, pattern) DO NOTHING RETURNING id`),
		p.Ecosystem, p.Pattern, p.Note, p.CreatedBy, p.CreatedAt).Scan(&p.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrExists
	}
	return err
}

// DeletePattern removes an internal package pattern.
func (s *Store) DeletePattern(id int64) error {
	return changed(s.db.Exec(s.db.Rebind("DELETE FROM internal_packages WHERE id = ?"), id))
}

// AuditEntry records a change of the policy.
type AuditEntry struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// Room for a changed rule as it is and as it was, with their reasons.
const maxDetail = 4096

// Audit records who changed what.
func (s *Store) Audit(userID int64, username, action, detail string) error {
	_, err := s.db.Exec(s.db.Rebind(
		"INSERT INTO policy_audit (user_id, username, action, detail, created_at) VALUES (?, ?, ?, ?, ?)"),
		userID, username, action, bounded(withoutCredentials(detail), maxDetail), time.Now().UTC())
	return err
}

// AuditLog returns the latest changes, newest first.
func (s *Store) AuditLog(limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(s.db.Rebind(
		"SELECT id, username, action, detail, created_at FROM policy_audit ORDER BY id DESC LIMIT ?"), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.Username, &e.Action, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// The columns a dependency is stored in, in the order of values and scanRecord.
const recordColumns = "ecosystem, name, spec, version, source_type, source_url, extra_sources, file_path, " +
	"line_number, direct, scope, replaces, git_ref, pinned, outside_repo, note, lookup_state, advisories, " +
	"own_package, private_scope"

func jsonList(value any, length int) string {
	if length == 0 {
		return "[]"
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "[]"
	}
	return string(data)
}

func values(d Dependency) []any {
	return []any{d.Ecosystem, d.Name, d.Spec, d.Version, d.SourceType, d.SourceURL,
		jsonList(d.ExtraSources, len(d.ExtraSources)), d.File, d.Line, d.Direct, d.Scope, d.Replaces, d.GitRef,
		d.Pinned, d.OutsideRepo, d.Note, d.Lookup, jsonList(d.Advisories, len(d.Advisories)),
		d.OwnPackage, d.PrivateScope}
}

// scanRecord reads the leading columns of a row followed by recordColumns.
func scanRecord(rows *sql.Rows, leading ...any) (Dependency, error) {
	var d Dependency
	var extras, advisories string
	targets := append(leading, &d.Ecosystem, &d.Name, &d.Spec, &d.Version, &d.SourceType, &d.SourceURL,
		&extras, &d.File, &d.Line, &d.Direct, &d.Scope, &d.Replaces, &d.GitRef,
		&d.Pinned, &d.OutsideRepo, &d.Note, &d.Lookup, &advisories, &d.OwnPackage, &d.PrivateScope)
	if err := rows.Scan(targets...); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(extras), &d.ExtraSources); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(advisories), &d.Advisories); err != nil {
		return d, err
	}
	return d, nil
}

// fingerprint identifies a declaration across scans. The line is left out: a
// declaration that moves is still the same one.
func fingerprint(d Dependency) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{d.Ecosystem, d.Name, d.Spec, d.Version,
		d.SourceType, d.SourceURL, d.File, d.Scope, d.Replaces}, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// Scan says where the dependencies of a scan belong.
type Scan struct {
	ProjectID, JobID int64
	Branch           string
}

// Save evaluates the dependencies found by a scan and stores them. Declarations
// stored before are updated in place. Those no longer found are removed, but
// only from files the scan has read. The caller holds LockPolicy.
func (s *Store) Save(tx *sql.Tx, scan Scan, found []Dependency, superseded func(file string) bool) error {
	policy, err := s.load(tx)
	if err != nil {
		return err
	}

	type record struct {
		id               int64
		file, advisories string
	}
	existing := map[string]record{}
	rows, err := tx.Query(s.db.Rebind(
		"SELECT id, fingerprint, file_path, advisories FROM dependency_records WHERE project_id = ? AND branch = ?"),
		scan.ProjectID, scan.Branch)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r record
		var key string
		if err := rows.Scan(&r.id, &key, &r.file, &r.advisories); err != nil {
			return err
		}
		existing[key] = r
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	columns := strings.Split(recordColumns, ", ")
	insert := s.db.Rebind("INSERT INTO dependency_records (project_id, scan_job_id, branch, fingerprint, " +
		recordColumns + ", severity, severity_rank, category, reason, rule_id, created_at, updated_at) VALUES (" +
		strings.TrimSuffix(strings.Repeat("?, ", 4+len(columns)+7), ", ") + ")")
	update := s.db.Rebind("UPDATE dependency_records SET scan_job_id = ?, " + strings.Join(columns, " = ?, ") +
		" = ?, severity = ?, severity_rank = ?, category = ?, reason = ?, rule_id = ?, updated_at = ? WHERE id = ?")

	now := time.Now().UTC()
	occurrences := map[string]int{}
	seen := map[string]bool{}
	for _, d := range found {
		base := fingerprint(d)
		occurrences[base]++
		key := base + "-" + strconv.Itoa(occurrences[base])
		seen[key] = true
		r, stored := existing[key]
		// Reports found before stay until they can be checked again.
		if stored && !d.checked && len(d.Advisories) == 0 {
			if err := json.Unmarshal([]byte(r.advisories), &d.Advisories); err != nil {
				return err
			}
		}
		v := policy.Evaluate(d, scan.ProjectID)
		verdict := []any{v.Severity.String(), int(v.Severity), v.Category, v.Reason, v.RuleID}

		var args []any
		statement := insert
		if stored {
			statement = update
			args = append(append(append(append(args, scan.JobID), values(d)...), verdict...), now, r.id)
		} else {
			args = append(args, scan.ProjectID, scan.JobID, scan.Branch, key)
			args = append(append(append(args, values(d)...), verdict...), now, now)
		}
		if _, err := tx.Exec(statement, args...); err != nil {
			return err
		}
	}
	for key, r := range existing {
		if !seen[key] && superseded(r.file) {
			if _, err := tx.Exec(s.db.Rebind("DELETE FROM dependency_records WHERE id = ?"), r.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// Reevaluate applies the policy to the stored dependencies, without a new
// scan. It returns how many verdicts changed.
func (s *Store) Reevaluate() (int, error) {
	defer LockPolicy()()
	policy, err := s.load(s.db)
	if err != nil {
		return 0, err
	}
	const page = 1000
	last, total := int64(0), 0
	for {
		rows, err := s.db.Query(s.db.Rebind("SELECT id, project_id, severity, category, reason, rule_id, "+
			recordColumns+" FROM dependency_records WHERE id > ? ORDER BY id LIMIT "+strconv.Itoa(page)), last)
		if err != nil {
			return total, err
		}
		type change struct {
			id      int64
			verdict Verdict
		}
		var changes []change
		read := 0
		for rows.Next() {
			var id, projectID, ruleID int64
			var severity, category, reason string
			d, err := scanRecord(rows, &id, &projectID, &severity, &category, &reason, &ruleID)
			if err != nil {
				rows.Close()
				return total, err
			}
			read++
			last = id
			v := policy.Evaluate(d, projectID)
			if v.Severity.String() != severity || v.Category != category || v.Reason != reason || v.RuleID != ruleID {
				changes = append(changes, change{id, v})
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return total, err
		}

		if len(changes) > 0 {
			tx, err := s.db.Begin()
			if err != nil {
				return total, err
			}
			for _, c := range changes {
				v := c.verdict
				if _, err := tx.Exec(s.db.Rebind(`UPDATE dependency_records SET severity = ?, severity_rank = ?,
						category = ?, reason = ?, rule_id = ?, updated_at = ? WHERE id = ?`),
					v.Severity.String(), int(v.Severity), v.Category, v.Reason, v.RuleID, time.Now().UTC(), c.id); err != nil {
					tx.Rollback()
					return total, err
				}
			}
			if err := tx.Commit(); err != nil {
				return total, err
			}
			total += len(changes)
		}
		if read < page {
			return total, nil
		}
	}
}

// ExpireRules applies the policy again once a rule has expired.
func (s *Store) ExpireRules() error {
	rows, err := s.db.Query("SELECT id, expires_at FROM dependency_rules WHERE expires_at IS NOT NULL AND lapsed = FALSE")
	if err != nil {
		return err
	}
	defer rows.Close()
	var expired []int64
	for rows.Next() {
		var id int64
		var at sql.NullTime
		if err := rows.Scan(&id, &at); err != nil {
			return err
		}
		if at.Valid && !at.Time.After(time.Now()) {
			expired = append(expired, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if len(expired) == 0 {
		return nil
	}
	if _, err := s.Reevaluate(); err != nil {
		return err
	}
	for _, id := range expired {
		if _, err := s.db.Exec(s.db.Rebind("UPDATE dependency_rules SET lapsed = TRUE WHERE id = ?"), id); err != nil {
			return err
		}
	}
	return nil
}
