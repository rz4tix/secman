package handlers

import (
	"database/sql"
	"encoding/csv"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/deps"
	"github.com/rz4tix/secman/internal/models"
)

// ExternalSourceHandler serves the results of external source scans and the
// allowlist of hosts they trust.
type ExternalSourceHandler struct {
	db     *database.DB
	access *ProjectAccess
	// A trusted host also counts as an approved source of dependencies.
	policy *deps.Store
}

// NewExternalSourceHandler creates a new ExternalSourceHandler.
func NewExternalSourceHandler(db *database.DB, access *ProjectAccess) *ExternalSourceHandler {
	return &ExternalSourceHandler{db: db, access: access, policy: deps.NewStore(db)}
}

// ExternalSourceFindingWithProject adds what is needed to show and link a finding.
type ExternalSourceFindingWithProject struct {
	models.ExternalSourceFinding
	ProjectName              string `json:"project_name"`
	ProjectPathWithNamespace string `json:"project_path_with_namespace"`
	ProjectWebURL            string `json:"project_web_url"`
}

const externalSourceFrom = " FROM external_source_findings esf JOIN gitlab_projects gp ON gp.id = esf.project_id WHERE "

const externalSourceColumns = `SELECT esf.id, esf.project_id, esf.scan_job_id, esf.branch, esf.file_path,
	esf.line_number, esf.source_url, esf.owner, esf.source_type, esf.risk_level, esf.risk_reason, esf.created_at,
	gp.name, gp.path_with_namespace, gp.web_url`

func scanExternalSourceFinding(row rowScanner) (ExternalSourceFindingWithProject, error) {
	var f ExternalSourceFindingWithProject
	err := row.Scan(&f.ID, &f.ProjectID, &f.ScanJobID, &f.Branch, &f.FilePath,
		&f.LineNumber, &f.SourceURL, &f.Owner, &f.SourceType, &f.RiskLevel, &f.RiskReason, &f.CreatedAt,
		&f.ProjectName, &f.ProjectPathWithNamespace, &f.ProjectWebURL)
	return f, err
}

// filter builds the condition of a list from the query string, limited to the
// projects the caller may see.
func (h *ExternalSourceHandler) filter(r *http.Request) (string, []any) {
	condition, args := h.access.scope(r, "esf.project_id")
	where := "1 = 1" + condition
	for _, filter := range []string{"project_id", "risk_level", "source_type"} {
		if value := r.URL.Query().Get(filter); value != "" {
			if filter == "project_id" {
				if _, err := strconv.ParseInt(value, 10, 64); err != nil {
					value = "0"
				}
			}
			where += " AND esf." + filter + " = ?"
			args = append(args, value)
		}
	}
	return searchFilter(r, where, args, "esf.source_url", "esf.owner", "esf.file_path", "gp.name")
}

const externalSourceOrder = ", esf.project_id, esf.file_path, esf.line_number, esf.id"

func (h *ExternalSourceHandler) writeFindings(w http.ResponseWriter, r *http.Request, where string, args []any) {
	page, perPage := parsePagination(r)

	var total int
	if err := h.db.QueryRow(h.db.Rebind("SELECT COUNT(*)"+externalSourceFrom+where), args...).Scan(&total); err != nil {
		log.Printf("[ExtSource] Error counting findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
		return
	}

	rows, err := h.db.Query(h.db.Rebind(externalSourceColumns+externalSourceFrom+where+
		" ORDER BY "+rankSQL("esf.risk_level")+externalSourceOrder+" LIMIT ? OFFSET ?"),
		append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		log.Printf("[ExtSource] Error querying findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query findings")
		return
	}
	defer rows.Close()

	findings := []ExternalSourceFindingWithProject{}
	for rows.Next() {
		f, err := scanExternalSourceFinding(rows)
		if err != nil {
			log.Printf("[ExtSource] Error reading finding row: %v", err)
			continue
		}
		findings = append(findings, f)
	}

	writePage(w, "items", findings, total, page, perPage)
}

// ListFindings handles GET /api/v1/external-source/findings
func (h *ExternalSourceHandler) ListFindings(w http.ResponseWriter, r *http.Request) {
	where, args := h.filter(r)
	h.writeFindings(w, r, where, args)
}

// ListProjectFindings handles GET /api/v1/external-source/projects/{id}/findings
func (h *ExternalSourceHandler) ListProjectFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok || !h.access.require(w, r, id) {
		return
	}
	where, args := h.filter(r)
	h.writeFindings(w, r, where+" AND esf.project_id = ?", append(args, id))
}

// Spreadsheets run a cell starting with one of these as a formula, and the
// values come from repository files. Where the list separator is ";" or a file
// is read as tab-separated, a cell also starts after those within a value.
func csvText(s string) string {
	var b strings.Builder
	start := true
	for _, r := range s {
		if start && strings.ContainsRune("=+-@\t\r", r) {
			b.WriteByte('\'')
		}
		b.WriteRune(r)
		start = strings.ContainsRune(";\t\r\n", r)
	}
	return b.String()
}

// ExportCSV handles GET /api/v1/external-source/export
func (h *ExternalSourceHandler) ExportCSV(w http.ResponseWriter, r *http.Request) {
	where, args := h.filter(r)
	rows, err := h.db.Query(h.db.Rebind(externalSourceColumns+externalSourceFrom+where+
		" ORDER BY "+rankSQL("esf.risk_level")+externalSourceOrder), args...)
	if err != nil {
		log.Printf("[ExtSource] Error exporting: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to export findings")
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="external_sources.csv"`)

	out := csv.NewWriter(w)
	out.Write([]string{"Finding ID", "Project", "Path", "Branch", "File", "Line", "Source", "Owner",
		"Source Type", "Risk Level", "Risk Reason", "Found At"})
	for rows.Next() {
		f, err := scanExternalSourceFinding(rows)
		if err != nil {
			log.Printf("[ExtSource] Error reading finding row: %v", err)
			continue
		}
		record := []string{f.ProjectName, f.ProjectPathWithNamespace, f.Branch, f.FilePath, strconv.Itoa(f.LineNumber),
			f.SourceURL, f.Owner, f.SourceType, f.RiskLevel, f.RiskReason}
		for i := range record {
			record[i] = csvText(record[i])
		}
		out.Write(append(append([]string{strconv.FormatInt(f.ID, 10)}, record...), f.CreatedAt.Format(time.RFC3339)))
	}
	out.Flush()
}

// ListAllowlist handles GET /api/v1/external-source/allowlist
func (h *ExternalSourceHandler) ListAllowlist(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.Query("SELECT id, host, label, created_at FROM external_source_allowlist ORDER BY host")
	if err != nil {
		log.Printf("[ExtSource] Error querying allowlist: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query allowlist")
		return
	}
	defer rows.Close()

	entries := []models.ExternalSourceAllowlist{}
	for rows.Next() {
		var e models.ExternalSourceAllowlist
		if err := rows.Scan(&e.ID, &e.Host, &e.Label, &e.CreatedAt); err != nil {
			log.Printf("[ExtSource] Error reading allowlist row: %v", err)
			continue
		}
		entries = append(entries, e)
	}

	response.WriteJSON(w, http.StatusOK, entries)
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// allowlistHost reduces what was typed to a host name. It must have a dot: an
// entry such as "com" would trust everything under it.
func allowlistHost(input string) (string, bool) {
	input = strings.ToLower(strings.TrimSpace(input))
	if strings.Contains(input, "://") {
		u, err := url.Parse(input)
		if err != nil {
			return "", false
		}
		input = u.Host
	}
	input = strings.TrimSuffix(input, "/")
	if host, _, err := net.SplitHostPort(input); err == nil {
		input = host
	}
	return input, len(input) <= 253 && hostName.MatchString(input)
}

// CreateAllowlist handles POST /api/v1/external-source/allowlist
func (h *ExternalSourceHandler) CreateAllowlist(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Host  string `json:"host"`
		Label string `json:"label"`
	}
	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	host, ok := allowlistHost(input.Host)
	if !ok {
		response.WriteError(w, http.StatusBadRequest, "enter a host name such as git.example.com")
		return
	}
	label := strings.TrimSpace(input.Label)

	entry := models.ExternalSourceAllowlist{Host: host, Label: label}
	err := h.db.QueryRow(h.db.Rebind(`INSERT INTO external_source_allowlist (host, label) VALUES (?, ?)
		ON CONFLICT (host) DO NOTHING RETURNING id, created_at`), host, label).Scan(&entry.ID, &entry.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		response.WriteError(w, http.StatusConflict, "host is already on the allowlist")
		return
	}
	if err != nil {
		log.Printf("[ExtSource] Error creating allowlist entry: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to create allowlist entry")
		return
	}
	if !applyPolicyChange(w, r, h.policy, "trusted_host.add", host) {
		return
	}

	response.WriteJSON(w, http.StatusCreated, entry)
}

// DeleteAllowlist handles DELETE /api/v1/external-source/allowlist/{id}
func (h *ExternalSourceHandler) DeleteAllowlist(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid allowlist id")
		return
	}
	var host string
	err = h.db.QueryRow(h.db.Rebind("DELETE FROM external_source_allowlist WHERE id = ? RETURNING host"), id).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		response.WriteError(w, http.StatusNotFound, "allowlist entry not found")
		return
	}
	if err != nil {
		log.Printf("[ExtSource] Error deleting allowlist entry: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to delete allowlist entry")
		return
	}
	if !applyPolicyChange(w, r, h.policy, "trusted_host.delete", host) {
		return
	}
	response.WriteJSON(w, http.StatusOK, map[string]string{"message": "allowlist entry deleted"})
}

// TriggerExternalSourceScan handles POST /api/v1/external-source/projects/{id}/scan
func (h *ExternalSourceHandler) TriggerExternalSourceScan(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok {
		return
	}
	var name string
	err := h.db.QueryRow(h.db.Rebind("SELECT name FROM gitlab_projects WHERE id = ?"), id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	var running bool
	err = h.db.QueryRow(h.db.Rebind(`SELECT EXISTS(SELECT 1 FROM scan_jobs
		WHERE project_id = ? AND scan_type = ? AND status IN ('pending', 'scanning'))`),
		id, models.ScanTypeExternalSource).Scan(&running)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query scan jobs")
		return
	}
	if running {
		response.WriteError(w, http.StatusConflict, "an external source scan is already queued or running for this project")
		return
	}

	now := time.Now()
	var jobID int64
	err = h.db.QueryRow(h.db.Rebind(`INSERT INTO scan_jobs (project_id, branch, scan_type, status, started_at, created_at)
		VALUES (?, '', ?, 'pending', ?, ?) RETURNING id`), id, models.ScanTypeExternalSource, now, now).Scan(&jobID)
	if err != nil {
		log.Printf("[ExtSource] Error creating scan job: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to create scan job")
		return
	}

	response.WriteJSON(w, http.StatusCreated, map[string]any{
		"scan_job_id": jobID,
		"message":     "external source scan queued",
		"project_id":  id,
	})
}
