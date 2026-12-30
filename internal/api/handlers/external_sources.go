package handlers

import (
	"encoding/csv"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

type ExternalSourceHandler struct {
	db *database.DB
}

func NewExternalSourceHandler(db *database.DB) *ExternalSourceHandler {
	return &ExternalSourceHandler{db: db}
}

func (h *ExternalSourceHandler) p(query string) string {
	if h.db.Type != "postgres" {
		return query
	}
	n := 0
	result := make([]byte, 0, len(query)*2)
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			n++
			result = append(result, []byte(fmt.Sprintf("$%d", n))...)
		} else {
			result = append(result, query[i])
		}
	}
	return string(result)
}

type ExternalSourceFindingWithProject struct {
	models.ExternalSourceFinding
	ProjectName              string `json:"project_name"`
	ProjectPathWithNamespace string `json:"project_path_with_namespace"`
}

// ListFindings handles GET /api/v1/external-source/findings
func (h *ExternalSourceHandler) ListFindings(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	offset := (page - 1) * perPage
	projectIDStr := r.URL.Query().Get("project_id")
	riskLevel := r.URL.Query().Get("risk_level")
	sourceType := r.URL.Query().Get("source_type")

	var total int
	var args []interface{}
	whereClauses := []string{}

	if projectIDStr != "" {
		whereClauses = append(whereClauses, "esf.project_id = ?")
		args = append(args, projectIDStr)
	}
	if riskLevel != "" {
		whereClauses = append(whereClauses, "esf.risk_level = ?")
		args = append(args, riskLevel)
	}
	if sourceType != "" {
		whereClauses = append(whereClauses, "esf.source_type = ?")
		args = append(args, sourceType)
	}

	whereSQL := ""
	if len(whereClauses) > 0 {
		whereSQL = " WHERE " + strings.Join(whereClauses, " AND ")
	}

	countQuery := "SELECT COUNT(*) FROM external_source_findings esf" + whereSQL
	err := h.db.QueryRow(h.p(countQuery), args...).Scan(&total)
	if err != nil {
		log.Printf("[ExtSourceHandler] Error counting: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
		return
	}

	query := `SELECT esf.id, esf.project_id, esf.scan_job_id, esf.branch, esf.file_path,
		esf.line_number, esf.source_url, esf.owner, esf.source_type, esf.risk_level,
		esf.risk_reason, esf.created_at,
		gp.name, gp.path_with_namespace
		FROM external_source_findings esf
		JOIN gitlab_projects gp ON gp.id = esf.project_id` + whereSQL +
		" ORDER BY esf.risk_level DESC, esf.created_at DESC"

	var fullArgs []interface{}
	fullArgs = append(fullArgs, args...)
	if h.db.Type == "postgres" {
		query += fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)
	} else {
		query += " LIMIT ? OFFSET ?"
	}
	fullArgs = append(fullArgs, perPage, offset)

	rows, err := h.db.Query(h.p(query), fullArgs...)
	if err != nil {
		log.Printf("[ExtSourceHandler] Error querying: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query findings")
		return
	}
	defer rows.Close()

	findings := []ExternalSourceFindingWithProject{}
	for rows.Next() {
		var f ExternalSourceFindingWithProject
		if err := rows.Scan(&f.ID, &f.ProjectID, &f.ScanJobID, &f.Branch, &f.FilePath,
			&f.LineNumber, &f.SourceURL, &f.Owner, &f.SourceType, &f.RiskLevel,
			&f.RiskReason, &f.CreatedAt,
			&f.ProjectName, &f.ProjectPathWithNamespace); err != nil {
			log.Printf("[ExtSourceHandler] Error scanning row: %v", err)
			continue
		}
		findings = append(findings, f)
	}

	totalPages := (total + perPage - 1) / perPage
	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"items":       findings,
		"total":       total,
		"page":        page,
		"per_page":    perPage,
		"total_pages": totalPages,
	})
}

// ListProjectFindings handles GET /api/v1/external-source/projects/{id}/findings
func (h *ExternalSourceHandler) ListProjectFindings(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project id")
		return
	}

	page, perPage := parsePagination(r)
	offset := (page - 1) * perPage

	var total int
	err = h.db.QueryRow(h.p("SELECT COUNT(*) FROM external_source_findings WHERE project_id = ?"), projectID).Scan(&total)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
		return
	}

	query := `SELECT id, project_id, scan_job_id, branch, file_path,
		line_number, source_url, owner, source_type, risk_level,
		risk_reason, created_at
		FROM external_source_findings
		WHERE project_id = ?
		ORDER BY risk_level DESC, created_at DESC
		LIMIT ? OFFSET ?`

	rows, err := h.db.Query(h.p(query), projectID, perPage, offset)
	if err != nil {
		log.Printf("[ExtSourceHandler] Error querying project findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query findings")
		return
	}
	defer rows.Close()

	findings := []models.ExternalSourceFinding{}
	for rows.Next() {
		var f models.ExternalSourceFinding
		if err := rows.Scan(&f.ID, &f.ProjectID, &f.ScanJobID, &f.Branch, &f.FilePath,
			&f.LineNumber, &f.SourceURL, &f.Owner, &f.SourceType, &f.RiskLevel,
			&f.RiskReason, &f.CreatedAt); err != nil {
			continue
		}
		findings = append(findings, f)
	}

	totalPages := (total + perPage - 1) / perPage
	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"items":       findings,
		"total":       total,
		"page":        page,
		"per_page":    perPage,
		"total_pages": totalPages,
	})
}

// ListAllowlist handles GET /api/v1/external-source/allowlist
func (h *ExternalSourceHandler) ListAllowlist(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.Query("SELECT id, host, label, created_at FROM external_source_allowlist ORDER BY host ASC")
	if err != nil {
		log.Printf("[ExtSourceHandler] Error querying allowlist: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query allowlist")
		return
	}
	defer rows.Close()

	entries := []models.ExternalSourceAllowlist{}
	for rows.Next() {
		var e models.ExternalSourceAllowlist
		if err := rows.Scan(&e.ID, &e.Host, &e.Label, &e.CreatedAt); err != nil {
			continue
		}
		entries = append(entries, e)
	}

	response.WriteJSON(w, http.StatusOK, entries)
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

	input.Host = strings.TrimSpace(input.Host)
	if input.Host == "" {
		response.WriteError(w, http.StatusBadRequest, "host is required")
		return
	}

	now := time.Now()
	var id int64
	if h.db.Type == "postgres" {
		err := h.db.QueryRow(
			"INSERT INTO external_source_allowlist (host, label, created_at) VALUES ($1, $2, $3) RETURNING id",
			input.Host, input.Label, now,
		).Scan(&id)
		if err != nil {
			if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
				response.WriteError(w, http.StatusConflict, "host already exists in allowlist")
				return
			}
			log.Printf("[ExtSourceHandler] Error creating allowlist entry: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to create allowlist entry")
			return
		}
	} else {
		res, execErr := h.db.Exec(
			"INSERT INTO external_source_allowlist (host, label, created_at) VALUES (?, ?, ?)",
			input.Host, input.Label, now,
		)
		if execErr != nil {
			if strings.Contains(execErr.Error(), "UNIQUE") || strings.Contains(execErr.Error(), "unique") {
				response.WriteError(w, http.StatusConflict, "host already exists in allowlist")
				return
			}
			log.Printf("[ExtSourceHandler] Error creating allowlist entry: %v", execErr)
			response.WriteError(w, http.StatusInternalServerError, "failed to create allowlist entry")
			return
		}
		id, _ = res.LastInsertId()
	}

	response.WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"id":    id,
		"host":  input.Host,
		"label": input.Label,
	})
}

// DeleteAllowlist handles DELETE /api/v1/external-source/allowlist/{id}
func (h *ExternalSourceHandler) DeleteAllowlist(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid allowlist id")
		return
	}

	if h.db.Type == "postgres" {
		_, err = h.db.Exec("DELETE FROM external_source_allowlist WHERE id = $1", id)
	} else {
		_, err = h.db.Exec("DELETE FROM external_source_allowlist WHERE id = ?", id)
	}
	if err != nil {
		log.Printf("[ExtSourceHandler] Error deleting allowlist entry: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to delete allowlist entry")
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message": "allowlist entry deleted",
		"id":      id,
	})
}


// ExportCSV handles GET /api/v1/external-source/export
func (h *ExternalSourceHandler) ExportCSV(w http.ResponseWriter, r *http.Request) {
	projectIDStr := r.URL.Query().Get("project_id")

	var args []interface{}
	whereSQL := ""
	if projectIDStr != "" {
		whereSQL = " WHERE esf.project_id = ?"
		args = append(args, projectIDStr)
	}

	query := `SELECT esf.id, esf.project_id, esf.branch, esf.file_path,
		esf.line_number, esf.source_url, esf.owner, esf.source_type, esf.risk_level,
		esf.risk_reason, esf.created_at,
		gp.name, gp.path_with_namespace
		FROM external_source_findings esf
		JOIN gitlab_projects gp ON gp.id = esf.project_id` + whereSQL +
		" ORDER BY esf.risk_level DESC, esf.created_at DESC"

	rows, err := h.db.Query(h.p(query), args...)
	if err != nil {
		log.Printf("[ExtSourceHandler] Error exporting: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to export findings")
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=external_sources_export.csv")

	csvWriter := csv.NewWriter(w)
	csvWriter.Write([]string{"ID", "Project", "Path", "Branch", "File", "Line", "Source URL", "Owner",
		"Source Type", "Risk Level", "Risk Reason", "Created At"})

	for rows.Next() {
		var id, projectID int64
		var branch, filePath, sourceURL, owner, sourceType, riskLevel, riskReason string
		var lineNumber int
		var createdAt time.Time
		var projectName, projectPath string

		if err := rows.Scan(&id, &projectID, &branch, &filePath,
			&lineNumber, &sourceURL, &owner, &sourceType, &riskLevel,
			&riskReason, &createdAt, &projectName, &projectPath); err != nil {
			continue
		}

		csvWriter.Write([]string{
			strconv.FormatInt(id, 10),
			projectName,
			projectPath,
			branch,
			filePath,
			strconv.Itoa(lineNumber),
			sourceURL,
			owner,
			sourceType,
			riskLevel,
			riskReason,
			createdAt.Format(time.RFC3339),
		})
	}
	csvWriter.Flush()
}

// TriggerExternalSourceScan handles POST /api/v1/external-source/projects/{id}/scan
func (h *ExternalSourceHandler) TriggerExternalSourceScan(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project id")
		return
	}

	var gitlabID int
	var defaultBranch string
	err = h.db.QueryRow(
		"SELECT gitlab_id, COALESCE(default_branch, 'main') FROM gitlab_projects WHERE id = $1",
		projectID,
	).Scan(&gitlabID, &defaultBranch)
	if err != nil {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}

	var running bool
	err = h.db.QueryRow(
		"SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = $1 AND status = 'scanning' AND scan_type = 'external_source')",
		projectID,
	).Scan(&running)
	if err == nil && running {
		response.WriteError(w, http.StatusConflict, "an external source scan is already running for this project")
		return
	}

	now := time.Now()
	var jobID int64
	if h.db.Type == "postgres" {
		err = h.db.QueryRow(
			"INSERT INTO scan_jobs (project_id, branch, scan_type, status, started_at, created_at) VALUES ($1, $2, 'external_source', 'pending', $3, $3) RETURNING id",
			projectID, defaultBranch, now,
		).Scan(&jobID)
	} else {
		res, execErr := h.db.Exec(
			"INSERT INTO scan_jobs (project_id, branch, scan_type, status, started_at, created_at) VALUES (?, ?, 'external_source', 'pending', ?, ?)",
			projectID, defaultBranch, now, now,
		)
		if execErr != nil {
			err = execErr
		} else {
			jobID, _ = res.LastInsertId()
		}
	}
	if err != nil {
		log.Printf("[ExtSourceHandler] Error creating scan job: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to create scan job")
		return
	}

	response.WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"scan_job_id": jobID,
		"message":     "external source scan queued",
		"project_id":  projectID,
	})
}

