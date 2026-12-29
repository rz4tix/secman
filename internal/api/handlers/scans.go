package handlers

import (
"database/sql"
"fmt"
"log"
"net/http"
"strconv"
"strings"
"time"

"github.com/go-chi/chi/v5"

"github.com/rz4tix/secman/internal/api/response"
"github.com/rz4tix/secman/internal/database"
"github.com/rz4tix/secman/internal/gitlab"
"github.com/rz4tix/secman/internal/models"
)

// ScanHandler handles project listing and scan execution endpoints.
type ScanHandler struct {
db *database.DB
}

// NewScanHandler creates a new ScanHandler.
func NewScanHandler(db *database.DB) *ScanHandler {
return &ScanHandler{db: db}
}


// getClient returns a GitLab client from the database connection.
// If no connection is configured, returns nil and an error.
func (h *ScanHandler) getClient() (*gitlab.Client, error) {
	return gitlab.NewClientFromDB(h.db)
}


// ProjectWithStatus extends GitLabProject with repository scan info.
type ProjectWithStatus struct {
models.GitLabProject
ScanStatus  models.ScanStatus `json:"scan_status"`
LastScanned *time.Time        `json:"last_scanned_at,omitempty"`
}

// ScanJobWithProject extends ScanJob with project name for display.
type ScanJobWithProject struct {
models.ScanJob
ProjectName              string `json:"project_name"`
ProjectPathWithNamespace string `json:"project_path_with_namespace"`
}

// BranchWithFindings holds findings count per branch.
type BranchWithFindings struct {
	Branch       string `json:"branch"`
	OpenCount    int    `json:"open_count"`
	TotalCount   int    `json:"total_count"`
}

// ListProjects handles GET /api/v1/projects
func (h *ScanHandler) ListProjects(w http.ResponseWriter, r *http.Request) {
query := `SELECT gp.id, gp.gitlab_id, gp.group_id, gp.name, gp.path_with_namespace,
gp.web_url, gp.default_branch, gp.description, gp.created_at, gp.updated_at,
COALESCE(r.scan_status, 'pending') AS scan_status,
r.last_scanned_at
FROM gitlab_projects gp
LEFT JOIN repositories r ON r.project_id = gp.id
WHERE gp.is_empty = FALSE
ORDER BY gp.name ASC`

rows, err := h.db.Query(query)
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to query projects")
return
}
defer rows.Close()

projects := []ProjectWithStatus{}
for rows.Next() {
var p ProjectWithStatus
err := rows.Scan(&p.ID, &p.GitLabID, &p.GroupID, &p.Name, &p.PathWithNamespace,
&p.WebURL, &p.DefaultBranch, &p.Description, &p.CreatedAt, &p.UpdatedAt,
&p.ScanStatus, &p.LastScanned)
if err != nil {
continue
}
projects = append(projects, p)
}

response.WriteJSON(w, http.StatusOK, projects)
}


// GetProject handles GET /api/v1/projects/{id}
func (h *ScanHandler) GetProject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project id")
		return
	}

	var p ProjectWithStatus
	err = h.db.QueryRow(
		`SELECT gp.id, gp.gitlab_id, gp.group_id, gp.name, gp.path_with_namespace,
		 gp.web_url, gp.default_branch, gp.description, gp.created_at, gp.updated_at,
		 COALESCE(r.scan_status, 'pending') AS scan_status,
		 r.last_scanned_at
		 FROM gitlab_projects gp
		 LEFT JOIN repositories r ON r.project_id = gp.id
		 WHERE gp.id = $1`, id,
	).Scan(&p.ID, &p.GitLabID, &p.GroupID, &p.Name, &p.PathWithNamespace,
		&p.WebURL, &p.DefaultBranch, &p.Description, &p.CreatedAt, &p.UpdatedAt,
		&p.ScanStatus, &p.LastScanned)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	response.WriteJSON(w, http.StatusOK, p)
}

// ListProjectBranches handles GET /api/v1/projects/{id}/branches
func (h *ScanHandler) ListProjectBranches(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project id")
		return
	}

	// Get GitLab client from database
	client, err := h.getClient()
	if err != nil {
		response.WriteError(w, http.StatusFailedDependency, "GitLab client not configured: "+err.Error())
		return
	}

	// Get gitlab project ID
	var gitlabID int
	err = h.db.QueryRow("SELECT gitlab_id FROM gitlab_projects WHERE id = ?", id).Scan(&gitlabID)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	branches, err := client.ListBranches(gitlabID)
	if err != nil {
		response.WriteError(w, http.StatusFailedDependency, "failed to fetch branches: "+err.Error())
		return
	}

	// Get scan status for each branch from scan_jobs
	type BranchWithStatus struct {
		Name      string           `json:"name"`
		Default   bool             `json:"default"`
		ScanStatus models.ScanStatus `json:"scan_status"`
		LastScanned *time.Time     `json:"last_scanned_at,omitempty"`
	}

	var result []BranchWithStatus
	for _, b := range branches {
		bs := BranchWithStatus{
			Name:    b.Name,
			Default: b.Default,
		}
		// Get latest scan job for this branch
		var scanStatus models.ScanStatus
		var lastScanned *time.Time
		err := h.db.QueryRow(
			`SELECT status, completed_at FROM scan_jobs 
			 WHERE project_id = $1 AND branch = $2 AND status IN ('completed', 'failed')
			 ORDER BY created_at DESC LIMIT 1`,
			id, b.Name,
		).Scan(&scanStatus, &lastScanned)
		if err == nil {
			bs.ScanStatus = scanStatus
			bs.LastScanned = lastScanned
		} else {
			bs.ScanStatus = models.ScanStatusPending
		}
		result = append(result, bs)
	}

	response.WriteJSON(w, http.StatusOK, result)
}


// ListScanJobs handles GET /api/v1/scan-jobs
func (h *ScanHandler) ListScanJobs(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	offset := (page - 1) * perPage

	var total int
	if h.db.Type == "postgres" {
		err := h.db.QueryRow(`SELECT COUNT(*) FROM scan_jobs`).Scan(&total)
		if err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to count scan jobs")
			return
		}
	} else {
		err := h.db.QueryRow(`SELECT COUNT(*) FROM scan_jobs`).Scan(&total)
		if err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to count scan jobs")
			return
		}
	}

	var query string
	if h.db.Type == "postgres" {
		query = `SELECT sj.id, sj.project_id, sj.status, sj.started_at, sj.completed_at,
COALESCE(sj.error_message, ''), sj.created_at, COALESCE(sj.branch, ''),
gp.name, gp.path_with_namespace
FROM scan_jobs sj
JOIN gitlab_projects gp ON gp.id = sj.project_id
ORDER BY sj.created_at DESC
LIMIT $1 OFFSET $2`
	} else {
		query = `SELECT sj.id, sj.project_id, sj.status, sj.started_at, sj.completed_at,
COALESCE(sj.error_message, ''), sj.created_at, COALESCE(sj.branch, ''),
gp.name, gp.path_with_namespace
FROM scan_jobs sj
JOIN gitlab_projects gp ON gp.id = sj.project_id
ORDER BY sj.created_at DESC
LIMIT ? OFFSET ?`
	}

	rows, err := h.db.Query(query, perPage, offset)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query scan jobs")
		return
	}
	defer rows.Close()

	jobs := []ScanJobWithProject{}
	for rows.Next() {
		var j ScanJobWithProject
		err := rows.Scan(&j.ID, &j.ProjectID, &j.Status, &j.StartedAt, &j.CompletedAt,
			&j.ErrorMessage, &j.CreatedAt, &j.Branch,
			&j.ProjectName, &j.ProjectPathWithNamespace)
		if err != nil {
			continue
		}
		jobs = append(jobs, j)
	}

	totalPages := (total + perPage - 1) / perPage
	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"items":       jobs,
		"total":       total,
		"page":        page,
		"per_page":    perPage,
		"total_pages": totalPages,
	})
}

// GetScanJob handles GET /api/v1/scan-jobs/{id}
func (h *ScanHandler) GetScanJob(w http.ResponseWriter, r *http.Request) {
id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
if err != nil {
response.WriteError(w, http.StatusBadRequest, "invalid scan job id")
return
}

var j ScanJobWithProject
err = h.db.QueryRow(
`SELECT sj.id, sj.project_id, sj.status, sj.started_at, sj.completed_at,
COALESCE(sj.error_message, ''), sj.created_at, COALESCE(sj.branch, ''),
gp.name, gp.path_with_namespace
FROM scan_jobs sj
JOIN gitlab_projects gp ON gp.id = sj.project_id
WHERE sj.id = $1`, id,
).Scan(&j.ID, &j.ProjectID, &j.Status, &j.StartedAt, &j.CompletedAt,
&j.ErrorMessage, &j.CreatedAt, &j.Branch,
&j.ProjectName, &j.ProjectPathWithNamespace)
if err == sql.ErrNoRows {
response.WriteError(w, http.StatusNotFound, "scan job not found")
return
}
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to query scan job")
return
}

response.WriteJSON(w, http.StatusOK, j)
}

// TriggerScan handles POST /api/v1/projects/{id}/scan
// Creates a scan job for each branch of the project.
func (h *ScanHandler) TriggerScan(w http.ResponseWriter, r *http.Request) {
projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
if err != nil {
response.WriteError(w, http.StatusBadRequest, "invalid project id")
return
}

// Verify project exists and get gitlab_id + default_branch
var gitlabID int
var defaultBranch string
err = h.db.QueryRow(
"SELECT gitlab_id, COALESCE(default_branch, 'main') FROM gitlab_projects WHERE id = $1",
projectID,
).Scan(&gitlabID, &defaultBranch)
if err == sql.ErrNoRows {
response.WriteError(w, http.StatusNotFound, "project not found")
return
}
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to query project")
return
}

// Check if a scan is already running for any branch of this project
var running bool
err = h.db.QueryRow(
"SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = $1 AND status = 'scanning')",
projectID,
).Scan(&running)
if err == nil && running {
response.WriteError(w, http.StatusConflict, "a scan is already running for this project")
return
}

// Fetch all branches from GitLab
var branches []string
if client, err := h.getClient(); err == nil {
gitlabBranches, err := client.ListBranches(gitlabID)
if err == nil && len(gitlabBranches) > 0 {
for _, b := range gitlabBranches {
branches = append(branches, b.Name)
}
}
}
// Fall back to default branch if GitLab client not available or no branches
if len(branches) == 0 {
branches = []string{defaultBranch}
}

now := time.Now()
var jobIDs []int64
created := 0

for _, branch := range branches {
// Skip if this branch already has a pending/scanning job
var existing bool
h.db.QueryRow(
"SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = $1 AND branch = $2 AND status IN ('pending', 'scanning'))",
projectID, branch,
).Scan(&existing)
if existing {
continue
}

var jobID int64
if h.db.Type == "postgres" {
err = h.db.QueryRow(
"INSERT INTO scan_jobs (project_id, branch, status, started_at, created_at) VALUES ($1, $2, 'pending', $3, $3) RETURNING id",
projectID, branch, now,
).Scan(&jobID)
} else {
res, execErr := h.db.Exec(
"INSERT INTO scan_jobs (project_id, branch, status, started_at, created_at) VALUES (?, ?, 'pending', ?, ?)",
projectID, branch, now, now,
)
if execErr != nil {
err = execErr
} else {
jobID, _ = res.LastInsertId()
}
}
if err != nil {
log.Printf("[ScanHandler] Error creating scan job for project %d branch %s: %v", projectID, branch, err)
continue
}

jobIDs = append(jobIDs, jobID)
created++
}

// Upsert repository record with pending status
if h.db.Type == "postgres" {
_, err = h.db.Exec(
`INSERT INTO repositories (project_id, scan_status, last_scanned_at, created_at, updated_at)
 VALUES ($1, 'pending', $2, $2, $2)
 ON CONFLICT (project_id) DO UPDATE SET scan_status = 'pending', updated_at = $2`,
projectID, now,
)
} else {
_, err = h.db.Exec(
"INSERT OR IGNORE INTO repositories (project_id, scan_status, last_scanned_at, created_at, updated_at) VALUES (?, 'pending', ?, ?, ?)",
projectID, now, now, now,
)
if err == nil {
_, err = h.db.Exec(
"UPDATE repositories SET scan_status = 'pending', updated_at = ? WHERE project_id = ?",
now, projectID,
)
}
}
if err != nil {
log.Printf("[ScanHandler] warning: failed to upsert repository: %v", err)
}

response.WriteJSON(w, http.StatusCreated, map[string]interface{}{
"scan_job_ids": jobIDs,
"job_count":    created,
"branches":     branches,
"message":      fmt.Sprintf("scan queued for %d branch(es)", created),
})
}



// ScanAll handles POST /api/v1/projects/scan-all
func (h *ScanHandler) ScanAll(w http.ResponseWriter, r *http.Request) {
rows, err := h.db.Query("SELECT id FROM gitlab_projects")
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to query projects")
return
}
defer rows.Close()

var projectIDs []int64
for rows.Next() {
var id int64
if err := rows.Scan(&id); err != nil {
continue
}
projectIDs = append(projectIDs, id)
}

if len(projectIDs) == 0 {
response.WriteJSON(w, http.StatusOK, map[string]interface{}{
"message":   "no projects to scan",
"job_ids":   []int64{},
"job_count": 0,
})
return
}

now := time.Now()
var jobIDs []int64
created := 0
skipped := 0

for _, projectID := range projectIDs {
var running bool
err := h.db.QueryRow(
h.p("SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = ? AND status IN ('pending', 'scanning'))"),
projectID,
).Scan(&running)
if err == nil && running {
skipped++
continue
}

var jobID int64
if h.db.Type == "postgres" {
err = h.db.QueryRow(
"INSERT INTO scan_jobs (project_id, status, started_at, created_at) VALUES ($1, 'pending', $2, $2) RETURNING id",
projectID, now,
).Scan(&jobID)
} else {
res, execErr := h.db.Exec(
"INSERT INTO scan_jobs (project_id, status, started_at, created_at) VALUES (?, 'pending', ?, ?)",
projectID, now, now,
)
if execErr != nil {
err = execErr
} else {
jobID, _ = res.LastInsertId()
}
}
if err != nil {
continue
}

if h.db.Type == "postgres" {
h.db.Exec(
`INSERT INTO repositories (project_id, scan_status, last_scanned_at, created_at, updated_at)
 VALUES ($1, 'pending', $2, $2, $2)
 ON CONFLICT (project_id) DO UPDATE SET scan_status = 'pending', updated_at = $2`,
projectID, now,
)
} else {
h.db.Exec(
"INSERT OR IGNORE INTO repositories (project_id, scan_status, last_scanned_at, created_at, updated_at) VALUES (?, 'pending', ?, ?, ?)",
projectID, now, now, now,
)
h.db.Exec(
"UPDATE repositories SET scan_status = 'pending', updated_at = ? WHERE project_id = ?",
now, projectID,
)
}

jobIDs = append(jobIDs, jobID)
created++
}

response.WriteJSON(w, http.StatusCreated, map[string]interface{}{
"message":   fmt.Sprintf("scan queued for %d project(s), %d skipped (already queued/running)", created, skipped),
"job_ids":   jobIDs,
"job_count": created,
"skipped":   skipped,
})
}


// CancelScanJob handles POST /api/v1/scan-jobs/{id}/cancel
func (h *ScanHandler) CancelScanJob(w http.ResponseWriter, r *http.Request) {
	jobID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid scan job id")
		return
	}

	// Only cancel pending or scanning jobs
	var currentStatus string
	err = h.db.QueryRow(h.p("SELECT status FROM scan_jobs WHERE id = ?"), jobID).Scan(&currentStatus)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "scan job not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query scan job")
		return
	}

	if currentStatus != "pending" && currentStatus != "scanning" {
		response.WriteError(w, http.StatusConflict, "only pending or scanning jobs can be cancelled")
		return
	}

	now := time.Now()
	if h.db.Type == "postgres" {
		_, err = h.db.Exec(
			"UPDATE scan_jobs SET status = 'cancelled', completed_at = $1, error_message = 'Cancelled by user' WHERE id = $2",
			now, jobID,
		)
	} else {
		_, err = h.db.Exec(
			"UPDATE scan_jobs SET status = 'cancelled', completed_at = ?, error_message = 'Cancelled by user' WHERE id = ?",
			now, jobID,
		)
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to cancel scan job")
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message": "scan job cancelled",
		"job_id":  jobID,
	})
}

// CancelAllScanJobs handles POST /api/v1/scan-jobs/cancel-all
func (h *ScanHandler) CancelAllScanJobs(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	var cancelled int64
	if h.db.Type == "postgres" {
		res, err := h.db.Exec(
			"UPDATE scan_jobs SET status = 'cancelled', completed_at = $1, error_message = 'Cancelled by user' WHERE status IN ('pending', 'scanning')",
			now,
		)
		if err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to cancel scan jobs")
			return
		}
		cancelled, _ = res.RowsAffected()
	} else {
		res, err := h.db.Exec(
			"UPDATE scan_jobs SET status = 'cancelled', completed_at = ?, error_message = 'Cancelled by user' WHERE status IN ('pending', 'scanning')",
			now,
		)
		if err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to cancel scan jobs")
			return
		}
		cancelled, _ = res.RowsAffected()
	}

	// Also update repository statuses for projects that had pending/scanning jobs
	if h.db.Type == "postgres" {
		h.db.Exec(
			`UPDATE repositories SET scan_status = 'cancelled', updated_at = $1
			 WHERE project_id IN (
			   SELECT DISTINCT project_id FROM scan_jobs WHERE status = 'cancelled' AND completed_at = $1
			 ) AND scan_status IN ('pending', 'scanning')`,
			now,
		)
	} else {
		h.db.Exec(
			`UPDATE repositories SET scan_status = 'cancelled', updated_at = ?
			 WHERE project_id IN (
			   SELECT DISTINCT project_id FROM scan_jobs WHERE status = 'cancelled' AND completed_at = ?
			 ) AND scan_status IN ('pending', 'scanning')`,
			now, now,
		)
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message":   fmt.Sprintf("%d scan job(s) cancelled", cancelled),
		"cancelled": cancelled,
	})
}
func parsePagination(r *http.Request) (page, perPage int) {
page = 1
perPage = 25
if p := r.URL.Query().Get("page"); p != "" {
if v, err := strconv.Atoi(p); err == nil && v > 0 {
page = v
}
}
if pp := r.URL.Query().Get("per_page"); pp != "" {
if v, err := strconv.Atoi(pp); err == nil && v > 0 && v <= 100 {
perPage = v
}
}
return
}

// ListFindings handles GET /api/v1/findings
func (h *ScanHandler) ListFindings(w http.ResponseWriter, r *http.Request) {
page, perPage := parsePagination(r)
offset := (page - 1) * perPage
projectIDStr := r.URL.Query().Get("project_id")

type FindingWithProject struct {
models.Finding
ProjectName              string `json:"project_name"`
ProjectPathWithNamespace string `json:"project_path_with_namespace"`
}

var rows *sql.Rows
var err error
var total int

if projectIDStr != "" {
projectID, parseErr := strconv.ParseInt(projectIDStr, 10, 64)
if parseErr != nil {
response.WriteError(w, http.StatusBadRequest, "invalid project_id")
return
}

if h.db.Type == "postgres" {
err = h.db.QueryRow(
`SELECT COUNT(*) FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id WHERE f.project_id = $1`,
projectID).Scan(&total)
} else {
err = h.db.QueryRow(
`SELECT COUNT(*) FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id WHERE f.project_id = ?`,
projectID).Scan(&total)
}
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
return
}

if h.db.Type == "postgres" {
rows, err = h.db.Query(
`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
 f.created_at, f.updated_at,
 gp.name, gp.path_with_namespace
 FROM findings f
 JOIN gitlab_projects gp ON gp.id = f.project_id
 WHERE f.project_id = $1
 ORDER BY f.severity DESC, f.created_at DESC
 LIMIT $2 OFFSET $3`, projectID, perPage, offset)
} else {
rows, err = h.db.Query(
`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
 f.created_at, f.updated_at,
 gp.name, gp.path_with_namespace
 FROM findings f
 JOIN gitlab_projects gp ON gp.id = f.project_id
 WHERE f.project_id = ?
 ORDER BY f.severity DESC, f.created_at DESC
 LIMIT ? OFFSET ?`, projectID, perPage, offset)
}
} else {
if h.db.Type == "postgres" {
err = h.db.QueryRow(
`SELECT COUNT(*) FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id`).Scan(&total)
} else {
err = h.db.QueryRow(
`SELECT COUNT(*) FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id`).Scan(&total)
}
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
return
}

if h.db.Type == "postgres" {
rows, err = h.db.Query(
`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
 f.created_at, f.updated_at,
 gp.name, gp.path_with_namespace
 FROM findings f
 JOIN gitlab_projects gp ON gp.id = f.project_id
 ORDER BY f.severity DESC, f.created_at DESC
 LIMIT $1 OFFSET $2`, perPage, offset)
} else {
rows, err = h.db.Query(
`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
 f.created_at, f.updated_at,
 gp.name, gp.path_with_namespace
 FROM findings f
 JOIN gitlab_projects gp ON gp.id = f.project_id
 ORDER BY f.severity DESC, f.created_at DESC
 LIMIT ? OFFSET ?`, perPage, offset)
}
}

if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to query findings")
return
}
defer rows.Close()

findings := []FindingWithProject{}
for rows.Next() {
var f FindingWithProject
err := rows.Scan(&f.ID, &f.ProjectID, &f.DependencyID, &f.Type, &f.Severity, &f.Title,
&f.Description, &f.FilePath, &f.LineNumber, &f.Branch, &f.Status,
&f.CreatedAt, &f.UpdatedAt,
&f.ProjectName, &f.ProjectPathWithNamespace)
if err != nil {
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

// ListProjectFindings handles GET /api/v1/projects/{id}/findings
func (h *ScanHandler) ListProjectFindings(w http.ResponseWriter, r *http.Request) {
page, perPage := parsePagination(r)
offset := (page - 1) * perPage
projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
if err != nil {
response.WriteError(w, http.StatusBadRequest, "invalid project id")
return
}

type FindingWithProject struct {
models.Finding
ProjectName              string `json:"project_name"`
ProjectPathWithNamespace string `json:"project_path_with_namespace"`
}

var total int
if h.db.Type == "postgres" {
err = h.db.QueryRow(
`SELECT COUNT(*) FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id WHERE f.project_id = $1`,
projectID).Scan(&total)
} else {
err = h.db.QueryRow(
`SELECT COUNT(*) FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id WHERE f.project_id = ?`,
projectID).Scan(&total)
}
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
return
}

var rows *sql.Rows
if h.db.Type == "postgres" {
rows, err = h.db.Query(
`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
 f.created_at, f.updated_at,
 gp.name, gp.path_with_namespace
 FROM findings f
 JOIN gitlab_projects gp ON gp.id = f.project_id
 WHERE f.project_id = $1
 ORDER BY f.branch ASC, f.severity DESC, f.created_at DESC
 LIMIT $2 OFFSET $3`, projectID, perPage, offset)
} else {
rows, err = h.db.Query(
`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
 f.created_at, f.updated_at,
 gp.name, gp.path_with_namespace
 FROM findings f
 JOIN gitlab_projects gp ON gp.id = f.project_id
 WHERE f.project_id = ?
 ORDER BY f.branch ASC, f.severity DESC, f.created_at DESC
 LIMIT ? OFFSET ?`, projectID, perPage, offset)
}
if err != nil {
response.WriteError(w, http.StatusInternalServerError, "failed to query findings")
return
}
defer rows.Close()

findings := []FindingWithProject{}
for rows.Next() {
var f FindingWithProject
err := rows.Scan(&f.ID, &f.ProjectID, &f.DependencyID, &f.Type, &f.Severity, &f.Title,
&f.Description, &f.FilePath, &f.LineNumber, &f.Branch, &f.Status,
&f.CreatedAt, &f.UpdatedAt,
&f.ProjectName, &f.ProjectPathWithNamespace)
if err != nil {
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

// SyncProjects handles POST /api/v1/projects/sync
func (h *ScanHandler) SyncProjects(w http.ResponseWriter, r *http.Request) {
client, err := h.getClient()
if err != nil {
response.WriteError(w, http.StatusFailedDependency, "GitLab client not configured: "+err.Error())
return
}

log.Printf("[Sync] Starting project sync...")

if err := client.TestConnection(); err != nil {
errMsg := err.Error()
        if strings.Contains(errMsg, "401") || strings.Contains(errMsg, "Unauthorized") {
            errMsg = "GitLab authentication failed — check your GitLab API token"
        } else if strings.Contains(errMsg, "connection refused") || strings.Contains(errMsg, "no such host") {
            errMsg = "Cannot reach GitLab URL — check your GitLab connection URL"
        }
        response.WriteError(w, http.StatusFailedDependency, errMsg)
return
}
log.Printf("[Sync] TestConnection OK")

log.Printf("[Sync] Fetching groups...")
gitlabGroups, err := client.ListGroups()
if err != nil {
errMsg := err.Error()
        if strings.Contains(errMsg, "401") || strings.Contains(errMsg, "Unauthorized") {
            errMsg = "GitLab authentication failed — check your GitLab API token"
        }
        response.WriteError(w, http.StatusFailedDependency, errMsg)
return
}
log.Printf("[Sync] ListGroups returned %d groups", len(gitlabGroups))

now := time.Now()
groupsCreated := 0
projectsCreated := 0

if len(gitlabGroups) == 0 {
gitlabProjects, err := client.ListAllProjects()
if err != nil {
response.WriteError(w, http.StatusFailedDependency, "failed to fetch projects: "+err.Error())
return
}
for _, p := range gitlabProjects {
if internalID, err := h.upsertProject(0, p, now); err != nil {
log.Printf("[Sync] Error inserting project %s: %v", p.PathWithNamespace, err)
continue
} else {
projectsCreated++
h.checkAndUpdateIsEmpty(internalID)
}
}
response.WriteJSON(w, http.StatusOK, map[string]interface{}{
"message":          "sync completed",
"groups_found":     0,
"groups_created":   0,
"projects_found":   len(gitlabProjects),
"projects_created": projectsCreated,
})
return
}

for _, group := range gitlabGroups {
groupID, err := h.upsertGroup(group, now)
if err != nil {
log.Printf("[Sync] Error inserting group %s: %v", group.FullPath, err)
continue
}
groupsCreated++

projects, err := client.ListGroupProjects(group.ID)
if err != nil {
log.Printf("[Sync] Error fetching projects for group %s: %v", group.FullPath, err)
continue
}

for _, p := range projects {
if internalID, err := h.upsertProject(groupID, p, now); err != nil {
log.Printf("[Sync] Error inserting project %s: %v", p.PathWithNamespace, err)
continue
} else {
projectsCreated++
h.checkAndUpdateIsEmpty(internalID)
}
}
}

response.WriteJSON(w, http.StatusOK, map[string]interface{}{
"message":          "sync completed",
"groups_found":     len(gitlabGroups),
"groups_created":   groupsCreated,
"projects_found":   projectsCreated,
"projects_created": projectsCreated,
})
}

// upsertGroup inserts or updates a GitLab group in the database.
// ListProjectDependencies handles GET /api/v1/projects/{id}/dependencies
func (h *ScanHandler) ListProjectDependencies(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	offset := (page - 1) * perPage
	projectIDStr := chi.URLParam(r, "id")
	projectID, err := strconv.ParseInt(projectIDStr, 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project ID")
		return
	}

	// Verify project exists
	var exists bool
	if h.db.Type == "postgres" {
		h.db.QueryRow("SELECT EXISTS(SELECT 1 FROM gitlab_projects WHERE id = $1)", projectID).Scan(&exists)
	} else {
		h.db.QueryRow("SELECT EXISTS(SELECT 1 FROM gitlab_projects WHERE id = ?)", projectID).Scan(&exists)
	}
	if !exists {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}

	severity := r.URL.Query().Get("risk_level")
	depType := r.URL.Query().Get("dependency_type")
	maliciousOnly := r.URL.Query().Get("malicious_only")

	// Build the base WHERE clause
	var whereClause string
	var args []interface{}
	argIdx := 0

	if h.db.Type == "postgres" {
		whereClause = "project_id = $1"
		args = append(args, projectID)
		argIdx = 1
		if severity != "" {
			argIdx++
			whereClause += fmt.Sprintf(" AND risk_level = $%d", argIdx)
			args = append(args, severity)
		}
		if depType != "" {
			argIdx++
			whereClause += fmt.Sprintf(" AND dependency_type = $%d", argIdx)
			args = append(args, depType)
		}
		if maliciousOnly == "true" {
			whereClause += " AND is_malicious = TRUE"
		}
	} else {
		whereClause = "project_id = ?"
		args = append(args, projectID)
		if severity != "" {
			whereClause += " AND risk_level = ?"
			args = append(args, severity)
		}
		if depType != "" {
			whereClause += " AND dependency_type = ?"
			args = append(args, depType)
		}
		if maliciousOnly == "true" {
			whereClause += " AND is_malicious = 1"
		}
	}

	// Count total
	var total int
	countQuery := "SELECT COUNT(*) FROM dependency_findings WHERE " + whereClause
	if h.db.Type == "postgres" {
		err = h.db.QueryRow(countQuery, args...).Scan(&total)
	} else {
		err = h.db.QueryRow(countQuery, args...).Scan(&total)
	}
	if err != nil {
		log.Printf("[ScanHandler] Error counting dependency findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to count dependencies")
		return
	}

	// Add pagination to query
	orderClause := " ORDER BY risk_level DESC, dependency_name ASC"
	if h.db.Type == "postgres" {
		orderClause += fmt.Sprintf(" LIMIT $%d OFFSET $%d", argIdx+1, argIdx+2)
		args = append(args, perPage, offset)
	} else {
		orderClause += " LIMIT ? OFFSET ?"
		args = append(args, perPage, offset)
	}

	query := `SELECT id, project_id, scan_job_id, file_path, line_number, dependency_name,
		dependency_type, version_specified, risk_level, risk_reason, is_malicious,
		known_malicious_match, created_at
		FROM dependency_findings WHERE ` + whereClause + orderClause

	rows, err := h.db.Query(query, args...)
	if err != nil {
		log.Printf("[ScanHandler] Error querying dependency findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query dependencies")
		return
	}
	defer rows.Close()

	var findings []models.DependencyFinding
	for rows.Next() {
		var f models.DependencyFinding
		if err := rows.Scan(&f.ID, &f.ProjectID, &f.ScanJobID, &f.FilePath, &f.LineNumber,
			&f.DependencyName, &f.DependencyType, &f.VersionSpecified, &f.RiskLevel,
			&f.RiskReason, &f.IsMalicious, &f.KnownMaliciousMatch, &f.CreatedAt); err != nil {
			log.Printf("[ScanHandler] Error scanning dependency finding row: %v", err)
			continue
		}
		findings = append(findings, f)
	}

	if findings == nil {
		findings = []models.DependencyFinding{}
	}

	totalPages := (total + perPage - 1) / perPage
	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"dependencies": findings,
		"total":        total,
		"page":         page,
		"per_page":     perPage,
		"total_pages":  totalPages,
	})
}

// ListDependencies handles GET /api/v1/dependencies
func (h *ScanHandler) ListDependencies(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	offset := (page - 1) * perPage
	severity := r.URL.Query().Get("risk_level")
	depType := r.URL.Query().Get("dependency_type")
	maliciousOnly := r.URL.Query().Get("malicious_only")
	projectID := r.URL.Query().Get("project_id")

	// Build WHERE clause and count
	var whereClauses []string
	var args []interface{}
	argIdx := 0

	if projectID != "" {
		if h.db.Type == "postgres" {
			argIdx++
			whereClauses = append(whereClauses, fmt.Sprintf("df.project_id = $%d", argIdx))
			args = append(args, projectID)
		} else {
			whereClauses = append(whereClauses, "df.project_id = ?")
			args = append(args, projectID)
		}
	}
	if severity != "" {
		if h.db.Type == "postgres" {
			argIdx++
			whereClauses = append(whereClauses, fmt.Sprintf("df.risk_level = $%d", argIdx))
			args = append(args, severity)
		} else {
			whereClauses = append(whereClauses, "df.risk_level = ?")
			args = append(args, severity)
		}
	}
	if depType != "" {
		if h.db.Type == "postgres" {
			argIdx++
			whereClauses = append(whereClauses, fmt.Sprintf("df.dependency_type = $%d", argIdx))
			args = append(args, depType)
		} else {
			whereClauses = append(whereClauses, "df.dependency_type = ?")
			args = append(args, depType)
		}
	}
	if maliciousOnly == "true" {
		if h.db.Type == "postgres" {
			whereClauses = append(whereClauses, "df.is_malicious = TRUE")
		} else {
			whereClauses = append(whereClauses, "df.is_malicious = 1")
		}
	}

	whereSQL := ""
	if len(whereClauses) > 0 {
		whereSQL = " WHERE " + strings.Join(whereClauses, " AND ")
	}

	// Count total
	var total int
	countQuery := "SELECT COUNT(*) FROM dependency_findings df JOIN gitlab_projects gp ON gp.id = df.project_id" + whereSQL
	if h.db.Type == "postgres" {
		err := h.db.QueryRow(countQuery, args...).Scan(&total)
		if err != nil {
			log.Printf("[ScanHandler] Error counting dependencies: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to count dependencies")
			return
		}
	} else {
		err := h.db.QueryRow(countQuery, args...).Scan(&total)
		if err != nil {
			log.Printf("[ScanHandler] Error counting dependencies: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to count dependencies")
			return
		}
	}

	// Add pagination to query
	orderClause := " ORDER BY df.risk_level DESC, df.dependency_name ASC"
	if h.db.Type == "postgres" {
		argIdx++
		orderClause += fmt.Sprintf(" LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
		args = append(args, perPage, offset)
	} else {
		orderClause += " LIMIT ? OFFSET ?"
		args = append(args, perPage, offset)
	}

	query := `SELECT df.id, df.project_id, df.scan_job_id, df.file_path, df.line_number,
		df.dependency_name, df.dependency_type, df.version_specified, df.risk_level,
		df.risk_reason, df.is_malicious, df.known_malicious_match, df.created_at,
		gp.name as project_name, gp.path_with_namespace
		FROM dependency_findings df
		JOIN gitlab_projects gp ON gp.id = df.project_id` + whereSQL + orderClause

	rows, err := h.db.Query(query, args...)
	if err != nil {
		log.Printf("[ScanHandler] Error querying all dependency findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query dependencies")
		return
	}
	defer rows.Close()

	type DependencyWithProject struct {
		models.DependencyFinding
		ProjectName string `json:"project_name"`
		ProjectPath string `json:"project_path"`
	}

	var deps []DependencyWithProject
	for rows.Next() {
		var d DependencyWithProject
		if err := rows.Scan(&d.ID, &d.ProjectID, &d.ScanJobID, &d.FilePath, &d.LineNumber,
			&d.DependencyName, &d.DependencyType, &d.VersionSpecified, &d.RiskLevel,
			&d.RiskReason, &d.IsMalicious, &d.KnownMaliciousMatch, &d.CreatedAt,
			&d.ProjectName, &d.ProjectPath); err != nil {
			log.Printf("[ScanHandler] Error scanning dependency row: %v", err)
			continue
		}
		deps = append(deps, d)
	}

	if deps == nil {
		deps = []DependencyWithProject{}
	}

	totalPages := (total + perPage - 1) / perPage
	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"dependencies": deps,
		"total":        total,
		"page":         page,
		"per_page":     perPage,
		"total_pages":  totalPages,
	})
}
func (h *ScanHandler) upsertGroup(group gitlab.Group, now time.Time) (int64, error) {
if h.db.Type == "postgres" {
var id int64
err := h.db.QueryRow(
`INSERT INTO gitlab_groups (gitlab_id, name, full_path, web_url, created_at, updated_at)
 VALUES ($1, $2, $3, $4, $5, $6)
 ON CONFLICT (gitlab_id) DO UPDATE SET name=$2, full_path=$3, web_url=$4, updated_at=$6
 RETURNING id`,
group.ID, group.Name, group.FullPath, group.WebURL, now, now,
).Scan(&id)
return id, err
}

_, err := h.db.Exec(
"INSERT OR IGNORE INTO gitlab_groups (gitlab_id, name, full_path, web_url, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
group.ID, group.Name, group.FullPath, group.WebURL, now, now,
)
if err != nil {
return 0, err
}
var id int64
h.db.QueryRow("SELECT id FROM gitlab_groups WHERE gitlab_id = ?", group.ID).Scan(&id)
h.db.Exec(
"UPDATE gitlab_groups SET name=?, full_path=?, web_url=?, updated_at=? WHERE id=?",
group.Name, group.FullPath, group.WebURL, now, id,
)
return id, nil
}

// upsertProject inserts or updates a GitLab project in the database.
// Returns the internal project ID.
func (h *ScanHandler) upsertProject(groupID int64, project gitlab.Project, now time.Time) (int64, error) {
if h.db.Type == "postgres" {
var id int64
err := h.db.QueryRow(
`INSERT INTO gitlab_projects (gitlab_id, group_id, name, path_with_namespace, web_url, default_branch, description, created_at, updated_at)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
 ON CONFLICT (gitlab_id) DO UPDATE SET name=$3, path_with_namespace=$4, web_url=$5, default_branch=$6, description=$7, updated_at=$9
 RETURNING id`,
project.ID, groupID, project.Name, project.PathWithNamespace, project.WebURL, project.DefaultBranch, project.Description, now, now,
).Scan(&id)
return id, err
}

_, err := h.db.Exec(
"INSERT OR IGNORE INTO gitlab_projects (gitlab_id, group_id, name, path_with_namespace, web_url, default_branch, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
project.ID, groupID, project.Name, project.PathWithNamespace, project.WebURL, project.DefaultBranch, project.Description, now, now,
)
if err != nil {
return 0, err
}
var id int64
err = h.db.QueryRow("SELECT id FROM gitlab_projects WHERE gitlab_id = ?", project.ID).Scan(&id)
if err != nil {
return 0, err
}
_, err = h.db.Exec(
"UPDATE gitlab_projects SET name=?, path_with_namespace=?, web_url=?, default_branch=?, description=?, updated_at=? WHERE id=?",
project.Name, project.PathWithNamespace, project.WebURL, project.DefaultBranch, project.Description, now, id,
)
return id, err
}

// checkAndUpdateIsEmpty checks whether a project has any files in its default branch
// and updates the is_empty flag on gitlab_projects accordingly.
func (h *ScanHandler) checkAndUpdateIsEmpty(projectID int64) {
	client, clientErr := h.getClient()
	if clientErr != nil {
		return
	}
	var gitlabID int
	var defaultBranch string
	err := h.db.QueryRow(
		"SELECT gitlab_id, COALESCE(default_branch, 'main') FROM gitlab_projects WHERE id = $1", projectID,
	).Scan(&gitlabID, &defaultBranch)
	if err != nil {
		return
	}
	tree, treeErr := client.GetRepositoryTree(gitlabID, "", defaultBranch)
	isEmpty := treeErr != nil || len(tree) == 0
	if h.db.Type == "postgres" {
		h.db.Exec("UPDATE gitlab_projects SET is_empty = $1 WHERE id = $2", isEmpty, projectID)
	} else {
		val := 0
		if isEmpty {
			val = 1
		}
		h.db.Exec("UPDATE gitlab_projects SET is_empty = ? WHERE id = ?", val, projectID)
	}
}

// p converts SQLite placeholder "?" to PostgreSQL placeholder "$1, $2, ...".
func (h *ScanHandler) p(query string) string {
if h.db.Type != "postgres" {
return query
}
var result string
n := 0
for _, c := range query {
if c == '?' {
n++
result += fmt.Sprintf("$%d", n)
} else {
result += string(c)
}
}
return result
}
