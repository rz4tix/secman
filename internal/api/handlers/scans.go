package handlers

import (
	"database/sql"
	"errors"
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
	db     *database.DB
	access *ProjectAccess
}

// NewScanHandler creates a new ScanHandler.
func NewScanHandler(db *database.DB, access *ProjectAccess) *ScanHandler {
	return &ScanHandler{db: db, access: access}
}

// getClient returns a GitLab client from the database connection.
// If no connection is configured, returns nil and an error.
func (h *ScanHandler) getClient() (*gitlab.Client, error) {
	return gitlab.NewClientFromDB(h.db)
}

// writeClientError reports a client setup failure without exposing details that
// could reveal the connection.
func writeClientError(w http.ResponseWriter, err error) {
	if errors.Is(err, gitlab.ErrNotConfigured) {
		response.WriteError(w, http.StatusFailedDependency, err.Error())
		return
	}
	log.Printf("[GitLab] %v", err)
	response.WriteError(w, http.StatusFailedDependency, "GitLab connection could not be used, see the server log")
}

func (h *ScanHandler) query(query string, args ...any) (*sql.Rows, error) {
	return h.db.Query(h.db.Rebind(query), args...)
}

func (h *ScanHandler) queryRow(query string, args ...any) *sql.Row {
	return h.db.QueryRow(h.db.Rebind(query), args...)
}

func (h *ScanHandler) exec(query string, args ...any) (sql.Result, error) {
	return h.db.Exec(h.db.Rebind(query), args...)
}

// ProjectWithStatus extends GitLabProject with repository scan info.
type ProjectWithStatus struct {
	models.GitLabProject
	ScanStatus     models.ScanStatus `json:"scan_status"`
	LastScanned    *time.Time        `json:"last_scanned_at,omitempty"`
	OpenFindings   int               `json:"open_findings"`
	SevereFindings int               `json:"severe_findings"` // critical and high
}

// ScanJobWithProject extends ScanJob with project name for display.
type ScanJobWithProject struct {
	models.ScanJob
	ProjectName              string `json:"project_name"`
	ProjectPathWithNamespace string `json:"project_path_with_namespace"`
}

// A project's status comes from its scan jobs, so that it follows queued,
// cancelled and never scanned projects, and one branch that failed is not
// hidden by another that passed in the same run.
const projectStatus = `CASE
	WHEN EXISTS(SELECT 1 FROM scan_jobs j WHERE j.project_id = gp.id AND j.scan_type = 'standard' AND j.status = 'scanning') THEN 'scanning'
	WHEN EXISTS(SELECT 1 FROM scan_jobs j WHERE j.project_id = gp.id AND j.scan_type = 'standard' AND j.status = 'pending') THEN 'pending'
	WHEN EXISTS(SELECT 1 FROM scan_jobs j WHERE j.project_id = gp.id AND j.scan_type = 'standard' AND j.status = 'failed'
		AND j.created_at = (SELECT MAX(k.created_at) FROM scan_jobs k WHERE k.project_id = gp.id AND k.scan_type = 'standard')) THEN 'failed'
	ELSE COALESCE((SELECT j.status FROM scan_jobs j WHERE j.project_id = gp.id AND j.scan_type = 'standard'
		ORDER BY j.created_at DESC, CASE j.status WHEN 'completed' THEN 0 WHEN 'skipped' THEN 1 ELSE 2 END LIMIT 1), 'never')
	END`

const projectSelect = `SELECT gp.id, gp.gitlab_id, gp.group_id, gp.name, gp.path_with_namespace,
	gp.web_url, gp.default_branch, gp.description, gp.created_at, gp.updated_at,
	` + projectStatus + ` AS scan_status, r.last_scanned_at,
	(SELECT COUNT(*) FROM findings f WHERE f.project_id = gp.id AND f.status = 'open') AS open_findings,
	(SELECT COUNT(*) FROM findings f WHERE f.project_id = gp.id AND f.status = 'open' AND f.severity IN ('critical', 'high')) AS severe_findings
	FROM gitlab_projects gp
	LEFT JOIN repositories r ON r.project_id = gp.id`

type rowScanner interface{ Scan(...any) error }

func scanProject(row rowScanner) (ProjectWithStatus, error) {
	var p ProjectWithStatus
	err := row.Scan(&p.ID, &p.GitLabID, &p.GroupID, &p.Name, &p.PathWithNamespace,
		&p.WebURL, &p.DefaultBranch, &p.Description, &p.CreatedAt, &p.UpdatedAt,
		&p.ScanStatus, &p.LastScanned, &p.OpenFindings, &p.SevereFindings)
	return p, err
}

// ListProjects handles GET /api/v1/projects
func (h *ScanHandler) ListProjects(w http.ResponseWriter, r *http.Request) {
	condition, args := h.access.scope(r, "gp.id")
	rows, err := h.query(projectSelect+" WHERE gp.is_empty = FALSE"+condition+" ORDER BY gp.name ASC", args...)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query projects")
		return
	}
	defer rows.Close()

	projects := []ProjectWithStatus{}
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			log.Printf("[ScanHandler] Error reading project row: %v", err)
			continue
		}
		projects = append(projects, p)
	}

	response.WriteJSON(w, http.StatusOK, projects)
}

func projectID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project id")
		return 0, false
	}
	return id, true
}

// GetProject handles GET /api/v1/projects/{id}
func (h *ScanHandler) GetProject(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok {
		return
	}

	condition, args := h.access.scope(r, "gp.id")
	p, err := scanProject(h.queryRow(projectSelect+" WHERE gp.id = ?"+condition, append([]any{id}, args...)...))
	if errors.Is(err, sql.ErrNoRows) {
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
	id, ok := projectID(w, r)
	if !ok || !h.access.require(w, r, id) {
		return
	}

	client, err := h.getClient()
	if err != nil {
		writeClientError(w, err)
		return
	}

	var gitlabID int
	if err := h.queryRow("SELECT gitlab_id FROM gitlab_projects WHERE id = ?", id).Scan(&gitlabID); err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	branches, err := client.ListBranches(gitlabID)
	if err != nil {
		log.Printf("[ScanHandler] Error fetching branches of project %d: %v", id, err)
		response.WriteError(w, http.StatusFailedDependency, "failed to fetch branches from GitLab")
		return
	}

	type BranchWithStatus struct {
		Name         string            `json:"name"`
		Default      bool              `json:"default"`
		ScanStatus   models.ScanStatus `json:"scan_status"`
		LastScanned  *time.Time        `json:"last_scanned_at,omitempty"`
		OpenFindings int               `json:"open_findings"`
	}

	result := []BranchWithStatus{}
	for _, b := range branches {
		bs := BranchWithStatus{Name: b.Name, Default: b.Default, ScanStatus: models.ScanStatusNever}
		// Jobs without a branch scanned the default one.
		condition := "project_id = ? AND scan_type = 'standard' AND branch = ?"
		if b.Default {
			condition = "project_id = ? AND scan_type = 'standard' AND (branch = ? OR branch = '')"
		}

		var status models.ScanStatus
		err := h.queryRow("SELECT status FROM scan_jobs WHERE "+condition+" ORDER BY created_at DESC, id DESC LIMIT 1",
			id, b.Name).Scan(&status)
		if err == nil {
			bs.ScanStatus = status
		}
		var lastScanned *time.Time
		err = h.queryRow("SELECT completed_at FROM scan_jobs WHERE "+condition+
			" AND status IN ('completed', 'failed') ORDER BY created_at DESC, id DESC LIMIT 1", id, b.Name).Scan(&lastScanned)
		if err == nil {
			bs.LastScanned = lastScanned
		}
		if err := h.queryRow("SELECT COUNT(*) FROM findings WHERE project_id = ? AND branch = ? AND status = 'open'",
			id, b.Name).Scan(&bs.OpenFindings); err != nil {
			log.Printf("[ScanHandler] Error counting findings of project %d: %v", id, err)
		}
		result = append(result, bs)
	}

	response.WriteJSON(w, http.StatusOK, result)
}

const scanJobSelect = `SELECT sj.id, sj.project_id, sj.status, sj.started_at, sj.completed_at,
	COALESCE(sj.error_message, ''), sj.created_at, COALESCE(sj.branch, ''), sj.scan_type,
	gp.name, gp.path_with_namespace
	FROM scan_jobs sj
	JOIN gitlab_projects gp ON gp.id = sj.project_id`

func scanScanJob(row rowScanner) (ScanJobWithProject, error) {
	var j ScanJobWithProject
	err := row.Scan(&j.ID, &j.ProjectID, &j.Status, &j.StartedAt, &j.CompletedAt,
		&j.ErrorMessage, &j.CreatedAt, &j.Branch, &j.ScanType,
		&j.ProjectName, &j.ProjectPathWithNamespace)
	return j, err
}

func writePage(w http.ResponseWriter, key string, items any, total, page, perPage int) {
	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		key:           items,
		"total":       total,
		"page":        page,
		"per_page":    perPage,
		"total_pages": (total + perPage - 1) / perPage,
	})
}

// ListScanJobs handles GET /api/v1/scan-jobs
func (h *ScanHandler) ListScanJobs(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	condition, args := h.access.scope(r, "sj.project_id")
	where := " WHERE 1 = 1" + condition

	if value := r.URL.Query().Get("project_id"); value != "" {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			response.WriteError(w, http.StatusBadRequest, "invalid project_id")
			return
		}
		where += " AND sj.project_id = ?"
		args = append(args, id)
	}
	if value := r.URL.Query().Get("status"); value != "" {
		where += " AND sj.status = ?"
		args = append(args, value)
	}

	var total int
	if err := h.queryRow("SELECT COUNT(*) FROM scan_jobs sj"+where, args...).Scan(&total); err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to count scan jobs")
		return
	}

	rows, err := h.query(scanJobSelect+where+" ORDER BY sj.created_at DESC, sj.id DESC LIMIT ? OFFSET ?",
		append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query scan jobs")
		return
	}
	defer rows.Close()

	jobs := []ScanJobWithProject{}
	for rows.Next() {
		j, err := scanScanJob(rows)
		if err != nil {
			log.Printf("[ScanHandler] Error reading scan job row: %v", err)
			continue
		}
		jobs = append(jobs, j)
	}

	writePage(w, "items", jobs, total, page, perPage)
}

// GetScanJob handles GET /api/v1/scan-jobs/{id}
func (h *ScanHandler) GetScanJob(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid scan job id")
		return
	}

	condition, args := h.access.scope(r, "sj.project_id")
	j, err := scanScanJob(h.queryRow(scanJobSelect+" WHERE sj.id = ?"+condition, append([]any{id}, args...)...))
	if errors.Is(err, sql.ErrNoRows) {
		response.WriteError(w, http.StatusNotFound, "scan job not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query scan job")
		return
	}

	response.WriteJSON(w, http.StatusOK, j)
}

// insertScanJob queues a scan. An empty branch means the default branch.
func (h *ScanHandler) insertScanJob(projectID int64, branch string, now time.Time) (int64, error) {
	var id int64
	err := h.queryRow(
		`INSERT INTO scan_jobs (project_id, branch, status, started_at, created_at)
		 VALUES (?, ?, 'pending', ?, ?) RETURNING id`,
		projectID, branch, now, now,
	).Scan(&id)
	return id, err
}

func (h *ScanHandler) markRepositoryPending(projectID int64, now time.Time) {
	_, err := h.exec(
		`INSERT INTO repositories (project_id, scan_status, created_at, updated_at)
		 VALUES (?, 'pending', ?, ?)
		 ON CONFLICT (project_id) DO UPDATE SET scan_status = 'pending', updated_at = excluded.updated_at`,
		projectID, now, now,
	)
	if err != nil {
		log.Printf("[ScanHandler] warning: failed to upsert repository: %v", err)
	}
}

// TriggerScan handles POST /api/v1/projects/{id}/scan
// Creates a scan job for each branch of the project.
func (h *ScanHandler) TriggerScan(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok {
		return
	}

	// Verify project exists and get gitlab_id + default_branch
	var gitlabID int
	var defaultBranch string
	err := h.queryRow(
		"SELECT gitlab_id, COALESCE(default_branch, 'main') FROM gitlab_projects WHERE id = ?", id,
	).Scan(&gitlabID, &defaultBranch)
	if errors.Is(err, sql.ErrNoRows) {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	// Check if a scan is already running for any branch of this project
	var running bool
	err = h.queryRow(
		"SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = ? AND scan_type = 'standard' AND status = 'scanning')", id,
	).Scan(&running)
	if err == nil && running {
		response.WriteError(w, http.StatusConflict, "a scan is already running for this project")
		return
	}

	// Fetch all branches from GitLab
	var branches []string
	if client, err := h.getClient(); err == nil {
		gitlabBranches, err := client.ListBranches(gitlabID)
		if err == nil {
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
	for _, branch := range branches {
		// Skip if this branch already has a pending/scanning job
		var existing bool
		h.queryRow(
			"SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = ? AND branch = ? AND scan_type = 'standard' AND status IN ('pending', 'scanning'))",
			id, branch,
		).Scan(&existing)
		if existing {
			continue
		}

		jobID, err := h.insertScanJob(id, branch, now)
		if err != nil {
			log.Printf("[ScanHandler] Error creating scan job for project %d branch %s: %v", id, branch, err)
			continue
		}
		jobIDs = append(jobIDs, jobID)
	}

	h.markRepositoryPending(id, now)

	response.WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"scan_job_ids": jobIDs,
		"job_count":    len(jobIDs),
		"branches":     branches,
		"message":      fmt.Sprintf("scan queued for %d branch(es)", len(jobIDs)),
	})
}

// ScanAll handles POST /api/v1/projects/scan-all
func (h *ScanHandler) ScanAll(w http.ResponseWriter, r *http.Request) {
	// Empty projects are not listed and have nothing to scan.
	rows, err := h.query("SELECT id FROM gitlab_projects WHERE is_empty = FALSE")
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
	rows.Close()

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
	skipped := 0

	for _, id := range projectIDs {
		var running bool
		err := h.queryRow(
			"SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE project_id = ? AND scan_type = 'standard' AND status IN ('pending', 'scanning'))", id,
		).Scan(&running)
		if err == nil && running {
			skipped++
			continue
		}

		jobID, err := h.insertScanJob(id, "", now)
		if err != nil {
			log.Printf("[ScanHandler] Error creating scan job for project %d: %v", id, err)
			continue
		}
		h.markRepositoryPending(id, now)
		jobIDs = append(jobIDs, jobID)
	}

	response.WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"message":   fmt.Sprintf("scan queued for %d project(s), %d skipped (already queued/running)", len(jobIDs), skipped),
		"job_ids":   jobIDs,
		"job_count": len(jobIDs),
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
	err = h.queryRow("SELECT status FROM scan_jobs WHERE id = ?", jobID).Scan(&currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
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

	_, err = h.exec(
		"UPDATE scan_jobs SET status = 'cancelled', completed_at = ?, error_message = 'Cancelled by user' WHERE id = ?",
		time.Now(), jobID,
	)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to cancel scan job")
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message": "scan job cancelled",
		"job_id":  jobID,
	})
}

// CancelProjectScans handles POST /api/v1/projects/{id}/cancel. It stops the
// queued and running scans of one project.
func (h *ScanHandler) CancelProjectScans(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok {
		return
	}
	var name string
	err := h.queryRow("SELECT name FROM gitlab_projects WHERE id = ?", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	res, err := h.exec(`UPDATE scan_jobs SET status = 'cancelled', completed_at = ?, error_message = 'Cancelled by user'
		WHERE project_id = ? AND status IN ('pending', 'scanning')`, time.Now(), id)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to cancel scan jobs")
		return
	}
	cancelled, _ := res.RowsAffected()
	if cancelled == 0 {
		response.WriteError(w, http.StatusConflict, "no scan is queued or running for this project")
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message":   fmt.Sprintf("%d scan job(s) cancelled", cancelled),
		"cancelled": cancelled,
	})
}

// CancelAllScanJobs handles POST /api/v1/scan-jobs/cancel-all
func (h *ScanHandler) CancelAllScanJobs(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	res, err := h.exec(
		"UPDATE scan_jobs SET status = 'cancelled', completed_at = ?, error_message = 'Cancelled by user' WHERE status IN ('pending', 'scanning')",
		now,
	)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to cancel scan jobs")
		return
	}
	cancelled, _ := res.RowsAffected()

	// Also update repository statuses for projects that had pending/scanning jobs
	_, err = h.exec(
		`UPDATE repositories SET scan_status = 'cancelled', updated_at = ?
		 WHERE project_id IN (
		   SELECT DISTINCT project_id FROM scan_jobs WHERE status = 'cancelled' AND completed_at = ?
		 ) AND scan_status IN ('pending', 'scanning')`,
		now, now,
	)
	if err != nil {
		log.Printf("[ScanHandler] warning: failed to update repository status: %v", err)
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

// FindingWithProject extends Finding with project name for display.
type FindingWithProject struct {
	models.Finding
	ProjectName              string `json:"project_name"`
	ProjectPathWithNamespace string `json:"project_path_with_namespace"`
	ProjectWebURL            string `json:"project_web_url"`
}

// rankSQL orders a severity or risk column by seriousness. The words themselves
// sort as critical, high, low, medium backwards, which puts critical last.
func rankSQL(column string) string {
	return "CASE " + column + " WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
}

// likeTerm makes a LIKE pattern that finds text anywhere, taken literally.
func likeTerm(text string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(text))
	return "%" + escaped + "%"
}

// searchFilter appends a case-insensitive search over columns, which must be
// constants.
func searchFilter(r *http.Request, where string, args []any, columns ...string) (string, []any) {
	term := strings.TrimSpace(r.URL.Query().Get("q"))
	if term == "" {
		return where, args
	}
	var parts []string
	for _, column := range columns {
		parts = append(parts, "LOWER("+column+") LIKE ? ESCAPE '\\'")
		args = append(args, likeTerm(term))
	}
	return where + " AND (" + strings.Join(parts, " OR ") + ")", args
}

// findingFilters appends the optional query-string filters to where.
func findingFilters(r *http.Request, where string, args []any) (string, []any) {
	for _, filter := range []string{"severity", "status", "type", "branch"} {
		if value := r.URL.Query().Get(filter); value != "" {
			where += " AND f." + filter + " = ?"
			args = append(args, value)
		}
	}
	return searchFilter(r, where, args, "f.title", "f.file_path", "gp.name")
}

// writeFindings writes one page of findings matching where. where and order
// must be built from constants; values go in args.
func (h *ScanHandler) writeFindings(w http.ResponseWriter, r *http.Request, where string, args []any, order string) {
	page, perPage := parsePagination(r)
	where, args = findingFilters(r, where, args)
	from := " FROM findings f JOIN gitlab_projects gp ON gp.id = f.project_id WHERE " + where

	var total int
	if err := h.queryRow("SELECT COUNT(*)"+from, args...).Scan(&total); err != nil {
		log.Printf("[ScanHandler] Error counting findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to count findings")
		return
	}

	rows, err := h.query(
		`SELECT f.id, f.project_id, f.dependency_id, f.type, f.severity, f.title,
		 COALESCE(f.description, ''), COALESCE(f.file_path, ''), f.line_number, COALESCE(f.branch, ''), f.status,
		 f.created_at, f.updated_at, gp.name, gp.path_with_namespace, gp.web_url`+from+" ORDER BY "+order+" LIMIT ? OFFSET ?",
		append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		log.Printf("[ScanHandler] Error querying findings: %v", err)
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
			&f.ProjectName, &f.ProjectPathWithNamespace, &f.ProjectWebURL)
		if err != nil {
			log.Printf("[ScanHandler] Error reading finding row: %v", err)
			continue
		}
		findings = append(findings, f)
	}

	writePage(w, "items", findings, total, page, perPage)
}

// ListFindings handles GET /api/v1/findings
func (h *ScanHandler) ListFindings(w http.ResponseWriter, r *http.Request) {
	condition, args := h.access.scope(r, "f.project_id")
	where := "1 = 1" + condition

	if projectIDStr := r.URL.Query().Get("project_id"); projectIDStr != "" {
		id, err := strconv.ParseInt(projectIDStr, 10, 64)
		if err != nil {
			response.WriteError(w, http.StatusBadRequest, "invalid project_id")
			return
		}
		where += " AND f.project_id = ?"
		args = append(args, id)
	}

	h.writeFindings(w, r, where, args, rankSQL("f.severity")+", f.created_at DESC, f.id DESC")
}

// ListProjectFindings handles GET /api/v1/projects/{id}/findings
func (h *ScanHandler) ListProjectFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok || !h.access.require(w, r, id) {
		return
	}
	h.writeFindings(w, r, "f.project_id = ?", []any{id}, rankSQL("f.severity")+", f.branch ASC, f.created_at DESC, f.id DESC")
}

// GitLab does not give ungrouped projects a group, but every project row needs
// one.
var ungrouped = gitlab.Group{ID: 0, Name: "Ungrouped"}

// SyncProjects handles POST /api/v1/projects/sync
func (h *ScanHandler) SyncProjects(w http.ResponseWriter, r *http.Request) {
	client, err := h.getClient()
	if err != nil {
		writeClientError(w, err)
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
	// A project is listed once for its group and once for each parent group.
	synced := map[int]bool{}

	syncProject := func(groupID int64, p gitlab.Project) {
		internalID, err := h.upsertProject(groupID, p, now)
		if err != nil {
			log.Printf("[Sync] Error inserting project %s: %v", p.PathWithNamespace, err)
			return
		}
		if !synced[p.ID] {
			synced[p.ID] = true
			h.checkAndUpdateIsEmpty(client, internalID)
		}
	}

	if len(gitlabGroups) == 0 {
		gitlabProjects, err := client.ListAllProjects()
		if err != nil {
			response.WriteError(w, http.StatusFailedDependency, "failed to fetch projects: "+err.Error())
			return
		}
		groupID, err := h.upsertGroup(ungrouped, now)
		if err != nil {
			log.Printf("[Sync] Error creating placeholder group: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to store projects")
			return
		}
		for _, p := range gitlabProjects {
			syncProject(groupID, p)
		}
		response.WriteJSON(w, http.StatusOK, map[string]interface{}{
			"message":          "sync completed",
			"groups_found":     0,
			"groups_created":   0,
			"projects_found":   len(gitlabProjects),
			"projects_created": len(synced),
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
			syncProject(groupID, p)
		}
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message":          "sync completed",
		"groups_found":     len(gitlabGroups),
		"groups_created":   groupsCreated,
		"projects_found":   len(synced),
		"projects_created": len(synced),
	})
}

// dependencyFilters appends the optional query-string filters to where.
func dependencyFilters(r *http.Request, where string, args []any) (string, []any) {
	if v := r.URL.Query().Get("risk_level"); v != "" {
		where += " AND df.risk_level = ?"
		args = append(args, v)
	}
	if v := r.URL.Query().Get("dependency_type"); v != "" {
		where += " AND df.dependency_type = ?"
		args = append(args, v)
	}
	if r.URL.Query().Get("malicious_only") == "true" {
		where += " AND df.is_malicious = TRUE"
	}
	return searchFilter(r, where, args, "df.dependency_name", "df.file_path", "gp.name")
}

// DependencyWithProject extends DependencyFinding with project name for display.
type DependencyWithProject struct {
	models.DependencyFinding
	ProjectName   string `json:"project_name"`
	ProjectPath   string `json:"project_path"`
	ProjectWebURL string `json:"project_web_url"`
	Branch        string `json:"branch"`
}

// writeDependencies writes one page of dependency findings matching where.
// where must be built from constants; values go in args.
func (h *ScanHandler) writeDependencies(w http.ResponseWriter, r *http.Request, where string, args []any) {
	page, perPage := parsePagination(r)
	from := " FROM dependency_findings df JOIN gitlab_projects gp ON gp.id = df.project_id WHERE " + where

	var total int
	if err := h.queryRow("SELECT COUNT(*)"+from, args...).Scan(&total); err != nil {
		log.Printf("[ScanHandler] Error counting dependencies: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to count dependencies")
		return
	}

	rows, err := h.query(
		`SELECT df.id, df.project_id, df.scan_job_id, df.file_path, df.line_number,
		 df.dependency_name, df.dependency_type, df.version_specified, df.risk_level,
		 df.risk_reason, df.is_malicious, df.known_malicious_match, df.created_at,
		 gp.name, gp.path_with_namespace, gp.web_url,
		 COALESCE((SELECT sj.branch FROM scan_jobs sj WHERE sj.id = df.scan_job_id), '')`+from+
			" ORDER BY "+rankSQL("df.risk_level")+", df.dependency_name ASC, df.id ASC LIMIT ? OFFSET ?",
		append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		log.Printf("[ScanHandler] Error querying dependency findings: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query dependencies")
		return
	}
	defer rows.Close()

	deps := []DependencyWithProject{}
	for rows.Next() {
		var d DependencyWithProject
		if err := rows.Scan(&d.ID, &d.ProjectID, &d.ScanJobID, &d.FilePath, &d.LineNumber,
			&d.DependencyName, &d.DependencyType, &d.VersionSpecified, &d.RiskLevel,
			&d.RiskReason, &d.IsMalicious, &d.KnownMaliciousMatch, &d.CreatedAt,
			&d.ProjectName, &d.ProjectPath, &d.ProjectWebURL, &d.Branch); err != nil {
			log.Printf("[ScanHandler] Error scanning dependency row: %v", err)
			continue
		}
		deps = append(deps, d)
	}

	writePage(w, "dependencies", deps, total, page, perPage)
}

// ListProjectDependencies handles GET /api/v1/projects/{id}/dependencies
func (h *ScanHandler) ListProjectDependencies(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok || !h.access.require(w, r, id) {
		return
	}
	where, args := dependencyFilters(r, "df.project_id = ?", []any{id})
	h.writeDependencies(w, r, where, args)
}

// ListDependencies handles GET /api/v1/dependencies
func (h *ScanHandler) ListDependencies(w http.ResponseWriter, r *http.Request) {
	condition, args := h.access.scope(r, "df.project_id")
	where := "1 = 1" + condition

	if projectIDStr := r.URL.Query().Get("project_id"); projectIDStr != "" {
		id, err := strconv.ParseInt(projectIDStr, 10, 64)
		if err != nil {
			response.WriteError(w, http.StatusBadRequest, "invalid project_id")
			return
		}
		where += " AND df.project_id = ?"
		args = append(args, id)
	}

	where, args = dependencyFilters(r, where, args)
	h.writeDependencies(w, r, where, args)
}

// upsertGroup inserts or updates a GitLab group in the database.
// Returns the internal group ID.
func (h *ScanHandler) upsertGroup(group gitlab.Group, now time.Time) (int64, error) {
	var id int64
	err := h.queryRow(
		`INSERT INTO gitlab_groups (gitlab_id, name, full_path, web_url, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (gitlab_id) DO UPDATE SET name = excluded.name, full_path = excluded.full_path,
		   web_url = excluded.web_url, updated_at = excluded.updated_at
		 RETURNING id`,
		group.ID, group.Name, group.FullPath, group.WebURL, now, now,
	).Scan(&id)
	return id, err
}

// upsertProject inserts or updates a GitLab project in the database.
// Returns the internal project ID.
func (h *ScanHandler) upsertProject(groupID int64, project gitlab.Project, now time.Time) (int64, error) {
	var id int64
	err := h.queryRow(
		`INSERT INTO gitlab_projects (gitlab_id, group_id, name, path_with_namespace, web_url,
		   default_branch, description, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (gitlab_id) DO UPDATE SET name = excluded.name,
		   path_with_namespace = excluded.path_with_namespace, web_url = excluded.web_url,
		   default_branch = excluded.default_branch, description = excluded.description,
		   updated_at = excluded.updated_at
		 RETURNING id`,
		project.ID, groupID, project.Name, project.PathWithNamespace, project.WebURL,
		project.DefaultBranch, project.Description, now, now,
	).Scan(&id)
	return id, err
}

// checkAndUpdateIsEmpty checks whether a project has any files in its default branch
// and updates the is_empty flag on gitlab_projects accordingly.
func (h *ScanHandler) checkAndUpdateIsEmpty(client *gitlab.Client, projectID int64) {
	var gitlabID int
	var defaultBranch string
	err := h.queryRow(
		"SELECT gitlab_id, COALESCE(default_branch, 'main') FROM gitlab_projects WHERE id = ?", projectID,
	).Scan(&gitlabID, &defaultBranch)
	if err != nil {
		return
	}
	tree, treeErr := client.GetRepositoryTree(gitlabID, "", defaultBranch)
	if treeErr != nil && !errors.Is(treeErr, gitlab.ErrNotFound) {
		// Nothing was learned, so a project is not hidden because GitLab failed.
		log.Printf("[Sync] Could not check whether project %d is empty: %v", projectID, treeErr)
		return
	}
	isEmpty := len(tree) == 0
	if _, err := h.exec("UPDATE gitlab_projects SET is_empty = ? WHERE id = ?", isEmpty, projectID); err != nil {
		log.Printf("[Sync] Error updating project %d: %v", projectID, err)
	}
}
