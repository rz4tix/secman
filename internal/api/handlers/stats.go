package handlers

import (
	"log"
	"net/http"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/database"
)

// StatsHandler handles statistics endpoints.
type StatsHandler struct {
	db     *database.DB
	access *ProjectAccess
}

// NewStatsHandler creates a new StatsHandler.
func NewStatsHandler(db *database.DB, access *ProjectAccess) *StatsHandler {
	return &StatsHandler{db: db, access: access}
}

// Stats holds the statistics data.
type Stats struct {
	TotalUsers        int `json:"total_users"`
	TotalGroups       int `json:"total_groups"`
	TotalProjects     int `json:"total_projects"`
	TotalFindings     int `json:"total_findings"`
	TotalDependencies int `json:"total_dependencies"`
	ScanJobsRunning   int `json:"scan_jobs_running"`
}

// ServeHTTP handles GET /api/v1/stats. Counts cover only the projects the
// caller may see.
func (h *StatsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	stats := Stats{}
	var firstErr error
	count := func(target *int, query, column string) {
		var args []any
		if column != "" {
			condition, scopeArgs := h.access.scope(r, column)
			query += condition
			args = scopeArgs
		}
		if err := h.db.QueryRow(h.db.Rebind(query), args...).Scan(target); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	count(&stats.TotalUsers, "SELECT COUNT(*) FROM users", "")
	if h.access.restricted(r) {
		count(&stats.TotalGroups, "SELECT COUNT(DISTINCT group_id) FROM gitlab_projects WHERE 1 = 1", "id")
	} else {
		count(&stats.TotalGroups, "SELECT COUNT(*) FROM gitlab_groups", "")
	}
	count(&stats.TotalProjects, "SELECT COUNT(*) FROM gitlab_projects WHERE 1 = 1", "id")
	count(&stats.TotalFindings, "SELECT COUNT(*) FROM findings WHERE 1 = 1", "project_id")
	count(&stats.TotalDependencies, "SELECT COUNT(*) FROM dependencies", "")
	count(&stats.ScanJobsRunning, "SELECT COUNT(*) FROM scan_jobs WHERE status = 'scanning'", "project_id")

	if firstErr != nil {
		log.Printf("[Stats] %v", firstErr)
		response.WriteError(w, http.StatusInternalServerError, "failed to fetch stats")
		return
	}

	response.WriteJSON(w, http.StatusOK, stats)
}
