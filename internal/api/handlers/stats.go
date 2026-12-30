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
	TotalUsers    int `json:"total_users"`
	TotalGroups   int `json:"total_groups"`
	TotalProjects int `json:"total_projects"`
	TotalFindings int `json:"total_findings"`
	// TotalDependencies counts the dependencies that scans flagged.
	TotalDependencies     int            `json:"total_dependencies"`
	MaliciousDependencies int            `json:"malicious_dependencies"`
	ScanJobsRunning       int            `json:"scan_jobs_running"`
	ScanJobsQueued        int            `json:"scan_jobs_queued"`
	OpenBySeverity        map[string]int `json:"open_findings_by_severity"`
}

// ServeHTTP handles GET /api/v1/stats. Counts cover only the projects the
// caller may see.
func (h *StatsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	stats := Stats{OpenBySeverity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}
	var firstErr error
	scoped := func(query, column string) (string, []any) {
		var args []any
		if column != "" {
			condition, scopeArgs := h.access.scope(r, column)
			query += condition
			args = scopeArgs
		}
		return h.db.Rebind(query), args
	}
	count := func(target *int, query, column string) {
		query, args := scoped(query, column)
		if err := h.db.QueryRow(query, args...).Scan(target); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	count(&stats.TotalUsers, "SELECT COUNT(*) FROM users", "")
	if h.access.restricted(r) {
		count(&stats.TotalGroups, "SELECT COUNT(DISTINCT group_id) FROM gitlab_projects WHERE 1 = 1", "id")
	} else {
		count(&stats.TotalGroups, "SELECT COUNT(*) FROM gitlab_groups", "")
	}
	count(&stats.TotalProjects, "SELECT COUNT(*) FROM gitlab_projects WHERE is_empty = FALSE", "id")
	count(&stats.TotalFindings, "SELECT COUNT(*) FROM findings WHERE 1 = 1", "project_id")
	count(&stats.TotalDependencies, "SELECT COUNT(*) FROM dependency_records WHERE severity <> 'info'", "project_id")
	count(&stats.MaliciousDependencies, "SELECT COUNT(*) FROM dependency_records WHERE category = 'malicious'", "project_id")
	count(&stats.ScanJobsRunning, "SELECT COUNT(*) FROM scan_jobs WHERE status = 'scanning'", "project_id")
	count(&stats.ScanJobsQueued, "SELECT COUNT(*) FROM scan_jobs WHERE status = 'pending'", "project_id")

	condition, args := h.access.scope(r, "project_id")
	rows, err := h.db.Query(h.db.Rebind("SELECT severity, COUNT(*) FROM findings WHERE status = 'open'"+condition+" GROUP BY severity"), args...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var severity string
			var n int
			if err = rows.Scan(&severity, &n); err != nil {
				break
			}
			stats.OpenBySeverity[severity] = n
		}
		if err == nil {
			err = rows.Err()
		}
	}
	if err != nil && firstErr == nil {
		firstErr = err
	}

	if firstErr != nil {
		log.Printf("[Stats] %v", firstErr)
		response.WriteError(w, http.StatusInternalServerError, "failed to fetch stats")
		return
	}

	response.WriteJSON(w, http.StatusOK, stats)
}
