package handlers

import (
	"net/http"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/database"
)

// StatsHandler handles statistics endpoints.
type StatsHandler struct {
	db *database.DB
}

// NewStatsHandler creates a new StatsHandler.
func NewStatsHandler(db *database.DB) *StatsHandler {
	return &StatsHandler{db: db}
}

// Stats holds the statistics data.
type Stats struct {
	TotalUsers       int `json:"total_users"`
	TotalGroups      int `json:"total_groups"`
	TotalProjects    int `json:"total_projects"`
	TotalFindings    int `json:"total_findings"`
	TotalDependencies int `json:"total_dependencies"`
	ScanJobsRunning  int `json:"scan_jobs_running"`
}

// ServeHTTP handles GET /api/v1/stats.
func (h *StatsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	stats := Stats{}
	var err error

	// Count users
	h.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&stats.TotalUsers)
	// Count groups
	h.db.QueryRow("SELECT COUNT(*) FROM gitlab_groups").Scan(&stats.TotalGroups)
	// Count projects
	h.db.QueryRow("SELECT COUNT(*) FROM gitlab_projects").Scan(&stats.TotalProjects)
	// Count findings
	h.db.QueryRow("SELECT COUNT(*) FROM findings").Scan(&stats.TotalFindings)
	// Count dependencies
	h.db.QueryRow("SELECT COUNT(*) FROM dependencies").Scan(&stats.TotalDependencies)
	// Count running scan jobs
	h.db.QueryRow("SELECT COUNT(*) FROM scan_jobs WHERE status = 'scanning'").Scan(&stats.ScanJobsRunning)

	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to fetch stats")
		return
	}

	response.WriteJSON(w, http.StatusOK, stats)
}
