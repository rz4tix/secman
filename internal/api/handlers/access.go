package handlers

import (
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/rz4tix/secman/internal/api/middleware"
	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
)

// ProjectAccess decides which projects a caller may see. SecMan reads GitLab
// with one shared token, so without this every user would see everything that
// token can reach.
type ProjectAccess struct {
	db           *database.DB
	assignedOnly bool
}

// NewProjectAccess creates the policy for a PROJECT_ACCESS mode. Anything other
// than "all" restricts users to their assigned projects.
func NewProjectAccess(db *database.DB, mode string) *ProjectAccess {
	return &ProjectAccess{db: db, assignedOnly: mode != config.ProjectAccessAll}
}

func (a *ProjectAccess) restricted(r *http.Request) bool {
	return a.assignedOnly && middleware.GetRole(r) != "admin"
}

// scope returns a condition, starting with " AND ", that limits column to the
// projects the caller may see, and its arguments. column must be a constant.
func (a *ProjectAccess) scope(r *http.Request, column string) (string, []any) {
	if !a.restricted(r) {
		return "", nil
	}
	return " AND " + column + " IN (SELECT project_id FROM user_projects WHERE user_id = ?)",
		[]any{middleware.GetUserID(r)}
}

// canView reports whether the project exists and the caller may see it.
func (a *ProjectAccess) canView(r *http.Request, projectID int64) (bool, error) {
	condition, args := a.scope(r, "id")
	query := "SELECT COUNT(*) FROM gitlab_projects WHERE id = ?" + condition
	var n int
	err := a.db.QueryRow(a.db.Rebind(query), append([]any{projectID}, args...)...).Scan(&n)
	return n > 0, err
}

// require answers 404 for projects the caller may not see, so their existence
// is not disclosed.
func (a *ProjectAccess) require(w http.ResponseWriter, r *http.Request, projectID int64) bool {
	ok, err := a.canView(r, projectID)
	if err != nil {
		log.Printf("[Access] %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return false
	}
	if !ok {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return false
	}
	return true
}

func (a *ProjectAccess) userExists(w http.ResponseWriter, r *http.Request) (int64, bool) {
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	var n int
	if err := a.db.QueryRow(a.db.Rebind("SELECT COUNT(*) FROM users WHERE id = ?"), userID).Scan(&n); err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query user")
		return 0, false
	}
	if n == 0 {
		response.WriteError(w, http.StatusNotFound, "user not found")
		return 0, false
	}
	return userID, true
}

// UserProjects handles GET /api/v1/admin/users/{id}/projects
func (a *ProjectAccess) UserProjects(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.userExists(w, r)
	if !ok {
		return
	}
	rows, err := a.db.Query(a.db.Rebind("SELECT project_id FROM user_projects WHERE user_id = ? ORDER BY project_id"), userID)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query assignments")
		return
	}
	defer rows.Close()

	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to query assignments")
			return
		}
		ids = append(ids, id)
	}
	response.WriteJSON(w, http.StatusOK, map[string]any{"project_ids": ids, "enforced": a.assignedOnly})
}

// SetUserProjects handles PUT /api/v1/admin/users/{id}/projects
func (a *ProjectAccess) SetUserProjects(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.userExists(w, r)
	if !ok {
		return
	}
	var req struct {
		ProjectIDs []int64 `json:"project_ids"`
	}
	if err := response.DecodeJSON(r, &req); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	fail := func(err error) {
		log.Printf("[Access] assigning projects to user %d: %v", userID, err)
		response.WriteError(w, http.StatusInternalServerError, "failed to save assignments")
	}
	tx, err := a.db.Begin()
	if err != nil {
		fail(err)
		return
	}
	defer tx.Rollback()

	if _, err := tx.Exec(a.db.Rebind("DELETE FROM user_projects WHERE user_id = ?"), userID); err != nil {
		fail(err)
		return
	}
	// Selecting from gitlab_projects ignores IDs that do not exist.
	insert := a.db.Rebind(`INSERT INTO user_projects (user_id, project_id)
		SELECT CAST(? AS BIGINT), id FROM gitlab_projects WHERE id = ?
		ON CONFLICT DO NOTHING`)
	for _, projectID := range req.ProjectIDs {
		if _, err := tx.Exec(insert, userID, projectID); err != nil {
			fail(err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		fail(err)
		return
	}
	response.WriteJSON(w, http.StatusOK, map[string]string{"message": "project access saved"})
}
