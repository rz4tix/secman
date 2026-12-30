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
	"github.com/rz4tix/secman/internal/netguard"
)

// GitLabConnectionHandler handles CRUD for GitLab connections.
type GitLabConnectionHandler struct {
	db *database.DB
}

// NewGitLabConnectionHandler creates a new GitLabConnectionHandler.
func NewGitLabConnectionHandler(db *database.DB) *GitLabConnectionHandler {
	return &GitLabConnectionHandler{db: db}
}

// List returns all GitLab connections (without tokens).
func (h *GitLabConnectionHandler) List(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.Query(h.p("SELECT id, name, url, verify_tls, page_size, max_retries, created_at, updated_at FROM gitlab_connections ORDER BY name"))
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query connections")
		return
	}
	defer rows.Close()

	connections := []models.GitLabConnection{}
	for rows.Next() {
		var c models.GitLabConnection
		if err := rows.Scan(&c.ID, &c.Name, &c.URL, &c.VerifyTLS, &c.PageSize, &c.MaxRetries, &c.CreatedAt, &c.UpdatedAt); err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to scan connection")
			return
		}
		connections = append(connections, c)
	}

	response.WriteJSON(w, http.StatusOK, connections)
}

// Get returns a single GitLab connection by ID (without token).
func (h *GitLabConnectionHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}

	var c models.GitLabConnection
	err = h.db.QueryRow(
		h.p("SELECT id, name, url, verify_tls, page_size, max_retries, created_at, updated_at FROM gitlab_connections WHERE id = ?"),
		id,
	).Scan(&c.ID, &c.Name, &c.URL, &c.VerifyTLS, &c.PageSize, &c.MaxRetries, &c.CreatedAt, &c.UpdatedAt)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "connection not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query connection")
		return
	}

	response.WriteJSON(w, http.StatusOK, c)
}

// Create inserts a new GitLab connection.
func (h *GitLabConnectionHandler) Create(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name       string `json:"name"`
		URL        string `json:"url"`
		Token      string `json:"token"`
		VerifyTLS  *bool  `json:"verify_tls"`
		PageSize   *int   `json:"page_size"`
		MaxRetries *int   `json:"max_retries"`
	}

	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if input.Name == "" || input.URL == "" || input.Token == "" {
		response.WriteError(w, http.StatusBadRequest, "name, url, and token are required")
		return
	}

	if err := netguard.ValidateBaseURL(input.URL); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	sealedToken, err := h.db.SealSecret(input.Token)
	if err != nil {
		log.Printf("[GitLab] failed to encrypt token: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to create connection")
		return
	}

	if err := checkConnectionLimits(input.PageSize, input.MaxRetries); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	verifyTLS := true
	if input.VerifyTLS != nil {
		verifyTLS = *input.VerifyTLS
	}
	pageSize := 100
	if input.PageSize != nil {
		pageSize = *input.PageSize
	}
	maxRetries := 3
	if input.MaxRetries != nil {
		maxRetries = *input.MaxRetries
	}

	now := time.Now()
	var c models.GitLabConnection

	if h.db.Type == "postgres" {
		err := h.db.QueryRow(
			"INSERT INTO gitlab_connections (name, url, token, verify_tls, page_size, max_retries, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, name, url, verify_tls, page_size, max_retries, created_at, updated_at",
			input.Name, input.URL, sealedToken, verifyTLS, pageSize, maxRetries, now, now,
		).Scan(&c.ID, &c.Name, &c.URL, &c.VerifyTLS, &c.PageSize, &c.MaxRetries, &c.CreatedAt, &c.UpdatedAt)
		if err != nil {
			response.WriteError(w, http.StatusConflict, "failed to create connection: "+err.Error())
			return
		}
	} else {
		res, err := h.db.Exec(
			"INSERT INTO gitlab_connections (name, url, token, verify_tls, page_size, max_retries, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			input.Name, input.URL, sealedToken, verifyTLS, pageSize, maxRetries, now, now,
		)
		if err != nil {
			response.WriteError(w, http.StatusConflict, "failed to create connection: "+err.Error())
			return
		}
		id, _ := res.LastInsertId()
		c.ID = id
		c.Name = input.Name
		c.URL = input.URL
		c.VerifyTLS = verifyTLS
		c.PageSize = pageSize
		c.MaxRetries = maxRetries
		c.CreatedAt = now
		c.UpdatedAt = now
	}

	response.WriteJSON(w, http.StatusCreated, c)
}

// Update modifies an existing GitLab connection.
func (h *GitLabConnectionHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}

	var input struct {
		Name       string `json:"name"`
		URL        string `json:"url"`
		Token      string `json:"token,omitempty"`
		VerifyTLS  *bool  `json:"verify_tls"`
		PageSize   *int   `json:"page_size"`
		MaxRetries *int   `json:"max_retries"`
	}

	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if input.Name == "" || input.URL == "" {
		response.WriteError(w, http.StatusBadRequest, "name and url are required")
		return
	}
	if err := netguard.ValidateBaseURL(input.URL); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	var current models.GitLabConnection
	err = h.db.QueryRow(
		h.p("SELECT id, name, url, token, verify_tls, page_size, max_retries FROM gitlab_connections WHERE id = ?"),
		id,
	).Scan(&current.ID, &current.Name, &current.URL, &current.Token, &current.VerifyTLS, &current.PageSize, &current.MaxRetries)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "connection not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query connection")
		return
	}

	if err := checkConnectionLimits(input.PageSize, input.MaxRetries); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	verifyTLS := current.VerifyTLS
	if input.VerifyTLS != nil {
		verifyTLS = *input.VerifyTLS
	}

	// The stored token must not follow a new URL, or travel without certificate
	// checks, unless the person changing that knows it.
	redirected := strings.TrimRight(input.URL, "/") != strings.TrimRight(current.URL, "/")
	if input.Token == "" && (redirected || (current.VerifyTLS && !verifyTLS)) {
		response.WriteError(w, http.StatusBadRequest, "enter the token again to change the URL or turn off TLS verification")
		return
	}
	token := current.Token
	if input.Token != "" {
		if token, err = h.db.SealSecret(input.Token); err != nil {
			log.Printf("[GitLab] failed to encrypt token: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to update connection")
			return
		}
	}
	pageSize := current.PageSize
	if input.PageSize != nil {
		pageSize = *input.PageSize
	}
	maxRetries := current.MaxRetries
	if input.MaxRetries != nil {
		maxRetries = *input.MaxRetries
	}

	now := time.Now()
	_, err = h.db.Exec(
		h.p("UPDATE gitlab_connections SET name=?, url=?, token=?, verify_tls=?, page_size=?, max_retries=?, updated_at=? WHERE id=?"),
		input.Name, input.URL, token, verifyTLS, pageSize, maxRetries, now, id,
	)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to update connection")
		return
	}

	c := models.GitLabConnection{
		ID:         id,
		Name:       input.Name,
		URL:        input.URL,
		VerifyTLS:  verifyTLS,
		PageSize:   pageSize,
		MaxRetries: maxRetries,
		UpdatedAt:  now,
	}
	response.WriteJSON(w, http.StatusOK, c)
}

// Delete removes a GitLab connection.
func (h *GitLabConnectionHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}

	res, err := h.db.Exec(h.p("DELETE FROM gitlab_connections WHERE id = ?"), id)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to delete connection")
		return
	}

	affected, _ := res.RowsAffected()
	if affected == 0 {
		response.WriteError(w, http.StatusNotFound, "connection not found")
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]string{"message": "deleted successfully"})
}

// Test tests a GitLab connection by making an API call.
func (h *GitLabConnectionHandler) Test(w http.ResponseWriter, r *http.Request) {
	var input struct {
		URL       string `json:"url"`
		Token     string `json:"token"`
		VerifyTLS *bool  `json:"verify_tls"`
	}

	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if input.URL == "" || input.Token == "" {
		response.WriteError(w, http.StatusBadRequest, "url and token are required")
		return
	}

	verifyTLS := true
	if input.VerifyTLS != nil {
		verifyTLS = *input.VerifyTLS
	}
	if err := netguard.ValidateBaseURL(input.URL); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	client := gitlab.NewClient(input.URL, input.Token, verifyTLS, 100, 1).WithContext(r.Context())
	err := client.TestConnection()
	if err != nil {
		response.WriteJSON(w, http.StatusOK, map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("Connection failed: %v", err),
		})
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Connection successful",
	})
}

// checkConnectionLimits checks the optional numbers of a connection.
func checkConnectionLimits(pageSize, maxRetries *int) error {
	if pageSize != nil && (*pageSize < 1 || *pageSize > 100) {
		return fmt.Errorf("page size must be between 1 and 100")
	}
	if maxRetries != nil && (*maxRetries < 0 || *maxRetries > gitlab.MaxRetries) {
		return fmt.Errorf("max retries must be between 0 and %d", gitlab.MaxRetries)
	}
	return nil
}

// p converts SQLite placeholder to PostgreSQL placeholder.
func (h *GitLabConnectionHandler) p(query string) string {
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
