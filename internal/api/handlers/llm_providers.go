package handlers

import (
	"bytes"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
	"github.com/rz4tix/secman/internal/netguard"
)

// The most that is read of an LLM provider's answer.
const maxLLMResponse = 1 << 20

// The longest a provider can be given to answer, in seconds.
const maxLLMTimeout = 600

var apiVersionSegment = regexp.MustCompile(`^v[0-9]+(alpha[0-9]*|beta[0-9]*)?$`)

// chatCompletionsURL completes a provider's endpoint. Providers document it
// with and without the API version, and some with the whole path.
func chatCompletionsURL(endpoint string) string {
	base := strings.TrimSuffix(strings.TrimRight(endpoint, "/"), "/chat/completions")
	if u, err := url.Parse(base); err == nil {
		for _, segment := range strings.Split(u.Path, "/") {
			if apiVersionSegment.MatchString(segment) {
				return base + "/chat/completions"
			}
		}
	}
	return base + "/v1/chat/completions"
}

func validTimeout(timeout *int) bool {
	return timeout == nil || (*timeout >= 1 && *timeout <= maxLLMTimeout)
}

// LLMProviderHandler handles CRUD for LLM providers.
type LLMProviderHandler struct {
	db *database.DB
}

// NewLLMProviderHandler creates a new LLMProviderHandler.
func NewLLMProviderHandler(db *database.DB) *LLMProviderHandler {
	return &LLMProviderHandler{db: db}
}

// List returns all LLM providers (without API keys).
func (h *LLMProviderHandler) List(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.Query(h.p("SELECT id, name, endpoint, model, timeout, enabled, verify_tls, created_at, updated_at FROM llm_providers ORDER BY name"))
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query providers")
		return
	}
	defer rows.Close()

	providers := []models.LLMProvider{}
	for rows.Next() {
		var p models.LLMProvider
		if err := rows.Scan(&p.ID, &p.Name, &p.Endpoint, &p.Model, &p.Timeout, &p.Enabled, &p.VerifyTLS, &p.CreatedAt, &p.UpdatedAt); err != nil {
			response.WriteError(w, http.StatusInternalServerError, "failed to scan provider")
			return
		}
		providers = append(providers, p)
	}

	response.WriteJSON(w, http.StatusOK, providers)
}

// Get returns a single LLM provider by ID (without API key).
func (h *LLMProviderHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}

	var p models.LLMProvider
	err = h.db.QueryRow(
		h.p("SELECT id, name, endpoint, model, timeout, enabled, verify_tls, created_at, updated_at FROM llm_providers WHERE id = ?"),
		id,
	).Scan(&p.ID, &p.Name, &p.Endpoint, &p.Model, &p.Timeout, &p.Enabled, &p.VerifyTLS, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "provider not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query provider")
		return
	}

	response.WriteJSON(w, http.StatusOK, p)
}

// Create inserts a new LLM provider.
func (h *LLMProviderHandler) Create(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name      string `json:"name"`
		Endpoint  string `json:"endpoint"`
		Model     string `json:"model"`
		APIKey    string `json:"api_key"`
		Timeout   *int   `json:"timeout"`
		Enabled   *bool  `json:"enabled"`
		VerifyTLS *bool  `json:"verify_tls"`
	}

	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	if input.Name == "" || input.Endpoint == "" {
		response.WriteError(w, http.StatusBadRequest, "name and endpoint are required")
		return
	}
	if err := netguard.ValidateBaseURL(input.Endpoint); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validTimeout(input.Timeout) {
		response.WriteError(w, http.StatusBadRequest, "timeout must be between 1 and 600 seconds")
		return
	}
	sealedKey, err := h.db.SealSecret(input.APIKey)
	if err != nil {
		log.Printf("[LLM] failed to encrypt API key: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to create provider")
		return
	}

	timeout := 30
	if input.Timeout != nil {
		timeout = *input.Timeout
	}
	enabled := false
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	verifyTLS := true
	if input.VerifyTLS != nil {
		verifyTLS = *input.VerifyTLS
	}

	now := time.Now()
	var p models.LLMProvider

	if h.db.Type == "postgres" {
		err := h.db.QueryRow(
			"INSERT INTO llm_providers (name, endpoint, model, api_key, timeout, enabled, verify_tls, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id, name, endpoint, model, timeout, enabled, verify_tls, created_at, updated_at",
			input.Name, input.Endpoint, input.Model, sealedKey, timeout, enabled, verifyTLS, now, now,
		).Scan(&p.ID, &p.Name, &p.Endpoint, &p.Model, &p.Timeout, &p.Enabled, &p.VerifyTLS, &p.CreatedAt, &p.UpdatedAt)
		if err != nil {
			response.WriteError(w, http.StatusConflict, "failed to create provider: "+err.Error())
			return
		}
	} else {
		res, err := h.db.Exec(
			"INSERT INTO llm_providers (name, endpoint, model, api_key, timeout, enabled, verify_tls, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			input.Name, input.Endpoint, input.Model, sealedKey, timeout, enabled, verifyTLS, now, now,
		)
		if err != nil {
			response.WriteError(w, http.StatusConflict, "failed to create provider: "+err.Error())
			return
		}
		id, _ := res.LastInsertId()
		p.ID = id
		p.Name = input.Name
		p.Endpoint = input.Endpoint
		p.Model = input.Model
		p.Timeout = timeout
		p.Enabled = enabled
		p.VerifyTLS = verifyTLS
		p.CreatedAt = now
		p.UpdatedAt = now
	}

	response.WriteJSON(w, http.StatusCreated, p)
}

// Update modifies an existing LLM provider.
func (h *LLMProviderHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}

	var input struct {
		Name      string `json:"name"`
		Endpoint  string `json:"endpoint"`
		Model     string `json:"model"`
		APIKey    string `json:"api_key,omitempty"`
		Timeout   *int   `json:"timeout"`
		Enabled   *bool  `json:"enabled"`
		VerifyTLS *bool  `json:"verify_tls"`
	}

	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if input.Name == "" || input.Endpoint == "" {
		response.WriteError(w, http.StatusBadRequest, "name and endpoint are required")
		return
	}
	if err := netguard.ValidateBaseURL(input.Endpoint); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validTimeout(input.Timeout) {
		response.WriteError(w, http.StatusBadRequest, "timeout must be between 1 and 600 seconds")
		return
	}

	var current models.LLMProvider
	err = h.db.QueryRow(
		h.p("SELECT id, name, endpoint, model, api_key, timeout, enabled, verify_tls FROM llm_providers WHERE id = ?"),
		id,
	).Scan(&current.ID, &current.Name, &current.Endpoint, &current.Model, &current.APIKey, &current.Timeout, &current.Enabled, &current.VerifyTLS)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "provider not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query provider")
		return
	}

	timeout := current.Timeout
	if input.Timeout != nil {
		timeout = *input.Timeout
	}
	enabled := current.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	verifyTLS := current.VerifyTLS
	if input.VerifyTLS != nil {
		verifyTLS = *input.VerifyTLS
	}

	// The stored key must not follow a new endpoint, or travel without
	// certificate checks, unless the person changing that knows it.
	redirected := strings.TrimRight(input.Endpoint, "/") != strings.TrimRight(current.Endpoint, "/")
	if input.APIKey == "" && current.APIKey != "" && (redirected || (current.VerifyTLS && !verifyTLS)) {
		response.WriteError(w, http.StatusBadRequest, "enter the API key again to change the endpoint or turn off TLS verification")
		return
	}
	apiKey := current.APIKey
	if input.APIKey != "" {
		if apiKey, err = h.db.SealSecret(input.APIKey); err != nil {
			log.Printf("[LLM] failed to encrypt API key: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to update provider")
			return
		}
	}

	now := time.Now()
	_, err = h.db.Exec(
		h.p("UPDATE llm_providers SET name=?, endpoint=?, model=?, api_key=?, timeout=?, enabled=?, verify_tls=?, updated_at=? WHERE id=?"),
		input.Name, input.Endpoint, input.Model, apiKey, timeout, enabled, verifyTLS, now, id,
	)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to update provider")
		return
	}

	p := models.LLMProvider{
		ID:        id,
		Name:      input.Name,
		Endpoint:  input.Endpoint,
		Model:     input.Model,
		Timeout:   timeout,
		Enabled:   enabled,
		VerifyTLS: verifyTLS,
		UpdatedAt: now,
	}
	response.WriteJSON(w, http.StatusOK, p)
}

// Delete removes an LLM provider.
func (h *LLMProviderHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}

	res, err := h.db.Exec(h.p("DELETE FROM llm_providers WHERE id = ?"), id)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to delete provider")
		return
	}

	affected, _ := res.RowsAffected()
	if affected == 0 {
		response.WriteError(w, http.StatusNotFound, "provider not found")
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]string{"message": "deleted successfully"})
}

// GenerateSummary handles POST /api/v1/projects/{id}/llm-summary
// Calls the configured LLM provider with project dependency data to generate a summary.
func (h *LLMProviderHandler) GenerateSummary(w http.ResponseWriter, r *http.Request) {
	projectIDStr := chi.URLParam(r, "id")
	projectID, err := strconv.ParseInt(projectIDStr, 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid project ID")
		return
	}

	// Verify project exists
	var projectName string
	err = h.db.QueryRow(h.p("SELECT name FROM gitlab_projects WHERE id = ?"), projectID).Scan(&projectName)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query project")
		return
	}

	// Get the enabled LLM provider
	var provider models.LLMProvider
	err = h.db.QueryRow(
		h.p("SELECT id, name, endpoint, model, api_key, timeout, enabled, verify_tls FROM llm_providers WHERE enabled = ? ORDER BY created_at DESC LIMIT 1"),
		true,
	).Scan(&provider.ID, &provider.Name, &provider.Endpoint, &provider.Model, &provider.APIKey, &provider.Timeout, &provider.Enabled, &provider.VerifyTLS)
	if err == sql.ErrNoRows {
		response.WriteError(w, http.StatusNotFound, "no enabled LLM provider found — configure one in Settings")
		return
	}
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query LLM provider")
		return
	}

	apiKey, err := h.db.OpenSecret(provider.APIKey)
	if err != nil {
		log.Printf("[LLM] provider %d: %v", provider.ID, err)
		response.WriteError(w, http.StatusInternalServerError, "the stored API key cannot be read, see the server log")
		return
	}

	// Fetch the dependencies of this project that need attention
	rows, err := h.db.Query(h.p(
		`SELECT name, ecosystem, CASE WHEN version <> '' THEN version ELSE spec END, severity, reason, category
		 FROM dependency_records WHERE project_id = ? AND severity_rank > 0 ORDER BY severity_rank DESC, name LIMIT 50`),
		projectID,
	)
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to query dependencies")
		return
	}
	defer rows.Close()

	type depEntry struct {
		Name      string `json:"name"`
		Type      string `json:"type"`
		Version   string `json:"version"`
		Risk      string `json:"risk"`
		Reason    string `json:"reason"`
		Malicious bool   `json:"malicious"`
	}
	var deps []depEntry
	for rows.Next() {
		var d depEntry
		var category string
		if err := rows.Scan(&d.Name, &d.Type, &d.Version, &d.Risk, &d.Reason, &category); err != nil {
			continue
		}
		d.Malicious = category == "malicious"
		deps = append(deps, d)
	}

	// Build the LLM prompt
	prompt := fmt.Sprintf(`You are a supply-chain security analyst. Analyze the following external dependencies found in the project "%s" and provide a concise risk assessment summary.

Focus on:
1. Critical and high severity packages that need immediate attention
2. Packages reported as malicious or denied by the policy
3. Packages fetched from other registries, git repositories or addresses
4. Possible dependency confusion, and packages that were not found
5. Overall security posture and recommendations

Dependencies found:
`, projectName)

	if len(deps) == 0 {
		prompt += "No dependencies were flagged in this project.\n"
	} else {
		for _, d := range deps {
			malicious := ""
			if d.Malicious {
				malicious = " ☠️ KNOWN MALICIOUS"
			}
			prompt += fmt.Sprintf("- %s (%s) v%s — Risk: %s%s\n  Reason: %s\n", d.Name, d.Type, d.Version, d.Risk, malicious, d.Reason)
		}
	}

	prompt += "\n---\nProvide a brief, actionable summary in plain text (no markdown). Include the most critical findings and recommend specific actions."

	// Call the LLM provider with TLS configuration. Loopback is allowed because a
	// local model server is a normal setup.
	transport := &http.Transport{
		DialContext: netguard.DialContext(true),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !provider.VerifyTLS,
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:       time.Duration(provider.Timeout) * time.Second,
		Transport:     transport,
		CheckRedirect: netguard.SameHostRedirects,
	}

	requestBody := map[string]interface{}{
		"model": provider.Model,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
		"temperature": 0.3,
		"max_tokens":  1024,
	}

	bodyBytes, _ := json.Marshal(requestBody)
	req, err := http.NewRequestWithContext(r.Context(), "POST", chatCompletionsURL(provider.Endpoint), bytes.NewReader(bodyBytes))
	if err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to create LLM request")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[LLM] request failed: %v", err)
		response.WriteError(w, http.StatusFailedDependency, "failed to reach the LLM provider, see the server log")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		response.WriteError(w, http.StatusFailedDependency, fmt.Sprintf("LLM provider returned status %d", resp.StatusCode))
		return
	}

	var llmResponse struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxLLMResponse)).Decode(&llmResponse); err != nil {
		response.WriteError(w, http.StatusInternalServerError, "failed to parse LLM response")
		return
	}

	if len(llmResponse.Choices) == 0 {
		response.WriteError(w, http.StatusInternalServerError, "LLM returned no choices")
		return
	}

	summary := llmResponse.Choices[0].Message.Content

	response.WriteJSON(w, http.StatusOK, map[string]interface{}{
		"summary":   summary,
		"project":   projectName,
		"dep_count": len(deps),
	})
}

// p converts SQLite placeholder to PostgreSQL placeholder.
func (h *LLMProviderHandler) p(query string) string {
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
