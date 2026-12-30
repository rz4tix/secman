package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/rz4tix/secman/internal/api/middleware"
	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/deps"
)

// PolicyHandler serves the allow and deny policy for dependencies. Every change
// is checked here, recorded in the audit log and applied to what is stored. The
// routes are for admins only.
type PolicyHandler struct {
	db    *database.DB
	store *deps.Store
}

// NewPolicyHandler creates a new PolicyHandler.
func NewPolicyHandler(db *database.DB) *PolicyHandler {
	return &PolicyHandler{db: db, store: deps.NewStore(db)}
}

// applyPolicyChange records who changed the policy and applies it to the stored
// dependencies. It answers the request itself when that fails.
func applyPolicyChange(w http.ResponseWriter, r *http.Request, store *deps.Store, action, detail string) bool {
	userID, username := middleware.GetUserID(r), middleware.GetUsername(r)
	// Free text, such as the reason of a rule, may quote an address with its
	// password.
	detail = deps.Redact(detail)
	log.Printf("[Policy] %s by user %d: %q", action, userID, detail)
	if err := store.Audit(userID, username, action, detail); err != nil {
		log.Printf("[Policy] Error writing the audit log: %v", err)
	}
	if _, err := store.Reevaluate(); err != nil {
		log.Printf("[Policy] Error applying the policy: %v", err)
		response.WriteError(w, http.StatusInternalServerError,
			"the change was saved, but stored results could not be updated; see the server log")
		return false
	}
	return true
}

func (h *PolicyHandler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, deps.ErrNotFound):
		response.WriteError(w, http.StatusNotFound, "not found")
	case errors.Is(err, deps.ErrExists):
		response.WriteError(w, http.StatusConflict, "already listed")
	default:
		log.Printf("[Policy] %v", err)
		response.WriteError(w, http.StatusInternalServerError, "the policy could not be read or saved")
	}
}

func policyID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

// Get handles GET /api/v1/policy
func (h *PolicyHandler) Get(w http.ResponseWriter, r *http.Request) {
	mode, err := h.store.Mode()
	if err != nil {
		h.fail(w, err)
		return
	}
	rules, err := h.store.Rules()
	if err != nil {
		h.fail(w, err)
		return
	}
	patterns, err := h.store.Patterns()
	if err != nil {
		h.fail(w, err)
		return
	}
	response.WriteJSON(w, http.StatusOK, map[string]any{"mode": mode, "rules": rules, "internal_packages": patterns})
}

// readRule reads and checks a rule sent by an admin.
func (h *PolicyHandler) readRule(w http.ResponseWriter, r *http.Request) (deps.Rule, bool) {
	var input struct {
		Action    string     `json:"action"`
		Ecosystem string     `json:"ecosystem"`
		MatchType string     `json:"match_type"`
		Value     string     `json:"value"`
		Version   string     `json:"version"`
		ProjectID int64      `json:"project_id"`
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at"`
		Enabled   *bool      `json:"enabled"` // left out means enabled
	}
	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return deps.Rule{}, false
	}
	rule := deps.Rule{Action: input.Action, Ecosystem: input.Ecosystem, MatchType: input.MatchType,
		Value: input.Value, Version: input.Version, ProjectID: input.ProjectID, Reason: input.Reason,
		ExpiresAt: input.ExpiresAt, Enabled: input.Enabled == nil || *input.Enabled,
		CreatedBy: middleware.GetUsername(r)}
	if err := rule.Normalize(time.Now()); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return rule, false
	}
	if rule.ProjectID != 0 {
		var id int64
		err := h.db.QueryRow(h.db.Rebind("SELECT id FROM gitlab_projects WHERE id = ?"), rule.ProjectID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			response.WriteError(w, http.StatusBadRequest, "there is no such project")
			return rule, false
		}
		if err != nil {
			h.fail(w, err)
			return rule, false
		}
	}
	return rule, true
}

// describeRule is what the audit log keeps about a rule.
func describeRule(rule deps.Rule) string {
	expires := "never"
	if rule.ExpiresAt != nil {
		expires = rule.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("rule %d: %s %s %q, ecosystem %q, version %q, project %d, enabled %t, expires %s, reason %q",
		rule.ID, rule.Action, rule.MatchType, rule.Value, rule.Ecosystem, rule.Version, rule.ProjectID,
		rule.Enabled, expires, rule.Reason)
}

// findRule returns the stored rule with an ID.
func (h *PolicyHandler) findRule(w http.ResponseWriter, id int64) (deps.Rule, bool) {
	rules, err := h.store.Rules()
	if err != nil {
		h.fail(w, err)
		return deps.Rule{}, false
	}
	i := slices.IndexFunc(rules, func(rule deps.Rule) bool { return rule.ID == id })
	if i < 0 {
		h.fail(w, deps.ErrNotFound)
		return deps.Rule{}, false
	}
	return rules[i], true
}

// CreateRule handles POST /api/v1/policy/rules
func (h *PolicyHandler) CreateRule(w http.ResponseWriter, r *http.Request) {
	rule, ok := h.readRule(w, r)
	if !ok {
		return
	}
	if err := h.store.CreateRule(&rule, middleware.GetUserID(r)); err != nil {
		h.fail(w, err)
		return
	}
	if applyPolicyChange(w, r, h.store, "rule.create", describeRule(rule)) {
		response.WriteJSON(w, http.StatusCreated, rule)
	}
}

// UpdateRule handles PUT /api/v1/policy/rules/{id}
func (h *PolicyHandler) UpdateRule(w http.ResponseWriter, r *http.Request) {
	id, ok := policyID(w, r)
	if !ok {
		return
	}
	before, ok := h.findRule(w, id)
	if !ok {
		return
	}
	rule, ok := h.readRule(w, r)
	if !ok {
		return
	}
	rule.ID, rule.CreatedBy, rule.CreatedAt = id, before.CreatedBy, before.CreatedAt
	if err := h.store.UpdateRule(&rule); err != nil {
		h.fail(w, err)
		return
	}
	if applyPolicyChange(w, r, h.store, "rule.update", describeRule(rule)+"; before: "+describeRule(before)) {
		response.WriteJSON(w, http.StatusOK, rule)
	}
}

// DeleteRule handles DELETE /api/v1/policy/rules/{id}
func (h *PolicyHandler) DeleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := policyID(w, r)
	if !ok {
		return
	}
	rule, ok := h.findRule(w, id)
	if !ok {
		return
	}
	if err := h.store.DeleteRule(id); err != nil {
		h.fail(w, err)
		return
	}
	if applyPolicyChange(w, r, h.store, "rule.delete", describeRule(rule)) {
		response.WriteJSON(w, http.StatusOK, map[string]string{"message": "rule deleted"})
	}
}

// CreatePattern handles POST /api/v1/policy/internal-packages
func (h *PolicyHandler) CreatePattern(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Ecosystem string `json:"ecosystem"`
		Pattern   string `json:"pattern"`
		Note      string `json:"note"`
	}
	if err := response.DecodeJSON(r, &input); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pattern := deps.Pattern{Ecosystem: input.Ecosystem, Pattern: input.Pattern, Note: input.Note,
		CreatedBy: middleware.GetUsername(r)}
	if err := pattern.Normalize(); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.store.CreatePattern(&pattern); err != nil {
		h.fail(w, err)
		return
	}
	detail := fmt.Sprintf("internal package %d: %q, ecosystem %q", pattern.ID, pattern.Pattern, pattern.Ecosystem)
	if applyPolicyChange(w, r, h.store, "internal.create", detail) {
		response.WriteJSON(w, http.StatusCreated, pattern)
	}
}

// DeletePattern handles DELETE /api/v1/policy/internal-packages/{id}
func (h *PolicyHandler) DeletePattern(w http.ResponseWriter, r *http.Request) {
	id, ok := policyID(w, r)
	if !ok {
		return
	}
	patterns, err := h.store.Patterns()
	if err != nil {
		h.fail(w, err)
		return
	}
	i := slices.IndexFunc(patterns, func(p deps.Pattern) bool { return p.ID == id })
	if i < 0 {
		h.fail(w, deps.ErrNotFound)
		return
	}
	if err := h.store.DeletePattern(id); err != nil {
		h.fail(w, err)
		return
	}
	detail := fmt.Sprintf("internal package %d: %q, ecosystem %q", id, patterns[i].Pattern, patterns[i].Ecosystem)
	if applyPolicyChange(w, r, h.store, "internal.delete", detail) {
		response.WriteJSON(w, http.StatusOK, map[string]string{"message": "internal package deleted"})
	}
}

// SetMode handles PUT /api/v1/policy/mode
func (h *PolicyHandler) SetMode(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Mode string `json:"mode"`
	}
	if err := response.DecodeJSON(r, &input); err != nil ||
		(input.Mode != deps.ModeMonitor && input.Mode != deps.ModeStrict) {
		response.WriteError(w, http.StatusBadRequest, "mode must be monitor or strict")
		return
	}
	if err := h.store.SetMode(input.Mode); err != nil {
		h.fail(w, err)
		return
	}
	if applyPolicyChange(w, r, h.store, "mode.set", "mode "+input.Mode) {
		response.WriteJSON(w, http.StatusOK, map[string]string{"mode": input.Mode})
	}
}

// Audit handles GET /api/v1/policy/audit
func (h *PolicyHandler) Audit(w http.ResponseWriter, r *http.Request) {
	entries, err := h.store.AuditLog(200)
	if err != nil {
		h.fail(w, err)
		return
	}
	response.WriteJSON(w, http.StatusOK, entries)
}
