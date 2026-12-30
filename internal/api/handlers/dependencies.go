package handlers

import (
	"encoding/csv"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/deps"
)

// StoredDependency is a dependency found by a scan, with what the policy says
// about it.
type StoredDependency struct {
	ID            int64           `json:"id"`
	ProjectID     int64           `json:"project_id"`
	ScanJobID     int64           `json:"scan_job_id"`
	Branch        string          `json:"branch"`
	Ecosystem     string          `json:"ecosystem"`
	Name          string          `json:"name"`
	Spec          string          `json:"spec"`
	Version       string          `json:"version"`
	SourceType    string          `json:"source_type"`
	SourceURL     string          `json:"source_url"`
	ExtraSources  []string        `json:"extra_sources"`
	FilePath      string          `json:"file_path"`
	LineNumber    int             `json:"line_number"`
	Direct        bool            `json:"direct"`
	Scope         string          `json:"scope"`
	Severity      string          `json:"severity"`
	Category      string          `json:"category"`
	Reason        string          `json:"reason"`
	RuleID        int64           `json:"rule_id"`
	Advisories    []deps.Advisory `json:"advisories"`
	CreatedAt     time.Time       `json:"created_at"`
	ProjectName   string          `json:"project_name"`
	ProjectPath   string          `json:"project_path_with_namespace"`
	ProjectWebURL string          `json:"project_web_url"`
}

const dependencyColumns = `SELECT d.id, d.project_id, d.scan_job_id, d.branch, d.ecosystem, d.name, d.spec, d.version,
	d.source_type, d.source_url, d.extra_sources, d.file_path, d.line_number, d.direct, d.scope,
	d.severity, d.category, d.reason, d.rule_id, d.advisories, d.created_at,
	gp.name, gp.path_with_namespace, gp.web_url`

const dependencyFrom = " FROM dependency_records d JOIN gitlab_projects gp ON gp.id = d.project_id WHERE "

// The worst come first. Severity is ordered by its rank, not by its name.
const dependencyOrder = " ORDER BY d.severity_rank DESC, d.name, d.project_id, d.file_path, d.line_number, d.id"

func scanDependency(row rowScanner) (StoredDependency, error) {
	var d StoredDependency
	var extras, advisories string
	err := row.Scan(&d.ID, &d.ProjectID, &d.ScanJobID, &d.Branch, &d.Ecosystem, &d.Name, &d.Spec, &d.Version,
		&d.SourceType, &d.SourceURL, &extras, &d.FilePath, &d.LineNumber, &d.Direct, &d.Scope,
		&d.Severity, &d.Category, &d.Reason, &d.RuleID, &advisories, &d.CreatedAt,
		&d.ProjectName, &d.ProjectPath, &d.ProjectWebURL)
	if err != nil {
		return d, err
	}
	d.ExtraSources, d.Advisories = []string{}, []deps.Advisory{}
	if err := json.Unmarshal([]byte(extras), &d.ExtraSources); err != nil {
		return d, err
	}
	return d, json.Unmarshal([]byte(advisories), &d.Advisories)
}

// dependencyFilters appends the optional query-string filters to where.
func dependencyFilters(r *http.Request, where string, args []any) (string, []any) {
	query := r.URL.Query()
	for _, filter := range []struct{ parameter, column string }{
		{"branch", "d.branch"}, {"severity", "d.severity"}, {"risk_level", "d.severity"},
		{"ecosystem", "d.ecosystem"}, {"dependency_type", "d.ecosystem"},
		{"source_type", "d.source_type"}, {"category", "d.category"},
	} {
		if value := query.Get(filter.parameter); value != "" {
			where += " AND " + filter.column + " = ?"
			args = append(args, value)
		}
	}
	switch query.Get("direct") {
	case "true":
		where += " AND d.direct = TRUE"
	case "false":
		where += " AND d.direct = FALSE"
	}
	if query.Get("flagged") == "true" {
		where += " AND d.severity_rank > 0"
	}
	if query.Get("malicious_only") == "true" {
		where += " AND d.category = 'malicious'"
	}
	return searchFilter(r, where, args, "d.name", "d.source_url", "d.file_path", "gp.name")
}

// allDependencies is the condition of a list over every project the caller may
// see. It answers the request itself when the query is not valid.
func (h *ScanHandler) allDependencies(w http.ResponseWriter, r *http.Request) (string, []any, bool) {
	condition, args := h.access.scope(r, "d.project_id")
	where := "1 = 1" + condition

	if value := r.URL.Query().Get("project_id"); value != "" {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			response.WriteError(w, http.StatusBadRequest, "invalid project_id")
			return "", nil, false
		}
		where += " AND d.project_id = ?"
		args = append(args, id)
	}

	where, args = dependencyFilters(r, where, args)
	return where, args, true
}

// writeDependencies writes one page of dependencies matching where. where must
// be built from constants; values go in args.
func (h *ScanHandler) writeDependencies(w http.ResponseWriter, r *http.Request, where string, args []any) {
	page, perPage := parsePagination(r)

	var total int
	if err := h.queryRow("SELECT COUNT(*)"+dependencyFrom+where, args...).Scan(&total); err != nil {
		log.Printf("[ScanHandler] Error counting dependencies: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to count dependencies")
		return
	}

	rows, err := h.query(dependencyColumns+dependencyFrom+where+dependencyOrder+" LIMIT ? OFFSET ?",
		append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		log.Printf("[ScanHandler] Error querying dependencies: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to query dependencies")
		return
	}
	defer rows.Close()

	found := []StoredDependency{}
	for rows.Next() {
		d, err := scanDependency(rows)
		if err != nil {
			log.Printf("[ScanHandler] Error reading dependency row: %v", err)
			continue
		}
		found = append(found, d)
	}

	writePage(w, "dependencies", found, total, page, perPage)
}

// ListProjectDependencies handles GET /api/v1/projects/{id}/dependencies
func (h *ScanHandler) ListProjectDependencies(w http.ResponseWriter, r *http.Request) {
	id, ok := projectID(w, r)
	if !ok || !h.access.require(w, r, id) {
		return
	}
	where, args := dependencyFilters(r, "d.project_id = ?", []any{id})
	h.writeDependencies(w, r, where, args)
}

// ListDependencies handles GET /api/v1/dependencies
func (h *ScanHandler) ListDependencies(w http.ResponseWriter, r *http.Request) {
	where, args, ok := h.allDependencies(w, r)
	if !ok {
		return
	}
	h.writeDependencies(w, r, where, args)
}

// ExportDependencies handles GET /api/v1/dependencies/export?format=csv|json.
// It takes the filters of the list.
func (h *ScanHandler) ExportDependencies(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		response.WriteError(w, http.StatusBadRequest, "format must be csv or json")
		return
	}
	where, args, ok := h.allDependencies(w, r)
	if !ok {
		return
	}

	rows, err := h.query(dependencyColumns+dependencyFrom+where+dependencyOrder, args...)
	if err != nil {
		log.Printf("[ScanHandler] Error exporting dependencies: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to export dependencies")
		return
	}
	defer rows.Close()

	found := []StoredDependency{}
	for rows.Next() {
		d, err := scanDependency(rows)
		if err != nil {
			log.Printf("[ScanHandler] Error reading dependency row: %v", err)
			continue
		}
		found = append(found, d)
	}
	if err := rows.Err(); err != nil {
		log.Printf("[ScanHandler] Error exporting dependencies: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to export dependencies")
		return
	}

	w.Header().Set("Content-Disposition", `attachment; filename="dependencies.`+format+`"`)
	if format == "json" {
		// A file to keep holds the list alone, not the wrapping of an API answer.
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(found); err != nil {
			log.Printf("[ScanHandler] Error writing the export: %v", err)
		}
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	out := csv.NewWriter(w)
	out.Write([]string{"Project", "Path", "Branch", "Ecosystem", "Package", "Version", "Declared", "Source Type",
		"Source", "Other Sources", "File", "Line", "Direct", "Scope", "Severity", "Category", "Reason", "Found At"})
	for _, d := range found {
		// Names, versions and addresses come from repository files.
		record := []string{d.ProjectName, d.ProjectPath, d.Branch, d.Ecosystem, d.Name, d.Version, d.Spec, d.SourceType,
			d.SourceURL, strings.Join(d.ExtraSources, " "), d.FilePath, strconv.Itoa(d.LineNumber),
			strconv.FormatBool(d.Direct), d.Scope, d.Severity, d.Category, d.Reason, d.CreatedAt.Format(time.RFC3339)}
		for i := range record {
			record[i] = csvText(record[i])
		}
		out.Write(record)
	}
	out.Flush()
}
