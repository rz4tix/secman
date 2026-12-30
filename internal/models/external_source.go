package models

import "time"

// ExternalSourceFinding represents an external dependency/resource found in a project.
type ExternalSourceFinding struct {
	ID          int64     `json:"id" db:"id"`
	ProjectID   int64     `json:"project_id" db:"project_id"`
	ScanJobID   int64     `json:"scan_job_id" db:"scan_job_id"`
	Branch      string    `json:"branch" db:"branch"`
	FilePath    string    `json:"file_path" db:"file_path"`
	LineNumber  int       `json:"line_number" db:"line_number"`
	SourceURL   string    `json:"source_url" db:"source_url"`
	Owner       string    `json:"owner" db:"owner"`
	SourceType  string    `json:"source_type" db:"source_type"`
	RiskLevel   string    `json:"risk_level" db:"risk_level"`
	RiskReason  string    `json:"risk_reason" db:"risk_reason"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
}

// ExternalSourceAllowlist represents an allowed host for external source scanning.
type ExternalSourceAllowlist struct {
	ID        int64     `json:"id" db:"id"`
	Host      string    `json:"host" db:"host"`
	Label     string    `json:"label" db:"label"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
}
