package models

import "time"

// Severity represents the severity level of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// FindingStatus represents the lifecycle status of a finding.
type FindingStatus string

const (
	FindingStatusOpen          FindingStatus = "open"
	FindingStatusInProgress    FindingStatus = "in_progress"
	FindingStatusResolved      FindingStatus = "resolved"
	FindingStatusFalsePositive FindingStatus = "false_positive"
	FindingStatusWontFix       FindingStatus = "wont_fix"
)

// Finding represents a security finding discovered during scanning.
type Finding struct {
	ID           int64         `json:"id" db:"id"`
	ProjectID    int64         `json:"project_id" db:"project_id"`
	DependencyID *int64        `json:"dependency_id,omitempty" db:"dependency_id"`
	Type         string        `json:"type" db:"type"`
	Severity     Severity      `json:"severity" db:"severity"`
	Title        string        `json:"title" db:"title"`
	Description  string        `json:"description" db:"description"`
	FilePath     string        `json:"file_path,omitempty" db:"file_path"`
	LineNumber   int           `json:"line_number,omitempty" db:"line_number"`
	Branch       string        `json:"branch,omitempty" db:"branch"`
	Status       FindingStatus `json:"status" db:"status"`
	CreatedAt    time.Time     `json:"created_at" db:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at" db:"updated_at"`
	// Fingerprint recognises the same finding in a later scan.
	Fingerprint string `json:"-" db:"fingerprint"`
}
