package models

import "time"

// DependencyRiskLevel represents the risk level of a dependency finding.
type DependencyRiskLevel string

const (
	DependencyRiskCritical DependencyRiskLevel = "critical"
	DependencyRiskHigh     DependencyRiskLevel = "high"
	DependencyRiskMedium   DependencyRiskLevel = "medium"
	DependencyRiskLow      DependencyRiskLevel = "low"
)

// DependencyFinding represents a suspicious or noteworthy external dependency found in code.
type DependencyFinding struct {
	ID                 int64               `json:"id" db:"id"`
	ProjectID          int64               `json:"project_id" db:"project_id"`
	ScanJobID          int64               `json:"scan_job_id" db:"scan_job_id"`
	FilePath           string              `json:"file_path" db:"file_path"`
	LineNumber         int                 `json:"line_number" db:"line_number"`
	DependencyName     string              `json:"dependency_name" db:"dependency_name"`
	DependencyType     string              `json:"dependency_type" db:"dependency_type"`
	VersionSpecified   string              `json:"version_specified" db:"version_specified"`
	RiskLevel          DependencyRiskLevel `json:"risk_level" db:"risk_level"`
	RiskReason         string              `json:"risk_reason" db:"risk_reason"`
	IsMalicious        bool                `json:"is_malicious" db:"is_malicious"`
	KnownMaliciousMatch string              `json:"known_malicious_match,omitempty" db:"known_malicious_match"`
	CreatedAt          time.Time           `json:"created_at" db:"created_at"`
}
