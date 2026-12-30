package models

import "time"

// GitLabGroup represents a GitLab group.
type GitLabGroup struct {
	ID        int64     `json:"id" db:"id"`
	GitLabID  int       `json:"gitlab_id" db:"gitlab_id"`
	Name      string    `json:"name" db:"name"`
	FullPath  string    `json:"full_path" db:"full_path"`
	WebURL    string    `json:"web_url" db:"web_url"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

// GitLabProject represents a GitLab project.
type GitLabProject struct {
	ID                int64     `json:"id" db:"id"`
	GitLabID          int       `json:"gitlab_id" db:"gitlab_id"`
	GroupID           int64     `json:"group_id" db:"group_id"`
	Name              string    `json:"name" db:"name"`
	PathWithNamespace string    `json:"path_with_namespace" db:"path_with_namespace"`
	WebURL            string    `json:"web_url" db:"web_url"`
	DefaultBranch     string    `json:"default_branch" db:"default_branch"`
	Description       string    `json:"description,omitempty" db:"description"`
	CreatedAt         time.Time `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time `json:"updated_at" db:"updated_at"`
}

// ScanStatus represents the status of a repository scan.
type ScanStatus string

const (
	ScanStatusPending   ScanStatus = "pending"
	ScanStatusScanning  ScanStatus = "scanning"
	ScanStatusCompleted ScanStatus = "completed"
	ScanStatusFailed    ScanStatus = "failed"
	ScanStatusSkipped   ScanStatus = "skipped"
	ScanStatusCancelled ScanStatus = "cancelled"
	// ScanStatusNever is reported for a project or branch with no scan yet. It
	// is not stored.
	ScanStatusNever ScanStatus = "never"
)

// Kinds of scan job.
const (
	ScanTypeStandard       = "standard"
	ScanTypeExternalSource = "external_source"
)

// What a finished scan could tell about a project. Only a completed scan
// without findings means that nothing was found.
const (
	OutcomeCompleted    = "completed"
	OutcomePartial      = "partial"       // some files or lookups failed
	OutcomeNoManifests  = "no_manifests"  // no supported dependency files
	OutcomeSkippedEmpty = "skipped_empty" // the repository has no files
	OutcomeFailed       = "failed"
)

// Repository represents the scanning state of a repository.
type Repository struct {
	ID            int64      `json:"id" db:"id"`
	ProjectID     int64      `json:"project_id" db:"project_id"`
	ScanStatus    ScanStatus `json:"scan_status" db:"scan_status"`
	LastScannedAt *time.Time `json:"last_scanned_at,omitempty" db:"last_scanned_at"`
	CreatedAt     time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at" db:"updated_at"`
}

// Dependency represents a software dependency.
type Dependency struct {
	ID        int64     `json:"id" db:"id"`
	Name      string    `json:"name" db:"name"`
	Version   string    `json:"version" db:"version"`
	Ecosystem string    `json:"ecosystem" db:"ecosystem"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
}

// ProjectDependency represents the relationship between a project and a dependency.
type ProjectDependency struct {
	ID           int64     `json:"id" db:"id"`
	ProjectID    int64     `json:"project_id" db:"project_id"`
	DependencyID int64     `json:"dependency_id" db:"dependency_id"`
	VersionSpec  string    `json:"version_spec" db:"version_spec"`
	IsTransitive bool      `json:"is_transitive" db:"is_transitive"`
	CreatedAt    time.Time `json:"created_at" db:"created_at"`
}

// ScanJob represents a scan execution.
type ScanJob struct {
	ID           int64      `json:"id" db:"id"`
	ProjectID    int64      `json:"project_id" db:"project_id"`
	Branch       string     `json:"branch,omitempty" db:"branch"`
	ScanType     string     `json:"scan_type" db:"scan_type"`
	Status       ScanStatus `json:"status" db:"status"`
	StartedAt    *time.Time `json:"started_at,omitempty" db:"started_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty" db:"completed_at"`
	ErrorMessage string     `json:"error_message,omitempty" db:"error_message"`
	CreatedAt    time.Time  `json:"created_at" db:"created_at"`
	// Outcome is what a finished scan could tell, and CommitSHA what it read.
	Outcome   string `json:"outcome,omitempty" db:"outcome"`
	CommitSHA string `json:"commit_sha,omitempty" db:"commit_sha"`
}

// Webhook represents a registered webhook endpoint.
type Webhook struct {
	ID        int64     `json:"id" db:"id"`
	URL       string    `json:"url" db:"url"`
	Secret    string    `json:"secret" db:"secret"`
	Events    string    `json:"events" db:"events"`
	Enabled   bool      `json:"enabled" db:"enabled"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}
