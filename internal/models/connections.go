package models

import "time"

// GitLabConnection represents a user-managed GitLab instance stored in the DB.
type GitLabConnection struct {
	ID         int64     `json:"id" db:"id"`
	Name       string    `json:"name" db:"name"`
	URL        string    `json:"url" db:"url"`
	Token      string    `json:"token,omitempty" db:"token"`
	VerifyTLS  bool      `json:"verify_tls" db:"verify_tls"`
	PageSize   int       `json:"page_size" db:"page_size"`
	MaxRetries int       `json:"max_retries" db:"max_retries"`
	CreatedAt  time.Time `json:"created_at" db:"created_at"`
	UpdatedAt  time.Time `json:"updated_at" db:"updated_at"`
}

// LLMProvider represents a user-managed LLM provider stored in the DB.
type LLMProvider struct {
	ID        int64     `json:"id" db:"id"`
	Name      string    `json:"name" db:"name"`
	Endpoint  string    `json:"endpoint" db:"endpoint"`
	Model     string    `json:"model" db:"model"`
	APIKey    string    `json:"api_key,omitempty" db:"api_key"`
	Timeout   int       `json:"timeout" db:"timeout"` // in seconds
	Enabled   bool      `json:"enabled" db:"enabled"`
	VerifyTLS bool     `json:"verify_tls" db:"verify_tls"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}
