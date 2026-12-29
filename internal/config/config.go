package config

import (
	"fmt"
	"time"

	"github.com/spf13/viper"
)

// Config holds all configuration for the application.
type Config struct {
	DB      DatabaseConfig
	API     APIConfig
	Scan    ScanConfig
	Webhook WebhookConfig
	Storage StorageConfig
	Auth    AuthConfig
}

// DatabaseConfig holds database configuration.
type DatabaseConfig struct {
	Type         string // "sqlite" or "postgres"
	DSN          string
	MaxOpenConns int
	MaxIdleConns int
}

// APIConfig holds API server configuration.
type APIConfig struct {
	Host string
	Port int
}

// AuthConfig holds authentication configuration.
type AuthConfig struct {
	JWTSecret       string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	DefaultUser     string
	DefaultPassword string
}

// ScanConfig holds scanning configuration.
type ScanConfig struct {
	MaxWorkers    int
	Timeout       time.Duration
	MaxRepoSize   int
	Incremental   bool
	Cache         bool
}

// WebhookConfig holds webhook configuration.
type WebhookConfig struct {
	Enabled bool
	Secret  string
}

// StorageConfig holds storage configuration.
type StorageConfig struct {
	TempDir    string
	ArchiveDir string
}

// Load reads configuration from environment variables and .env file.
func Load() (*Config, error) {
	v := viper.New()

	// Set default values
	v.SetDefault("DB_TYPE", "sqlite")
	v.SetDefault("DB_DSN", "./data/secman.db")
	v.SetDefault("DB_MAX_OPEN_CONNS", 10)
	v.SetDefault("DB_MAX_IDLE_CONNS", 5)

	v.SetDefault("API_HOST", "0.0.0.0")
	v.SetDefault("API_PORT", 8080)
	v.SetDefault("API_JWT_ACCESS_TTL", "15m")
	v.SetDefault("API_JWT_REFRESH_TTL", "168h")
	v.SetDefault("DEFAULT_USER", "admin")
	v.SetDefault("DEFAULT_PASSWORD", "admin123")

	v.SetDefault("SCAN_MAX_WORKERS", 20)
	v.SetDefault("SCAN_TIMEOUT", "5m")
	v.SetDefault("SCAN_MAX_REPO_SIZE", 500)
	v.SetDefault("SCAN_INCREMENTAL", true)
	v.SetDefault("SCAN_CACHE", true)

	v.SetDefault("WEBHOOK_ENABLED", false)

	v.SetDefault("STORAGE_TEMP_DIR", "./data/tmp")
	v.SetDefault("STORAGE_ARCHIVE_DIR", "./data/archive")

	v.SetDefault("FRONTEND_URL", "http://localhost:3000")

	// Environment variable mapping
	v.SetEnvPrefix("")
	v.AutomaticEnv()

	// Try reading .env file
	v.SetConfigFile(".env")
	v.SetConfigType("env")
	_ = v.ReadInConfig() // Ignore error if .env doesn't exist

	// Build config
	accessTTL, err := time.ParseDuration(v.GetString("API_JWT_ACCESS_TTL"))
	if err != nil {
		accessTTL = 15 * time.Minute
	}

	refreshTTL, err := time.ParseDuration(v.GetString("API_JWT_REFRESH_TTL"))
	if err != nil {
		refreshTTL = 7 * 24 * time.Hour
	}

	scanTimeout, err := time.ParseDuration(v.GetString("SCAN_TIMEOUT"))
	if err != nil {
		scanTimeout = 5 * time.Minute
	}

	cfg := &Config{
		DB: DatabaseConfig{
			Type:         v.GetString("DB_TYPE"),
			DSN:          v.GetString("DB_DSN"),
			MaxOpenConns: v.GetInt("DB_MAX_OPEN_CONNS"),
			MaxIdleConns: v.GetInt("DB_MAX_IDLE_CONNS"),
		},
		API: APIConfig{
			Host: v.GetString("API_HOST"),
			Port: v.GetInt("API_PORT"),
		},
		Auth: AuthConfig{
			JWTSecret:       v.GetString("API_JWT_SECRET"),
			AccessTokenTTL:  accessTTL,
			RefreshTokenTTL: refreshTTL,
			DefaultUser:     v.GetString("DEFAULT_USER"),
			DefaultPassword: v.GetString("DEFAULT_PASSWORD"),
		},
		Scan: ScanConfig{
			MaxWorkers:  v.GetInt("SCAN_MAX_WORKERS"),
			Timeout:     scanTimeout,
			MaxRepoSize: v.GetInt("SCAN_MAX_REPO_SIZE"),
			Incremental: v.GetBool("SCAN_INCREMENTAL"),
			Cache:       v.GetBool("SCAN_CACHE"),
		},
		Webhook: WebhookConfig{
			Enabled: v.GetBool("WEBHOOK_ENABLED"),
			Secret:  v.GetString("WEBHOOK_SECRET"),
		},
		Storage: StorageConfig{
			TempDir:    v.GetString("STORAGE_TEMP_DIR"),
			ArchiveDir: v.GetString("STORAGE_ARCHIVE_DIR"),
		},
	}

	// Validate required fields
	if cfg.Auth.JWTSecret == "" || cfg.Auth.JWTSecret == "change-me-to-a-random-secret" {
		return nil, fmt.Errorf("API_JWT_SECRET must be set to a secure random value")
	}

	return cfg, nil
}

// ListenAddr returns the address the API server should listen on.
func (c *Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.API.Host, c.API.Port)
}
