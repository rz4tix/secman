package config

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config holds all configuration for the application.
type Config struct {
	DB       DatabaseConfig
	API      APIConfig
	Scan     ScanConfig
	Webhook  WebhookConfig
	Storage  StorageConfig
	Auth     AuthConfig
	Security SecurityConfig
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
	Host        string
	Port        int
	FrontendURL string
}

// AuthConfig holds authentication configuration.
type AuthConfig struct {
	JWTSecret       string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	DefaultUser     string
	DefaultPassword string
}

// Values accepted by PROJECT_ACCESS.
const (
	ProjectAccessAssigned = "assigned" // users see only projects an admin assigned to them
	ProjectAccessAll      = "all"      // every signed-in user sees every project
)

// SecurityConfig holds access-control and hardening settings.
type SecurityConfig struct {
	SecretsKey          string // encrypts stored GitLab tokens and LLM API keys
	ProjectAccess       string
	TrustedProxies      []netip.Prefix // proxies allowed to report the client IP
	CookieSecure        bool
	AllowLoopbackGitLab bool
}

// ScanConfig holds scanning configuration.
type ScanConfig struct {
	MaxWorkers  int
	Timeout     time.Duration
	MaxRepoSize int // megabytes of file content read per scan
	Incremental bool
	Cache       bool
	OSVEnabled  bool // send package names and versions to api.osv.dev
	// ExternalLookups asks deps.dev and osv.dev whether public dependencies
	// exist and are malicious. Off, nothing is sent to either, whatever
	// OSVEnabled says.
	ExternalLookups bool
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

// Placeholders shipped in example files; accepting one would mean a public key.
var placeholderSecrets = []string{"change-me", "changeme", "replace-me", "your-secret"}

const minSecretLength = 32

func checkSecret(name, value string) error {
	lower := strings.ToLower(value)
	for _, p := range placeholderSecrets {
		if strings.Contains(lower, p) {
			return fmt.Errorf("%s still holds a placeholder; generate one with: openssl rand -base64 48", name)
		}
	}
	if len(value) < minSecretLength {
		return fmt.Errorf("%s must be at least %d characters; generate one with: openssl rand -base64 48", name, minSecretLength)
	}
	return nil
}

func parsePrefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES: %q is not an IP address or CIDR", item)
		}
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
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
	v.SetDefault("DEFAULT_PASSWORD", "") // required while there is no admin

	v.SetDefault("PROJECT_ACCESS", ProjectAccessAssigned)
	v.SetDefault("TRUSTED_PROXIES", "")
	v.SetDefault("COOKIE_SECURE", true)
	v.SetDefault("ALLOW_LOOPBACK_GITLAB", false)

	v.SetDefault("SCAN_MAX_WORKERS", 20)
	v.SetDefault("SCAN_TIMEOUT", "5m")
	v.SetDefault("SCAN_MAX_REPO_SIZE", 500)
	v.SetDefault("SCAN_INCREMENTAL", true)
	v.SetDefault("SCAN_CACHE", true)
	v.SetDefault("OSV_ENABLED", false)
	v.SetDefault("EXTERNAL_LOOKUPS", true)

	v.SetDefault("WEBHOOK_ENABLED", false)

	v.SetDefault("STORAGE_TEMP_DIR", "./data/tmp")
	v.SetDefault("STORAGE_ARCHIVE_DIR", "./data/archive")

	v.SetDefault("FRONTEND_URL", "https://localhost:3000")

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

	proxies, err := parsePrefixes(v.GetString("TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		DB: DatabaseConfig{
			Type:         v.GetString("DB_TYPE"),
			DSN:          v.GetString("DB_DSN"),
			MaxOpenConns: v.GetInt("DB_MAX_OPEN_CONNS"),
			MaxIdleConns: v.GetInt("DB_MAX_IDLE_CONNS"),
		},
		API: APIConfig{
			Host:        v.GetString("API_HOST"),
			Port:        v.GetInt("API_PORT"),
			FrontendURL: strings.TrimRight(v.GetString("FRONTEND_URL"), "/"),
		},
		Auth: AuthConfig{
			JWTSecret:       v.GetString("API_JWT_SECRET"),
			AccessTokenTTL:  accessTTL,
			RefreshTokenTTL: refreshTTL,
			DefaultUser:     v.GetString("DEFAULT_USER"),
			DefaultPassword: v.GetString("DEFAULT_PASSWORD"),
		},
		Security: SecurityConfig{
			SecretsKey:          v.GetString("SECRETS_KEY"),
			ProjectAccess:       strings.ToLower(v.GetString("PROJECT_ACCESS")),
			TrustedProxies:      proxies,
			CookieSecure:        v.GetBool("COOKIE_SECURE"),
			AllowLoopbackGitLab: v.GetBool("ALLOW_LOOPBACK_GITLAB"),
		},
		Scan: ScanConfig{
			MaxWorkers:      v.GetInt("SCAN_MAX_WORKERS"),
			Timeout:         scanTimeout,
			MaxRepoSize:     v.GetInt("SCAN_MAX_REPO_SIZE"),
			Incremental:     v.GetBool("SCAN_INCREMENTAL"),
			Cache:           v.GetBool("SCAN_CACHE"),
			OSVEnabled:      v.GetBool("OSV_ENABLED"),
			ExternalLookups: v.GetBool("EXTERNAL_LOOKUPS"),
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
	if err := checkSecret("API_JWT_SECRET", cfg.Auth.JWTSecret); err != nil {
		return nil, err
	}
	if err := checkSecret("SECRETS_KEY", cfg.Security.SecretsKey); err != nil {
		return nil, err
	}
	switch cfg.Security.ProjectAccess {
	case ProjectAccessAssigned, ProjectAccessAll:
	default:
		return nil, fmt.Errorf("PROJECT_ACCESS must be %q or %q", ProjectAccessAssigned, ProjectAccessAll)
	}
	if cfg.API.FrontendURL == "*" {
		return nil, fmt.Errorf("FRONTEND_URL must be a single origin, not %q", "*")
	}

	return cfg, nil
}

// ListenAddr returns the address the API server should listen on.
func (c *Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.API.Host, c.API.Port)
}
