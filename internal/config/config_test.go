package config

import (
	"strings"
	"testing"
)

func TestSecretRequirements(t *testing.T) {
	good, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	cases := []struct {
		jwt, key, access string
		ok               bool
	}{
		{good, other, "assigned", true},
		{good, other, "ALL", true},
		{"short", other, "assigned", false},
		{"", other, "assigned", false},
		{"change-me-to-a-random-secret", other, "assigned", false},
		{good, "", "assigned", false},
		{good, "short", "assigned", false},
		{good, other, "everyone", false},
	}
	for _, c := range cases {
		t.Setenv("API_JWT_SECRET", c.jwt)
		t.Setenv("SECRETS_KEY", c.key)
		t.Setenv("PROJECT_ACCESS", c.access)
		if _, err := Load(); (err == nil) != c.ok {
			t.Errorf("jwt=%q key=%q access=%q: %v", c.jwt, c.key, c.access, err)
		}
	}
}

func TestDefaults(t *testing.T) {
	t.Setenv("API_JWT_SECRET", strings.Repeat("a", 32))
	t.Setenv("SECRETS_KEY", strings.Repeat("b", 32))
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.DefaultPassword != "" || cfg.Security.ProjectAccess != ProjectAccessAssigned ||
		!cfg.Security.CookieSecure || cfg.Security.AllowLoopbackGitLab || cfg.Scan.OSVEnabled ||
		!cfg.Scan.ExternalLookups || len(cfg.Security.TrustedProxies) != 0 {
		t.Errorf("defaults are not the safe ones: %+v %+v", cfg.Security, cfg.Scan)
	}

	t.Setenv("EXTERNAL_LOOKUPS", "false")
	if cfg, err = Load(); err != nil || cfg.Scan.ExternalLookups {
		t.Errorf("lookups cannot be turned off: %v", err)
	}

	t.Setenv("TRUSTED_PROXIES", "10.0.0.1, 172.16.0.0/12")
	if cfg, err = Load(); err != nil || len(cfg.Security.TrustedProxies) != 2 {
		t.Errorf("proxies: %v", err)
	}
	t.Setenv("TRUSTED_PROXIES", "nginx")
	if _, err = Load(); err == nil {
		t.Error("a host name was accepted as a proxy")
	}
}
