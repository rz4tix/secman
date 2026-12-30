// Regression tests for the findings S-01 to S-15 of the security review. They
// run the real router, worker and database against fake GitLab and LLM servers.
//
// SQLite needs CGO. To run them against PostgreSQL instead, set
// TEST_POSTGRES_DSN to a URL whose user may create schemas.
package api_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/rz4tix/secman/internal/api"
	"github.com/rz4tix/secman/internal/auth"
	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/gitlab"
	"github.com/rz4tix/secman/internal/scanner"
)

const adminPassword = "admin-password-1"

type harness struct {
	t    *testing.T
	cfg  *config.Config
	db   *database.DB
	auth *auth.Service
	srv  *httptest.Server
}

func newHarness(t *testing.T, mutate ...func(*config.Config)) *harness {
	t.Helper()
	cfg := &config.Config{
		DB:  config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "test.db"), MaxOpenConns: 5, MaxIdleConns: 2},
		API: config.APIConfig{FrontendURL: "https://secman.test"},
		Auth: config.AuthConfig{
			JWTSecret: strings.Repeat("j", 40), AccessTokenTTL: 15 * time.Minute, RefreshTokenTTL: time.Hour,
			DefaultUser: "admin", DefaultPassword: adminPassword,
		},
		Security: config.SecurityConfig{SecretsKey: strings.Repeat("k", 40), ProjectAccess: config.ProjectAccessAssigned, CookieSecure: true},
	}
	if dsn := os.Getenv("TEST_POSTGRES_DSN"); dsn != "" {
		usePostgres(t, cfg, dsn)
	}
	for _, m := range mutate {
		m(cfg)
	}

	db, err := database.New(&cfg.DB)
	if err != nil {
		if strings.Contains(err.Error(), "requires cgo") {
			t.Skip("SQLite needs CGO_ENABLED=1; alternatively set TEST_POSTGRES_DSN")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if db.Secrets, err = database.NewSecretBox(cfg.Security.SecretsKey); err != nil {
		t.Fatal(err)
	}
	if err := db.RunMigrations(); err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(db, &cfg.Auth)
	if err := authService.CreateDefaultAdmin(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(api.NewRouter(db, authService, cfg))
	t.Cleanup(srv.Close)
	return &harness{t: t, cfg: cfg, db: db, auth: authService, srv: srv}
}

// usePostgres gives the test its own schema.
func usePostgres(t *testing.T, cfg *config.Config, dsn string) {
	t.Helper()
	admin, err := database.New(&config.DatabaseConfig{Type: "postgres", DSN: dsn, MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		admin.Close()
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	cfg.DB.Type, cfg.DB.DSN = "postgres", u.String()
}

func (h *harness) exec(query string, args ...any) {
	h.t.Helper()
	if _, err := h.db.Exec(h.db.Rebind(query), args...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) str(query string, args ...any) string {
	h.t.Helper()
	var s string
	if err := h.db.QueryRow(h.db.Rebind(query), args...).Scan(&s); err != nil {
		h.t.Fatalf("%s: %v", query, err)
	}
	return s
}

func (h *harness) num(query string, args ...any) int {
	h.t.Helper()
	n, err := strconv.Atoi(h.str(query, args...))
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}

// client is a browser-like caller: it keeps cookies and an access token.
type client struct {
	h     *harness
	http  *http.Client
	token string
}

type reply struct {
	status int
	header http.Header
	data   json.RawMessage
	errMsg string
	raw    string
}

func (h *harness) anonymous() *client {
	jar, _ := cookiejar.New(nil)
	c := h.srv.Client()
	return &client{h: h, http: &http.Client{Transport: c.Transport, Jar: jar}}
}

func (c *client) do(method, path string, body any, headers ...string) reply {
	c.h.t.Helper()
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.h.srv.URL+path, reader)
	if err != nil {
		c.h.t.Fatal(err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("X-Requested-With", "test")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			req.Header.Del(headers[i])
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var envelope struct {
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	json.Unmarshal(raw, &envelope)
	return reply{status: resp.StatusCode, header: resp.Header, data: envelope.Data, errMsg: envelope.Error, raw: string(raw)}
}

func (r reply) into(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.data, v); err != nil {
		t.Fatalf("decode %q: %v", r.raw, err)
	}
}

func want(t *testing.T, r reply, status int, what string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("%s: got %d %s, want %d", what, r.status, r.raw, status)
	}
}

func (c *client) login(username, password string) reply {
	c.h.t.Helper()
	r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": username, "password": password})
	if r.status == http.StatusOK {
		var d struct {
			AccessToken string `json:"access_token"`
		}
		r.into(c.h.t, &d)
		c.token = d.AccessToken
	}
	return r
}

func (h *harness) signIn(username, password string) *client {
	h.t.Helper()
	c := h.anonymous()
	want(h.t, c.login(username, password), 200, "sign in as "+username)
	return c
}

func (h *harness) admin() *client { return h.signIn("admin", adminPassword) }

func (h *harness) createUser(admin *client, username, role string) int64 {
	h.t.Helper()
	r := admin.do("POST", "/api/v1/admin/users", map[string]string{"username": username, "password": username + "-password", "role": role})
	want(h.t, r, 201, "create user")
	var u struct{ ID int64 }
	r.into(h.t, &u)
	return u.ID
}

func (c *client) me() int { return c.do("GET", "/api/v1/auth/me", nil).status }

func (c *client) refresh() reply {
	c.h.t.Helper()
	r := c.do("POST", "/api/v1/auth/refresh", nil)
	if r.status == http.StatusOK {
		var d struct {
			AccessToken string `json:"access_token"`
		}
		r.into(c.h.t, &d)
		c.token = d.AccessToken
	}
	return r
}

func (c *client) refreshToken() string {
	u, _ := url.Parse(c.h.srv.URL + "/api/v1/auth/refresh")
	for _, cookie := range c.http.Jar.Cookies(u) {
		if cookie.Name == "secman_refresh" {
			return cookie.Value
		}
	}
	return ""
}

// S-01: nobody can create their own account.
func TestNoSelfRegistration(t *testing.T) {
	h := newHarness(t)
	r := h.anonymous().do("POST", "/api/v1/auth/register", map[string]string{"username": "mallory", "password": "mallory-password"})
	if r.status < 400 {
		t.Fatalf("register returned %d %s", r.status, r.raw)
	}
	if n := h.num("SELECT COUNT(*) FROM users"); n != 1 {
		t.Fatalf("users = %d", n)
	}
}

// S-08 and S-14: every route is public, for signed-in users, or for admins.
func TestRouteAuthorization(t *testing.T) {
	public := []string{
		"GET /api/v1/health", "POST /api/v1/auth/login", "POST /api/v1/auth/refresh", "POST /api/v1/auth/logout",
	}
	signedIn := []string{
		"GET /api/v1/auth/me", "PUT /api/v1/auth/profile", "PUT /api/v1/auth/change-password", "GET /api/v1/stats",
		"GET /api/v1/projects", "GET /api/v1/projects/{id}", "GET /api/v1/projects/{id}/branches",
		"GET /api/v1/projects/{id}/findings", "GET /api/v1/projects/{id}/dependencies",
		"GET /api/v1/scan-jobs", "GET /api/v1/scan-jobs/{id}", "GET /api/v1/findings", "GET /api/v1/dependencies",
		"GET /api/v1/external-source/findings", "GET /api/v1/external-source/projects/{id}/findings",
		"GET /api/v1/external-source/allowlist", "GET /api/v1/external-source/export",
		"GET /api/v1/dependencies/export",
	}

	h := newHarness(t)
	admin := h.admin()
	h.createUser(admin, "user1", "user")
	user := h.signIn("user1", "user1-password")
	anonymous := h.anonymous()

	routes := h.srv.Config.Handler.(chi.Routes)
	adminOnly := 0
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		name := method + " " + route
		path := strings.ReplaceAll(route, "{id}", "999")
		if slices.Contains(public, name) {
			return nil
		}
		if got := anonymous.do(method, path, nil).status; got != 401 {
			t.Errorf("%s without a token: %d, want 401", name, got)
		}
		if slices.Contains(signedIn, name) {
			return nil
		}
		adminOnly++
		if got := user.do(method, path, nil).status; got != 403 {
			t.Errorf("%s as a normal user: %d, want 403", name, got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if adminOnly != 37 {
		t.Errorf("admin-only routes = %d, want 37; classify any new route above", adminOnly)
	}
}

// S-04: access and refresh tokens are different things, and logout ends both.
func TestTokenKinds(t *testing.T) {
	h := newHarness(t)
	c := h.anonymous()
	r := c.login("admin", adminPassword)
	want(t, r, 200, "login")
	if strings.Contains(r.raw, "refresh_token") {
		t.Fatal("refresh token is in the response body")
	}
	cookie := r.header.Get("Set-Cookie")
	for _, attribute := range []string{"HttpOnly", "Secure", "SameSite=Strict", "Path=/api/v1/auth"} {
		if !strings.Contains(cookie, attribute) {
			t.Errorf("cookie lacks %s: %s", attribute, cookie)
		}
	}
	access, refresh := c.token, c.refreshToken()

	misuse := h.anonymous()
	misuse.token = refresh
	if got := misuse.me(); got != 401 {
		t.Errorf("refresh token used as access token: %d", got)
	}
	got := h.anonymous().do("POST", "/api/v1/auth/refresh", nil, "Cookie", "secman_refresh="+access)
	want(t, got, 401, "access token used as refresh token")
	want(t, c.do("POST", "/api/v1/auth/refresh", nil, "X-Requested-With", ""), 403, "refresh without the header")

	want(t, c.refresh(), 200, "refresh")
	reused := h.anonymous().do("POST", "/api/v1/auth/refresh", nil, "Cookie", "secman_refresh="+refresh)
	want(t, reused, 401, "second use of a refresh token")

	current := c.refreshToken()
	before := c.token
	want(t, c.do("POST", "/api/v1/auth/logout", nil), 200, "logout")
	after := h.anonymous()
	after.token = before
	if got := after.me(); got != 401 {
		t.Errorf("access token after logout: %d", got)
	}
	got = h.anonymous().do("POST", "/api/v1/auth/refresh", nil, "Cookie", "secman_refresh="+current)
	want(t, got, 401, "refresh token after logout")

	for i := range 20 {
		want(t, h.anonymous().login("admin", adminPassword), 200, fmt.Sprintf("back-to-back login %d", i))
	}
}

// S-05: password reset, password change, role change and deletion take effect
// at once.
func TestRevocation(t *testing.T) {
	h := newHarness(t)
	admin := h.admin()
	id := h.createUser(admin, "boss", "admin")
	path := fmt.Sprintf("/api/v1/admin/users/%d", id)

	first, second := h.signIn("boss", "boss-password"), h.signIn("boss", "boss-password")
	want(t, first.do("PUT", "/api/v1/auth/change-password",
		map[string]string{"old_password": "boss-password", "new_password": "boss-password-2"}), 200, "change password")
	if first.me() != 200 || second.me() != 401 || second.refresh().status != 401 {
		t.Fatal("changing a password must end the other sessions and keep this one")
	}

	want(t, admin.do("POST", path+"/reset-password", map[string]string{"password": "boss-password-3"}), 200, "reset")
	if first.me() != 401 || first.refresh().status != 401 {
		t.Fatal("a session survived a password reset")
	}

	demoted := h.signIn("boss", "boss-password-3")
	want(t, admin.do("PUT", path, map[string]string{"role": "user"}), 200, "demote")
	if demoted.me() != 401 || demoted.refresh().status != 401 {
		t.Fatal("a session survived demotion")
	}
	again := h.signIn("boss", "boss-password-3")
	want(t, again.do("GET", "/api/v1/admin/users", nil), 403, "demoted admin")

	want(t, admin.do("PUT", path, map[string]string{"role": "admin"}), 200, "promote")
	deleted := h.signIn("boss", "boss-password-3")
	h.db.SetMaxIdleConns(0) // every query now opens a new connection
	want(t, admin.do("DELETE", path, nil), 200, "delete")
	if deleted.me() != 401 || deleted.refresh().status != 401 {
		t.Fatal("a session survived deletion")
	}
	if n := h.num("SELECT COUNT(*) FROM sessions WHERE user_id = ?", id); n != 0 {
		t.Fatalf("sessions of a deleted user: %d", n)
	}
}

// S-06: the default admin is not recreated, and the last admin cannot be lost.
func TestDefaultAdmin(t *testing.T) {
	h := newHarness(t)
	admin := h.admin()
	want(t, admin.do("PUT", "/api/v1/auth/profile", map[string]string{"username": "renamed"}), 200, "rename")
	if err := h.auth.CreateDefaultAdmin(); err != nil {
		t.Fatal(err)
	}
	if h.num("SELECT COUNT(*) FROM users") != 1 {
		t.Fatal("the default admin came back")
	}
	id := h.num("SELECT id FROM users")
	want(t, admin.do("PUT", fmt.Sprintf("/api/v1/admin/users/%d", id), map[string]string{"role": "user"}), 400, "demote last admin")
	want(t, admin.do("DELETE", fmt.Sprintf("/api/v1/admin/users/%d", id), nil), 400, "delete last admin")

	// The password published by earlier versions is reported while an admin
	// still has it.
	hash, err := auth.HashPassword("admin123")
	if err != nil {
		t.Fatal(err)
	}
	h.exec("UPDATE users SET password_hash = ?", hash)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	if err := h.auth.WarnPublishedPassword(); err != nil {
		t.Fatal(err)
	}
	log.SetOutput(os.Stderr)
	if !strings.Contains(logged.String(), "published default password") {
		t.Errorf("no warning: %q", logged.String())
	}

	// A new admin needs a password chosen by the operator.
	h.exec("DELETE FROM users")
	for _, password := range []string{"", "admin123", "short"} {
		cfg := h.cfg.Auth
		cfg.DefaultPassword = password
		if err := auth.NewService(h.db, &cfg).CreateDefaultAdmin(); err == nil {
			t.Errorf("an admin was created with DEFAULT_PASSWORD %q", password)
		}
	}
	if h.num("SELECT COUNT(*) FROM users") != 0 {
		t.Error("a refused password still created an account")
	}
}

// S-11: password guessing is limited, and cannot be reset by faking an address.
func TestLoginThrottle(t *testing.T) {
	h := newHarness(t)
	c := h.anonymous()
	for i := range 5 {
		want(t, c.login("admin", "wrong-password"), 401, fmt.Sprintf("guess %d", i))
	}
	r := c.login("admin", adminPassword)
	want(t, r, 429, "sixth attempt")
	if r.header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	for _, header := range []string{"X-Forwarded-For", "X-Real-IP", "True-Client-IP"} {
		r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}, header, "203.0.113.9")
		want(t, r, 429, "faked "+header)
	}
}

// A form on another site cannot sign a visitor in: it cannot send JSON's
// content type.
func TestLoginNeedsJSON(t *testing.T) {
	h := newHarness(t)
	c := h.anonymous()
	body := map[string]string{"username": "admin", "password": adminPassword}
	for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"} {
		r := c.do("POST", "/api/v1/auth/login", body, "Content-Type", contentType)
		want(t, r, 415, "login with Content-Type "+contentType)
		if r.header.Get("Set-Cookie") != "" {
			t.Errorf("%q: a cookie was set", contentType)
		}
	}
	want(t, c.do("POST", "/api/v1/auth/login", body, "Content-Type", "application/json; charset=utf-8"), 200, "JSON login")
}

// A sign-in that is checking the old password while it is reset leaves no
// session behind.
func TestPasswordResetDuringLogin(t *testing.T) {
	h := newHarness(t)
	id := h.createUser(h.admin(), "victim", "user")

	stop := make(chan struct{})
	started := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case started <- struct{}{}:
				default:
				}
				_, err := h.auth.Login(auth.LoginRequest{Username: "victim", Password: "victim-password"}, "t", "192.0.2.1")
				select {
				case <-stop:
					return
				default:
				}
				if err != nil && !errors.Is(err, auth.ErrInvalidCredentials) {
					t.Errorf("login: %v", err)
					return
				}
			}
		}()
	}
	<-started
	if err := h.auth.ResetPassword(id, "a-new-password"); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()

	if n := h.num("SELECT COUNT(*) FROM sessions WHERE user_id = ?", id); n != 0 {
		t.Errorf("%d session(s) signed in with the old password survived the reset", n)
	}
}

// What a limit kept a scan from looking at is not taken for fixed.
func TestScanLimitKeepsFindings(t *testing.T) {
	line := func(i int) string { return fmt.Sprintf("v%d = '%s%04d'\n", i, awsKey[:16], 9000+i) }
	s := newScanHarness(t, map[string]string{"keys.py": line(500)})
	if status, message := s.scan(); status != "completed" || strings.Contains(message, "Incomplete") {
		t.Fatalf("scan %s: %q", status, message)
	}
	s.exec("UPDATE findings SET status = 'resolved'")
	original := s.num("SELECT id FROM findings")

	var padded strings.Builder
	for i := range 150 {
		padded.WriteString(line(i))
	}
	s.gitlab.set("keys.py", padded.String()+line(500))
	status, message := s.scan()
	if status != "completed" || !strings.Contains(message, "not every secret was reported in 1 file(s)") {
		t.Errorf("scan %s does not say it was cut short: %q", status, message)
	}
	if n := s.num("SELECT COUNT(*) FROM findings WHERE id = ? AND status = 'resolved'", original); n != 1 {
		t.Error("a finding pushed past the limit was deleted")
	}
}

// S-13: large request bodies are refused.
func TestBodyLimit(t *testing.T) {
	h := newHarness(t)
	r := h.anonymous().do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": strings.Repeat("x", 2<<20)})
	want(t, r, 413, "2 MB login")
}

// S-03, S-12, S-14: stored connections and providers.
func TestCredentialHandling(t *testing.T) {
	h := newHarness(t)
	admin := h.admin()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		io.WriteString(w, "INTERNAL-BODY")
	}))
	defer upstream.Close()

	test := func(target string) reply {
		return admin.do("POST", "/api/v1/gitlab-connections/test", map[string]string{"url": target, "token": "t"})
	}
	for _, bad := range []string{upstream.URL + "/secret?x=", upstream.URL + "#f", "file:///etc/passwd", "http://u:p@host"} {
		want(t, test(bad), 400, bad)
	}
	gitlab.SetAllowLoopback(false)
	for _, blocked := range []string{upstream.URL, "http://169.254.169.254", "http://[::1]:1"} {
		if r := test(blocked); !strings.Contains(r.raw, "not allowed") {
			t.Errorf("%s was not blocked: %s", blocked, r.raw)
		}
	}
	gitlab.SetAllowLoopback(true)
	defer gitlab.SetAllowLoopback(false)
	if r := test(upstream.URL); strings.Contains(r.raw, "INTERNAL-BODY") || !strings.Contains(r.raw, "403") {
		t.Errorf("upstream response: %s", r.raw)
	}

	for _, kind := range []struct {
		path, urlField, keyField, table, column string
	}{
		{"/api/v1/gitlab-connections", "url", "token", "gitlab_connections", "token"},
		{"/api/v1/llm-providers", "endpoint", "api_key", "llm_providers", "api_key"},
	} {
		body := func(target, key string, verify bool) map[string]any {
			return map[string]any{"name": "n", kind.urlField: target, kind.keyField: key, "verify_tls": verify}
		}
		r := admin.do("POST", kind.path, body("https://one.example", "plain-credential", true))
		want(t, r, 201, "create "+kind.table)
		var created struct{ ID int64 }
		r.into(t, &created)
		item := fmt.Sprintf("%s/%d", kind.path, created.ID)

		stored := h.str("SELECT " + kind.column + " FROM " + kind.table)
		if !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, "plain-credential") {
			t.Errorf("%s stored as %q", kind.column, stored)
		}
		if r := admin.do("GET", item, nil); strings.Contains(r.raw, "plain-credential") || strings.Contains(r.raw, "enc:v1:") {
			t.Errorf("credential in response: %s", r.raw)
		}
		want(t, admin.do("PUT", item, body("https://attacker.example", "", true)), 400, "new URL, no credential")
		want(t, admin.do("PUT", item, body("https://one.example", "", false)), 400, "TLS off, no credential")
		want(t, admin.do("PUT", item, body("https://one.example", "", true)), 200, "unchanged URL")
		want(t, admin.do("PUT", item, body("https://two.example", "new-credential", true)), 200, "new URL with credential")
		want(t, admin.do("PUT", item, body("https://two.example/?x=", "k", true)), 400, "query in URL")
	}

	// Values saved before encryption existed are encrypted at startup.
	h.exec("UPDATE gitlab_connections SET token = 'legacy-token'")
	if err := h.db.EncryptStoredSecrets(); err != nil {
		t.Fatal(err)
	}
	stored := h.str("SELECT token FROM gitlab_connections")
	if plain, err := h.db.OpenSecret(stored); err != nil || plain != "legacy-token" || stored == plain {
		t.Fatalf("legacy token: %q -> %q, %v", stored, plain, err)
	}
	h.db.Secrets, _ = database.NewSecretBox(strings.Repeat("z", 40))
	if err := h.db.EncryptStoredSecrets(); err == nil {
		t.Fatal("a different SECRETS_KEY was accepted")
	}
}

// fakeGitLab serves one group with one project whose files can be changed.
type fakeGitLab struct {
	mu       sync.Mutex
	files    map[string]string
	brokenOn string // path prefix answered with 500
	empty    bool   // the project says its repository has no content
}

func (f *fakeGitLab) set(path, content string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if content == "" {
		delete(f.files, path)
		return
	}
	f.files[path] = content
}

func (f *fakeGitLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.EscapedPath()
	q := r.URL.Query()
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	onePage := func(v any) {
		if q.Get("page") == "1" {
			send(v)
		} else {
			send([]any{})
		}
	}
	if f.brokenOn != "" && strings.HasPrefix(path, f.brokenOn) {
		w.WriteHeader(500)
		return
	}

	const repo = "/api/v4/projects/101/repository/"
	switch {
	case path == "/api/v4/user":
		send(map[string]int{"id": 1})
	case path == "/api/v4/groups":
		onePage([]map[string]any{{"id": 7, "name": "g", "full_path": "g", "web_url": "https://gitlab.test/g"}})
	case path == "/api/v4/groups/7/projects":
		onePage([]map[string]any{{"id": 101, "name": "app", "path_with_namespace": "g/app", "web_url": "https://gitlab.test/g/app", "default_branch": "main"}})
	case path == "/api/v4/projects/101":
		send(map[string]any{"id": 101, "empty_repo": f.empty})
	case strings.HasPrefix(path, repo+"commits/"):
		send(map[string]string{"id": strings.Repeat("a1", 20)})
	case path == repo+"branches":
		onePage([]map[string]any{{"name": "main", "default": true}})
	case path == repo+"tree":
		var names []string
		for name := range f.files {
			if q.Get("recursive") == "true" || !strings.Contains(name, "/") {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		// Two entries a page, to exercise keyset pagination.
		start, _ := strconv.Atoi(q.Get("page_token"))
		end := min(start+2, len(names))
		if end < len(names) {
			w.Header().Set("Link", fmt.Sprintf(`<https://elsewhere.invalid%s?page_token=%d&pagination=keyset>; rel="next"`, path, end))
		}
		entries := []map[string]string{}
		for _, name := range names[min(start, end):end] {
			entries = append(entries, map[string]string{"type": "blob", "path": name, "name": name[strings.LastIndex(name, "/")+1:]})
		}
		send(entries)
	case strings.HasPrefix(path, repo+"files/") && strings.HasSuffix(path, "/raw"):
		name, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, repo+"files/"), "/raw"))
		content, ok := f.files[name]
		if !ok {
			w.WriteHeader(404)
			return
		}
		io.WriteString(w, content)
	default:
		w.WriteHeader(404)
	}
}

const (
	awsKey      = "AKIA" + "QWERTYUIOPASDFGH"
	envPassword = "Zq9!kLm2#pQr"
	repoToken   = "ghp_" + "a1b2c3d4e5f6g7h8i9j0a1b2c3d4e5f6g7h8"
)

func testRepository() map[string]string {
	return map[string]string{
		"crash.py":                   "import ,\nimport os\nfrom\nimport\n",
		"src/config/deep/keys.py":    "KEY = '" + awsKey + "'  # example of a sample\n",
		"certs/server.pem":           "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n",
		"app/.env.local":             "DB_PASSWORD=" + envPassword + "\nTOKEN_TTL=86400000\nAPI_KEY=${API_KEY}\n",
		"go.mod":                     "module m\n\nrequire golang.org/x/text v0.3.0\nrequire gopkg.in/yaml.v2 v2.4.0\n",
		"web/package.json":           `{"dependencies":{"lodash":"^4.17.20","private-lib":"git+https://bot:` + repoToken + `@github.com/o/r.git"}}`,
		"docs/placeholders/conf.yml": `password: "your-password-here"` + "\n",
		"huge.js":                    strings.Repeat("x", gitlab.MaxFileSize+1),
	}
}

type scanHarness struct {
	*harness
	gitlab    *fakeGitLab
	admin     *client
	projectID int
}

func newScanHarness(t *testing.T, files map[string]string) *scanHarness {
	t.Helper()
	gitlab.SetAllowLoopback(true)
	t.Cleanup(func() { gitlab.SetAllowLoopback(false) })
	fake := &fakeGitLab{files: files}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	h := newHarness(t)
	admin := h.admin()
	want(t, admin.do("POST", "/api/v1/gitlab-connections",
		map[string]any{"name": "fake", "url": server.URL, "token": "gl-token", "max_retries": 1}), 201, "create connection")
	want(t, admin.do("POST", "/api/v1/projects/sync", nil), 200, "sync")

	worker := scanner.NewWorker(h.db, scanner.New(h.db, nil, time.Minute))
	worker.Start(20 * time.Millisecond)
	t.Cleanup(worker.Stop)

	return &scanHarness{harness: h, gitlab: fake, admin: admin, projectID: h.num("SELECT id FROM gitlab_projects")}
}

// scan runs a scan through the API and returns the job's status and message.
func (s *scanHarness) scan() (string, string) {
	s.t.Helper()
	r := s.admin.do("POST", fmt.Sprintf("/api/v1/projects/%d/scan", s.projectID), nil)
	want(s.t, r, 201, "trigger scan")
	var d struct {
		IDs []int64 `json:"scan_job_ids"`
	}
	r.into(s.t, &d)
	if len(d.IDs) != 1 {
		s.t.Fatalf("jobs: %s", r.raw)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		status := s.str("SELECT status FROM scan_jobs WHERE id = ?", d.IDs[0])
		if status != "pending" && status != "scanning" {
			return status, s.str("SELECT COALESCE(error_message, '') FROM scan_jobs WHERE id = ?", d.IDs[0])
		}
	}
	s.t.Fatal("scan did not finish")
	return "", ""
}

func (s *scanHarness) findingCount(path, titleLike string) int {
	s.t.Helper()
	return s.num("SELECT COUNT(*) FROM findings WHERE file_path = ? AND title LIKE ?", path, titleLike)
}

// S-02, S-07 and S-15: what a scan finds, stores and survives.
func TestScan(t *testing.T) {
	s := newScanHarness(t, testRepository())

	status, message := s.scan()
	if status != "completed" {
		t.Fatalf("scan %s: %s", status, message)
	}
	if !strings.Contains(message, "1 file(s) over 5 MB") {
		t.Errorf("an unchecked file is not reported: %q", message)
	}
	// crash.py holds the line that used to stop the server.
	if strings.Contains(message, "could not be read") {
		t.Errorf("a file failed to parse: %q", message)
	}

	for _, c := range []struct {
		path, title string
		want        int
	}{
		{"src/config/deep/keys.py", "Hardcoded AWS Access Key", 1},
		{"certs/server.pem", "Hardcoded Private SSH Key", 1},
		{"app/.env.local", "Hardcoded Unquoted Secret", 1},
		{"docs/placeholders/conf.yml", "%", 0},
		{"go.mod", "CVE-2022-32149%", 1},
		{"go.mod", "CVE-2021-38561%", 1},
		{"go.mod", "CVE-2022-3064%", 0},
		{"web/package.json", "CVE-2021-23337%", 1},
		{"web/package.json", "CVE-2020-8203%", 0},
	} {
		if got := s.findingCount(c.path, c.title); got != c.want {
			t.Errorf("%s %s: %d findings, want %d", c.path, c.title, got, c.want)
		}
	}

	// No part of a secret is stored or served.
	everything := s.admin.do("GET", "/api/v1/findings?per_page=100", nil).raw +
		s.admin.do("GET", "/api/v1/dependencies?per_page=100", nil).raw
	for _, secret := range []string{awsKey, awsKey[4:], envPassword, repoToken, repoToken[4:]} {
		if strings.Contains(everything, secret) {
			t.Errorf("a secret is in the API output: %s", secret)
		}
	}
	if !strings.Contains(everything, "AKIA…[redacted]") || !strings.Contains(everything, "[redacted]@github.com") {
		t.Errorf("masks are missing: %s", everything)
	}

	// Scanning again updates the rows instead of adding more.
	findings := s.num("SELECT COUNT(*) FROM findings")
	dependencies := s.num("SELECT COUNT(*) FROM dependency_records")
	if dependencies == 0 {
		t.Fatal("no dependencies")
	}
	s.exec("UPDATE findings SET status = 'false_positive' WHERE file_path = 'certs/server.pem'")
	s.gitlab.set("certs/server.pem", "# moved down\n-----BEGIN PRIVATE KEY-----\n")
	if status, message := s.scan(); status != "completed" {
		t.Fatalf("rescan %s: %s", status, message)
	}
	if got := s.num("SELECT COUNT(*) FROM findings"); got != findings {
		t.Errorf("findings went from %d to %d", findings, got)
	}
	if got := s.num("SELECT COUNT(*) FROM dependency_records"); got != dependencies {
		t.Errorf("dependencies went from %d to %d", dependencies, got)
	}
	if got := s.str("SELECT status FROM findings WHERE file_path = 'certs/server.pem'"); got != "false_positive" {
		t.Errorf("status after rescan: %s", got)
	}

	// Fixed and deleted files lose their findings.
	s.gitlab.set("src/config/deep/keys.py", "KEY = os.environ['KEY']\n")
	s.gitlab.set("app/.env.local", "")
	s.scan()
	if n := s.findingCount("src/config/deep/keys.py", "%") + s.findingCount("app/.env.local", "%"); n != 0 {
		t.Errorf("%d findings remain for fixed files", n)
	}

	// A failed scan says so and keeps the earlier findings.
	before := s.num("SELECT COUNT(*) FROM findings")
	s.gitlab.mu.Lock()
	s.gitlab.brokenOn = "/api/v4/projects/101/repository/tree"
	s.gitlab.mu.Unlock()
	if status, _ := s.scan(); status != "failed" {
		t.Errorf("scan with a broken GitLab: %s", status)
	}
	if got := s.str("SELECT scan_status FROM repositories"); got != "failed" {
		t.Errorf("project status: %s", got)
	}
	if got := s.num("SELECT COUNT(*) FROM findings"); got != before {
		t.Errorf("a failed scan changed findings: %d -> %d", before, got)
	}
}

// S-09: a user sees only assigned projects.
func TestProjectAccess(t *testing.T) {
	s := newScanHarness(t, testRepository())
	s.scan()
	userID := s.createUser(s.admin, "user1", "user")
	user := s.signIn("user1", "user1-password")
	project := fmt.Sprintf("/api/v1/projects/%d", s.projectID)
	jobID := s.num("SELECT MAX(id) FROM scan_jobs")

	total := func(path string) int {
		r := user.do("GET", path, nil)
		want(t, r, 200, path)
		if strings.HasPrefix(path, "/api/v1/projects") && !strings.Contains(path, "/projects/") {
			var list []any
			r.into(t, &list)
			return len(list)
		}
		var page struct{ Total int }
		r.into(t, &page)
		return page.Total
	}
	lists := []string{"/api/v1/projects", "/api/v1/findings", "/api/v1/dependencies", "/api/v1/scan-jobs",
		fmt.Sprintf("/api/v1/findings?project_id=%d", s.projectID)}
	single := []string{project, project + "/findings", project + "/dependencies", project + "/branches",
		fmt.Sprintf("/api/v1/scan-jobs/%d", jobID)}
	stats := func() (projects, findings int) {
		var d struct {
			Projects int `json:"total_projects"`
			Findings int `json:"total_findings"`
		}
		user.do("GET", "/api/v1/stats", nil).into(t, &d)
		return d.Projects, d.Findings
	}

	for _, path := range lists {
		if n := total(path); n != 0 {
			t.Errorf("unassigned user, %s: %d items", path, n)
		}
	}
	for _, path := range single {
		want(t, user.do("GET", path, nil), 404, "unassigned "+path)
	}
	if p, f := stats(); p != 0 || f != 0 {
		t.Errorf("unassigned user stats: %d projects, %d findings", p, f)
	}

	assign := fmt.Sprintf("/api/v1/admin/users/%d/projects", userID)
	want(t, s.admin.do("PUT", assign, map[string]any{"project_ids": []int{s.projectID, 424242}}), 200, "assign")
	if r := s.admin.do("GET", assign, nil); !strings.Contains(r.raw, fmt.Sprintf(`"project_ids":[%d]`, s.projectID)) {
		t.Errorf("assignments: %s", r.raw)
	}
	for _, path := range lists {
		if n := total(path); n == 0 {
			t.Errorf("assigned user, %s: nothing", path)
		}
	}
	for _, path := range single {
		want(t, user.do("GET", path, nil), 200, "assigned "+path)
	}
	if p, f := stats(); p != 1 || f == 0 {
		t.Errorf("assigned user stats: %d projects, %d findings", p, f)
	}

	open := newHarness(t, func(c *config.Config) { c.Security.ProjectAccess = config.ProjectAccessAll })
	open.exec("INSERT INTO gitlab_groups (gitlab_id, name, full_path, web_url) VALUES (1, 'g', 'g', 'u')")
	open.exec("INSERT INTO gitlab_projects (gitlab_id, group_id, name, path_with_namespace, web_url) SELECT 1, id, 'p', 'g/p', 'u' FROM gitlab_groups")
	open.createUser(open.admin(), "user1", "user")
	if r := open.signIn("user1", "user1-password").do("GET", "/api/v1/projects", nil); !strings.Contains(r.raw, "g/p") {
		t.Errorf("PROJECT_ACCESS=all: %s", r.raw)
	}
}

// The LLM request carries the decrypted key and does not echo error bodies.
func TestLLMSummary(t *testing.T) {
	var authorization string
	status := 200
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		w.WriteHeader(status)
		if status == 200 {
			io.WriteString(w, `{"choices":[{"message":{"content":"looks fine"}}]}`)
		} else {
			io.WriteString(w, "INTERNAL-BODY")
		}
	}))
	defer llm.Close()

	s := newScanHarness(t, testRepository())
	want(t, s.admin.do("POST", "/api/v1/llm-providers",
		map[string]any{"name": "l", "endpoint": llm.URL, "api_key": "llm-key", "enabled": true}), 201, "create")
	path := fmt.Sprintf("/api/v1/projects/%d/llm-summary", s.projectID)

	r := s.admin.do("POST", path, nil)
	want(t, r, 200, "summary")
	if authorization != "Bearer llm-key" || !strings.Contains(r.raw, "looks fine") {
		t.Errorf("authorization %q, body %s", authorization, r.raw)
	}
	status = 500
	r = s.admin.do("POST", path, nil)
	want(t, r, 424, "failing provider")
	if strings.Contains(r.raw, "INTERNAL-BODY") {
		t.Errorf("upstream body echoed: %s", r.raw)
	}
}

// S-02 and S-07: restarts work, and secrets stored by earlier versions are
// removed.
func TestMigrations(t *testing.T) {
	h := newHarness(t)
	if err := h.db.RunMigrations(); err != nil {
		t.Fatalf("second start: %v", err)
	}

	h.exec("INSERT INTO gitlab_groups (gitlab_id, name, full_path, web_url) VALUES (1, 'g', 'g', 'u')")
	h.exec("INSERT INTO gitlab_projects (gitlab_id, group_id, name, path_with_namespace, web_url) SELECT 1, id, 'p', 'g/p', 'u' FROM gitlab_groups")
	h.exec(`INSERT INTO findings (project_id, type, severity, title, description)
		SELECT id, 'hardcoded_secret', 'high', 't', ? FROM gitlab_projects`,
		"Found potential Password in a.py at line 3: 'password = 'hunter2hunter2''")

	// A database from before migrations were recorded.
	h.exec("DROP TABLE schema_migrations")
	if err := h.db.RunMigrations(); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	got := h.str("SELECT description FROM findings")
	if strings.Contains(got, "hunter2") || got != "Found potential Password in a.py at line 3 (value redacted)" {
		t.Errorf("stored secret after upgrade: %q", got)
	}
}
