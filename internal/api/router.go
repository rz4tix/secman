package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"

	"github.com/rz4tix/secman/internal/api/handlers"
	"github.com/rz4tix/secman/internal/api/middleware"
	"github.com/rz4tix/secman/internal/auth"
	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
)

// The largest request the API accepts.
const maxRequestBody = 1 << 20

// NewRouter creates and configures the Chi router with all routes and middleware.
func NewRouter(db *database.DB, authService *auth.Service, cfg *config.Config) http.Handler {
	r := chi.NewRouter()

	// Global middleware
	r.Use(chimw.RequestID)
	r.Use(middleware.RealIP(cfg.Security.TrustedProxies))
	r.Use(middleware.LoggerMiddleware)
	r.Use(chimw.Recoverer)
	r.Use(middleware.LimitBody(maxRequestBody))
	r.Use(chimw.Compress(5))

	// CORS: only the configured frontend. With no origin listed the library
	// would allow every origin, so it is left out entirely.
	if cfg.API.FrontendURL != "" {
		r.Use(cors.Handler(cors.Options{
			AllowedOrigins:   []string{cfg.API.FrontendURL},
			AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
			AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-Requested-With"},
			ExposedHeaders:   []string{"Link", "Retry-After"},
			AllowCredentials: true,
			MaxAge:           300,
		}))
	}

	// Initialize handlers
	access := handlers.NewProjectAccess(db, cfg.Security.ProjectAccess)
	healthHandler := handlers.NewHealthHandler()
	statsHandler := handlers.NewStatsHandler(db, access)
	authHandler := handlers.NewAuthHandler(authService, cfg.Security.CookieSecure, cfg.Auth.RefreshTokenTTL)
	gitlabConnHandler := handlers.NewGitLabConnectionHandler(db)
	llmProviderHandler := handlers.NewLLMProviderHandler(db)
	scanHandler := handlers.NewScanHandler(db, access)
	userHandler := handlers.NewUserHandler(authService)
	externalHandler := handlers.NewExternalSourceHandler(db, access)
	policyHandler := handlers.NewPolicyHandler(db)

	// Public routes (no access token required). Refresh and logout are
	// authenticated by the refresh cookie.
	r.Group(func(r chi.Router) {
		r.Get("/api/v1/health", healthHandler.ServeHTTP)
		r.Post("/api/v1/auth/login", authHandler.Login)
		r.Post("/api/v1/auth/refresh", authHandler.Refresh)
		r.Post("/api/v1/auth/logout", authHandler.Logout)
	})

	// Routes for any signed-in user. Project data is limited to what the caller
	// may see.
	r.Group(func(r chi.Router) {
		r.Use(middleware.AuthMiddleware(authService))

		r.Get("/api/v1/auth/me", authHandler.Me)
		r.Put("/api/v1/auth/profile", authHandler.UpdateProfile)
		r.Put("/api/v1/auth/change-password", authHandler.ChangePassword)

		r.Get("/api/v1/stats", statsHandler.ServeHTTP)

		r.Get("/api/v1/projects", scanHandler.ListProjects)
		r.Get("/api/v1/projects/{id}", scanHandler.GetProject)
		r.Get("/api/v1/projects/{id}/branches", scanHandler.ListProjectBranches)
		r.Get("/api/v1/projects/{id}/findings", scanHandler.ListProjectFindings)
		r.Get("/api/v1/projects/{id}/dependencies", scanHandler.ListProjectDependencies)

		r.Get("/api/v1/scan-jobs", scanHandler.ListScanJobs)
		r.Get("/api/v1/scan-jobs/{id}", scanHandler.GetScanJob)

		r.Get("/api/v1/findings", scanHandler.ListFindings)
		r.Get("/api/v1/dependencies", scanHandler.ListDependencies)
		r.Get("/api/v1/dependencies/export", scanHandler.ExportDependencies)

		r.Get("/api/v1/external-source/findings", externalHandler.ListFindings)
		r.Get("/api/v1/external-source/projects/{id}/findings", externalHandler.ListProjectFindings)
		r.Get("/api/v1/external-source/allowlist", externalHandler.ListAllowlist)
		r.Get("/api/v1/external-source/export", externalHandler.ExportCSV)
	})

	// Admin-only routes
	r.Group(func(r chi.Router) {
		r.Use(middleware.AuthMiddleware(authService))
		r.Use(middleware.AdminMiddleware)

		// User management
		r.Get("/api/v1/admin/users", userHandler.List)
		r.Get("/api/v1/admin/users/{id}", userHandler.Get)
		r.Post("/api/v1/admin/users", userHandler.Create)
		r.Put("/api/v1/admin/users/{id}", userHandler.Update)
		r.Delete("/api/v1/admin/users/{id}", userHandler.Delete)
		r.Post("/api/v1/admin/users/{id}/reset-password", userHandler.ResetPassword)
		r.Get("/api/v1/admin/users/{id}/projects", access.UserProjects)
		r.Put("/api/v1/admin/users/{id}/projects", access.SetUserProjects)

		// GitLab connections
		r.Get("/api/v1/gitlab-connections", gitlabConnHandler.List)
		r.Get("/api/v1/gitlab-connections/{id}", gitlabConnHandler.Get)
		r.Post("/api/v1/gitlab-connections", gitlabConnHandler.Create)
		r.Put("/api/v1/gitlab-connections/{id}", gitlabConnHandler.Update)
		r.Delete("/api/v1/gitlab-connections/{id}", gitlabConnHandler.Delete)
		r.Post("/api/v1/gitlab-connections/test", gitlabConnHandler.Test)

		// LLM providers
		r.Get("/api/v1/llm-providers", llmProviderHandler.List)
		r.Get("/api/v1/llm-providers/{id}", llmProviderHandler.Get)
		r.Post("/api/v1/llm-providers", llmProviderHandler.Create)
		r.Put("/api/v1/llm-providers/{id}", llmProviderHandler.Update)
		r.Delete("/api/v1/llm-providers/{id}", llmProviderHandler.Delete)

		// Actions that reach GitLab or an LLM, or change scan state
		r.Post("/api/v1/projects/sync", scanHandler.SyncProjects)
		r.Post("/api/v1/projects/scan-all", scanHandler.ScanAll)
		r.Post("/api/v1/projects/{id}/scan", scanHandler.TriggerScan)
		r.Post("/api/v1/projects/{id}/cancel", scanHandler.CancelProjectScans)
		r.Post("/api/v1/projects/{id}/llm-summary", llmProviderHandler.GenerateSummary)
		r.Post("/api/v1/scan-jobs/{id}/cancel", scanHandler.CancelScanJob)
		r.Post("/api/v1/scan-jobs/cancel-all", scanHandler.CancelAllScanJobs)

		// The allow and deny policy for dependencies
		r.Get("/api/v1/policy", policyHandler.Get)
		r.Post("/api/v1/policy/rules", policyHandler.CreateRule)
		r.Put("/api/v1/policy/rules/{id}", policyHandler.UpdateRule)
		r.Delete("/api/v1/policy/rules/{id}", policyHandler.DeleteRule)
		r.Post("/api/v1/policy/internal-packages", policyHandler.CreatePattern)
		r.Delete("/api/v1/policy/internal-packages/{id}", policyHandler.DeletePattern)
		r.Put("/api/v1/policy/mode", policyHandler.SetMode)
		r.Get("/api/v1/policy/audit", policyHandler.Audit)

		// What external source scans look for, and running one
		r.Post("/api/v1/external-source/allowlist", externalHandler.CreateAllowlist)
		r.Delete("/api/v1/external-source/allowlist/{id}", externalHandler.DeleteAllowlist)
		r.Post("/api/v1/external-source/projects/{id}/scan", externalHandler.TriggerExternalSourceScan)
	})

	return r
}
