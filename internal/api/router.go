package api

import (
"net/http"

"github.com/go-chi/chi/v5"
chimw "github.com/go-chi/chi/v5/middleware"
"github.com/go-chi/cors"

"github.com/rz4tix/secman/internal/api/handlers"
"github.com/rz4tix/secman/internal/api/middleware"
"github.com/rz4tix/secman/internal/auth"
"github.com/rz4tix/secman/internal/database"
"github.com/rz4tix/secman/internal/scanner"
)

// NewRouter creates and configures the Chi router with all routes and middleware.
func NewRouter(db *database.DB, authService *auth.Service, jwtManager *auth.JWTManager,
scanWorker *scanner.Worker, frontendURL string) http.Handler {
r := chi.NewRouter()

// Global middleware
r.Use(chimw.RequestID)
r.Use(chimw.RealIP)
r.Use(middleware.LoggerMiddleware)
r.Use(chimw.Recoverer)
r.Use(chimw.Compress(5))

// CORS configuration
r.Use(cors.Handler(cors.Options{
AllowedOrigins:   []string{frontendURL, "http://localhost:3000", "http://localhost:5173"},
AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"},
ExposedHeaders:   []string{"Link"},
AllowCredentials: true,
MaxAge:           300,
}))

// Initialize handlers
healthHandler := handlers.NewHealthHandler()
statsHandler := handlers.NewStatsHandler(db)
authHandler := handlers.NewAuthHandler(authService)
gitlabConnHandler := handlers.NewGitLabConnectionHandler(db)
llmProviderHandler := handlers.NewLLMProviderHandler(db)
scanHandler := handlers.NewScanHandler(db)
    userHandler := handlers.NewUserHandler(authService)

	extSourceHandler := handlers.NewExternalSourceHandler(db)

// Public routes (no auth required)
r.Group(func(r chi.Router) {
r.Get("/api/v1/health", healthHandler.ServeHTTP)
})

// Auth routes (no auth required)
r.Group(func(r chi.Router) {
r.Post("/api/v1/auth/register", authHandler.Register)
r.Post("/api/v1/auth/login", authHandler.Login)
r.Post("/api/v1/auth/refresh", authHandler.Refresh)
})

// Protected routes (auth required)
r.Group(func(r chi.Router) {
r.Use(middleware.AuthMiddleware(jwtManager))

r.Post("/api/v1/auth/logout", authHandler.Logout)
r.Get("/api/v1/auth/me", authHandler.Me)
r.Put("/api/v1/auth/profile", authHandler.UpdateProfile)
r.Put("/api/v1/auth/change-password", authHandler.ChangePassword)

r.Get("/api/v1/stats", statsHandler.ServeHTTP)

// GitLab connections (read-only for all authenticated users)
r.Get("/api/v1/gitlab-connections", gitlabConnHandler.List)
r.Get("/api/v1/gitlab-connections/{id}", gitlabConnHandler.Get)
r.Post("/api/v1/gitlab-connections/test", gitlabConnHandler.Test)

// LLM providers (read-only for all authenticated users)
r.Get("/api/v1/llm-providers", llmProviderHandler.List)
r.Get("/api/v1/llm-providers/{id}", llmProviderHandler.Get)

// Projects & scanning
r.Get("/api/v1/projects", scanHandler.ListProjects)
r.Get("/api/v1/projects/{id}", scanHandler.GetProject)
r.Get("/api/v1/projects/{id}/branches", scanHandler.ListProjectBranches)
r.Get("/api/v1/projects/{id}/findings", scanHandler.ListProjectFindings)
r.Post("/api/v1/projects/sync", scanHandler.SyncProjects)
r.Post("/api/v1/projects/scan-all", scanHandler.ScanAll)
r.Post("/api/v1/projects/{id}/scan", scanHandler.TriggerScan)

r.Get("/api/v1/scan-jobs", scanHandler.ListScanJobs)
r.Get("/api/v1/scan-jobs/{id}", scanHandler.GetScanJob)
r.Post("/api/v1/scan-jobs/{id}/cancel", scanHandler.CancelScanJob)
r.Post("/api/v1/scan-jobs/cancel-all", scanHandler.CancelAllScanJobs)

// Findings
r.Get("/api/v1/findings", scanHandler.ListFindings)

		// Dependencies (supply chain security)
		r.Get("/api/v1/dependencies", scanHandler.ListDependencies)
		r.Get("/api/v1/projects/{id}/dependencies", scanHandler.ListProjectDependencies)

		// LLM-powered summary
		r.Post("/api/v1/projects/{id}/llm-summary", llmProviderHandler.GenerateSummary)
})

		// External source findings
		r.Get("/api/v1/external-source/findings", extSourceHandler.ListFindings)
		r.Get("/api/v1/external-source/projects/{id}/findings", extSourceHandler.ListProjectFindings)
		r.Get("/api/v1/external-source/allowlist", extSourceHandler.ListAllowlist)
		r.Post("/api/v1/external-source/allowlist", extSourceHandler.CreateAllowlist)
		r.Delete("/api/v1/external-source/allowlist/{id}", extSourceHandler.DeleteAllowlist)
		r.Get("/api/v1/external-source/export", extSourceHandler.ExportCSV)
		r.Post("/api/v1/external-source/projects/{id}/scan", extSourceHandler.TriggerExternalSourceScan)


// Admin-only routes
r.Group(func(r chi.Router) {
r.Use(middleware.AuthMiddleware(jwtManager))
r.Use(middleware.AdminMiddleware)

// User management
r.Get("/api/v1/admin/users", userHandler.List)
r.Get("/api/v1/admin/users/{id}", userHandler.Get)
r.Post("/api/v1/admin/users", userHandler.Create)
r.Put("/api/v1/admin/users/{id}", userHandler.Update)
r.Delete("/api/v1/admin/users/{id}", userHandler.Delete)
r.Post("/api/v1/admin/users/{id}/reset-password", userHandler.ResetPassword)

// GitLab connections management (admin-only mutations)
r.Post("/api/v1/gitlab-connections", gitlabConnHandler.Create)
r.Put("/api/v1/gitlab-connections/{id}", gitlabConnHandler.Update)
r.Delete("/api/v1/gitlab-connections/{id}", gitlabConnHandler.Delete)

// LLM providers management (admin-only mutations)
r.Post("/api/v1/llm-providers", llmProviderHandler.Create)
r.Put("/api/v1/llm-providers/{id}", llmProviderHandler.Update)
r.Delete("/api/v1/llm-providers/{id}", llmProviderHandler.Delete)
})

return r
}
