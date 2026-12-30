package main

import (
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rz4tix/secman/internal/api"
	"github.com/rz4tix/secman/internal/auth"
	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/gitlab"
	"github.com/rz4tix/secman/internal/scanner"
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	log.Println("=== SecMan Security Scanner ===")

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	log.Printf("Configuration loaded (DB: %s, API: %s)", cfg.DB.Type, cfg.ListenAddr())

	// Ensure storage directories exist
	for _, dir := range []string{cfg.Storage.TempDir, cfg.Storage.ArchiveDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Fatalf("Failed to create directory %s: %v", dir, err)
		}
	}

	// Connect to database
	db, err := database.New(&cfg.DB)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()
	log.Printf("Database connected (%s)", cfg.DB.Type)

	// Run migrations
	if err := db.RunMigrations(); err != nil {
		log.Fatalf("Failed to run migrations: %v", err)
	}

	// Initialize auth service
	authService := auth.NewService(db, &cfg.Auth)

	// Create default admin user
	if err := authService.CreateDefaultAdmin(); err != nil {
		log.Printf("Warning: Failed to create default admin: %v", err)
	} else {
		log.Printf("Default admin user '%s' ready", cfg.Auth.DefaultUser)
	}

	// Create JWT manager for middleware
	jwtManager := auth.NewJWTManager(
		cfg.Auth.JWTSecret,
		cfg.Auth.AccessTokenTTL,
		cfg.Auth.RefreshTokenTTL,
	)

	// Initialize GitLab client from database (configured via Settings → GitLab Connections UI)
	gitlabClient, err := gitlab.NewClientFromDB(db)
	if err != nil {
		log.Printf("No GitLab connection configured — add one via Settings → GitLab Connections")
		gitlabClient = nil
	} else {
		log.Printf("GitLab client configured from database connection")
	}

	// Test GitLab connection (non-fatal) if we have a client
	if gitlabClient != nil {
		if err := gitlabClient.TestConnection(); err != nil {
			log.Printf("Warning: GitLab connection test failed: %v", err)
			log.Printf("Will retry when syncing projects")
		} else {
			log.Printf("GitLab connection successful")
		}
	}

	// Initialize scanner
	scanTimeout := cfg.Scan.Timeout
	if scanTimeout <= 0 {
		scanTimeout = 5 * time.Minute
	}
	scanEngine := scanner.New(db, gitlabClient, scanTimeout)
	log.Printf("Scanner initialized (timeout: %v)", scanTimeout)

	// Initialize external source scanner
	extSourceScanner := scanner.NewExternalSourceScanner(db, gitlabClient)
	scanner.SeedDefaultAllowlist(db) // Seed default allowlist entries
	log.Printf("External source scanner initialized")

	// Initialize and start background scan worker
	scanWorker := scanner.NewWorker(db, scanEngine)
	scanWorker.SetExternalSourceScanner(extSourceScanner) // Set external source scanner on worker
	scanWorker.Start(15 * time.Second) // Poll for pending jobs every 15 seconds
	log.Println("Scan worker started (poll interval: 15s)")

	// Create HTTP router
	frontendURL := os.Getenv("FRONTEND_URL")
	if frontendURL == "" {
		frontendURL = "http://localhost:3000"
	}
	router := api.NewRouter(db, authService, jwtManager, scanWorker, frontendURL)

	// Create HTTP server
	server := &http.Server{
		Addr:    cfg.ListenAddr(),
		Handler: router,
	}

	// Graceful shutdown
	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		sig := <-sigChan
		log.Printf("Received signal %v, shutting down...", sig)
		scanWorker.Stop()
		server.Close()
	}()

	log.Printf("API server starting on %s", cfg.ListenAddr())
	log.Printf("Dashboard URL: http://localhost:3000")
	log.Printf("Default credentials: %s / %s", cfg.Auth.DefaultUser, cfg.Auth.DefaultPassword)

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}

	log.Println("Server stopped")
}
