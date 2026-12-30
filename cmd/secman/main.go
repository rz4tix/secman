// Command secman runs the SecMan API server and scan worker.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rz4tix/secman/internal/api"
	"github.com/rz4tix/secman/internal/auth"
	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/deps"
	"github.com/rz4tix/secman/internal/gitlab"
	"github.com/rz4tix/secman/internal/scanner"
)

const scanPollInterval = 5 * time.Second

func main() {
	if err := run(); err != nil {
		log.Fatalf("secman: %v", err)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	if cfg.DB.Type == "sqlite" {
		file, _, _ := strings.Cut(strings.TrimPrefix(cfg.DB.DSN, "file:"), "?")
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return fmt.Errorf("create database directory: %w", err)
		}
	}
	db, err := database.New(&cfg.DB)
	if err != nil {
		return err
	}
	defer db.Close()

	if db.Secrets, err = database.NewSecretBox(cfg.Security.SecretsKey); err != nil {
		return err
	}
	if err := db.RunMigrations(); err != nil {
		return err
	}
	if err := db.EncryptStoredSecrets(); err != nil {
		return fmt.Errorf("encrypt stored credentials: %w", err)
	}

	authService := auth.NewService(db, &cfg.Auth)
	if err := authService.CreateDefaultAdmin(); err != nil {
		return err
	}
	if err := authService.WarnPublishedPassword(); err != nil {
		return err
	}

	gitlab.SetAllowLoopback(cfg.Security.AllowLoopbackGitLab)

	repoScanner := scanner.New(db, nil, cfg.Scan.Timeout)
	repoScanner.SetMaxRepoSize(cfg.Scan.MaxRepoSize)
	if cfg.Scan.ExternalLookups {
		log.Print("Names and versions of public dependencies are sent to api.deps.dev and api.osv.dev; " +
			"set EXTERNAL_LOOKUPS=false to send nothing")
		repoScanner.SetLookups(deps.NewClient())
		if cfg.Scan.OSVEnabled {
			repoScanner.EnableOSV()
		}
	} else if cfg.Scan.OSVEnabled {
		log.Print("OSV_ENABLED has no effect while EXTERNAL_LOOKUPS is false")
	}
	worker := scanner.NewWorker(db, repoScanner)
	worker.Start(scanPollInterval)
	defer worker.Stop()

	server := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           api.NewRouter(db, authService, cfg),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Project sync and LLM summaries answer only when their work is done.
		WriteTimeout: 10 * time.Minute,
		IdleTimeout:  2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	failed := make(chan error, 1)
	go func() {
		log.Printf("secman listening on %s", server.Addr)
		if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return server.Shutdown(shutdown)
}
