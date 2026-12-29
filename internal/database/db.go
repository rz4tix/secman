package database

import (
	"database/sql"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/rz4tix/secman/internal/config"
)

// DB wraps the sql.DB connection and provides helper methods.
type DB struct {
	*sql.DB
	Type string // "sqlite" or "postgres"
}

// New creates a new database connection based on the configuration.
func New(cfg *config.DatabaseConfig) (*DB, error) {
	var driverName string
	switch cfg.Type {
	case "sqlite":
		driverName = "sqlite3"
	case "postgres":
		driverName = "pgx"
	default:
		return nil, fmt.Errorf("unsupported database type: %s (use 'sqlite' or 'postgres')", cfg.Type)
	}

	db, err := sql.Open(driverName, cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Configure connection pool
	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(5 * time.Minute)

	// Verify connection
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	// Enable WAL mode for SQLite for better concurrency
	if cfg.Type == "sqlite" {
		if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
			return nil, fmt.Errorf("failed to enable WAL mode: %w", err)
		}
		if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
			return nil, fmt.Errorf("failed to enable foreign keys: %w", err)
		}
	}

	return &DB{DB: db, Type: cfg.Type}, nil
}

// Close closes the database connection.
func (db *DB) Close() error {
	return db.DB.Close()
}
