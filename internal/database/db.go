package database

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/mattn/go-sqlite3"

	"github.com/rz4tix/secman/internal/config"
)

// DB wraps the sql.DB connection and provides helper methods.
type DB struct {
	*sql.DB
	Type    string     // "sqlite" or "postgres"
	Secrets *SecretBox // encrypts credentials at rest; set before storing any
}

// SQLite settings that apply to a single connection. They have to be part of the
// DSN: a PRAGMA run through the pool reaches only one connection, and the pool
// replaces connections over time.
const sqliteParams = "_foreign_keys=1&_busy_timeout=5000&_journal_mode=WAL&_txlock=immediate"

func sqliteDSN(dsn string) string {
	if strings.Contains(dsn, "?") {
		return dsn + "&" + sqliteParams
	}
	return dsn + "?" + sqliteParams
}

// New creates a new database connection based on the configuration.
func New(cfg *config.DatabaseConfig) (*DB, error) {
	var driverName string
	dsn := cfg.DSN
	switch cfg.Type {
	case "sqlite":
		driverName = "sqlite3"
		dsn = sqliteDSN(dsn)
	case "postgres":
		driverName = "pgx"
	default:
		return nil, fmt.Errorf("unsupported database type: %s (use 'sqlite' or 'postgres')", cfg.Type)
	}

	db, err := sql.Open(driverName, dsn)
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

	return &DB{DB: db, Type: cfg.Type}, nil
}

// Close closes the database connection.
func (db *DB) Close() error {
	return db.DB.Close()
}

// Rebind converts "?" placeholders to "$1, $2, ..." for PostgreSQL. The query
// must not contain a literal question mark.
func (db *DB) Rebind(query string) string {
	if db.Type != "postgres" {
		return query
	}
	var b strings.Builder
	n := 0
	for _, c := range query {
		if c == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}
