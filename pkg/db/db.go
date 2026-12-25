package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	pgvector "github.com/pgvector/pgvector-go/pgx"
)

// DB wraps a pgxpool.Pool.
type DB struct {
	Pool *pgxpool.Pool
}

// Option configures DB creation.
type Option func(*options)

type options struct {
	pgvector bool
}

// WithPgvector enables pgvector type registration on each connection.
func WithPgvector() Option {
	return func(o *options) {
		o.pgvector = true
	}
}

// New creates a new database connection pool.
func New(ctx context.Context, dsn string, opts ...Option) (*DB, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parsing dsn: %w", err)
	}

	if o.pgvector {
		config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			return pgvector.RegisterTypes(ctx, conn)
		}
	}

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("creating pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pinging database: %w", err)
	}
	return &DB{Pool: pool}, nil
}

// Close closes the connection pool.
func (db *DB) Close() {
	db.Pool.Close()
}

// RunMigrations runs database migrations from an embedded filesystem. A
// database above the last migration in migrationsFS is an error; Migrate
// accepts one.
func RunMigrations(dsn string, migrationsFS fs.FS) error {
	m, _, err := open(dsn, migrationsFS)
	if err != nil {
		return err
	}
	defer func() { _, _ = m.Close() }()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("running migrations: %w", err)
	}
	return nil
}

// Migration reports what Migrate found and did.
type Migration struct {
	// Version is the schema version of the database afterwards.
	Version uint
	// Latest is the highest version in the filesystem.
	Latest uint
	// Ahead is true when the database was already above Latest and nothing
	// was applied. The caller logs it.
	Ahead bool
}

// Migrate brings the database at dsn up to the migrations in migrationsFS.
//
// A database above every one of them is left alone and reported as Ahead.
// That is the state after an image rollback: the schema stays where the newer
// build put it, and golang-migrate's own Up refuses it ("no migration found
// for version N"), so the older build would exit before it opened a listener.
// An app that uses Migrate keeps its migrations additive, because the older
// build then runs on the newer schema.
//
// A dirty database is still an error: a migration stopped halfway, and no
// build can know what state the schema is in.
func Migrate(dsn string, migrationsFS fs.FS) (Migration, error) {
	m, latest, err := open(dsn, migrationsFS)
	if err != nil {
		return Migration{}, err
	}
	defer func() { _, _ = m.Close() }()
	return up(m, latest)
}

// open returns a migrator and the highest version in migrationsFS.
func open(dsn string, migrationsFS fs.FS) (*migrate.Migrate, uint, error) {
	src, err := iofs.New(migrationsFS, ".")
	if err != nil {
		return nil, 0, fmt.Errorf("creating migration source: %w", err)
	}
	latest, err := latestVersion(src)
	if err != nil {
		return nil, 0, err
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		return nil, 0, fmt.Errorf("creating migrator: %w", err)
	}
	return m, latest, nil
}

func up(m *migrate.Migrate, latest uint) (Migration, error) {
	current, dirty, err := m.Version()
	switch {
	case errors.Is(err, migrate.ErrNilVersion):
		// An empty database; Up applies everything.
	case err != nil:
		return Migration{}, fmt.Errorf("reading schema version: %w", err)
	case dirty:
		return Migration{}, fmt.Errorf("schema is dirty at version %d: a migration stopped halfway and has to be repaired by hand", current)
	case current > latest:
		return Migration{Version: current, Latest: latest, Ahead: true}, nil
	}

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return Migration{}, fmt.Errorf("running migrations: %w", err)
	}
	return Migration{Version: latest, Latest: latest}, nil
}

// latestVersion walks the source to its last migration. A source without
// migrations is an error, so an image that lost its files does not pass for
// an older build.
func latestVersion(src source.Driver) (uint, error) {
	version, err := src.First()
	if err != nil {
		return 0, fmt.Errorf("reading migrations: %w", err)
	}
	for {
		next, err := src.Next(version)
		if errors.Is(err, fs.ErrNotExist) {
			return version, nil
		}
		if err != nil {
			return 0, fmt.Errorf("reading migrations: %w", err)
		}
		version = next
	}
}
