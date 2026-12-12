package database

import (
	"context"
	"fmt"
	"io/fs"

	"liteorm.org"
	"liteorm.org/migrate"
)

// migrationLockID is an arbitrary constant for pg_advisory_xact_lock so two
// API instances starting together cannot run migrations concurrently.
const migrationLockID = 7_342_001

// Migrate applies all pending versioned SQL migrations from fsys.
//
// LiteORM's runner executes statements one by one and marks the ledger dirty
// on failure. PostgreSQL has transactional DDL, so we run the whole batch in a
// single transaction instead: a failing migration rolls back completely and
// never leaves a dirty ledger behind.
func Migrate(ctx context.Context, db *liteorm.DB, fsys fs.FS) (int, error) {
	migs, err := migrate.Load(fsys)
	if err != nil {
		return 0, fmt.Errorf("load migrations: %w", err)
	}
	applied := 0
	err = liteorm.Transaction(ctx, db, func(tx *liteorm.BoundTx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrationLockID)); err != nil {
			return fmt.Errorf("migration lock: %w", err)
		}
		n, err := migrate.New(tx).Up(ctx, migs)
		applied = n
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("apply migrations: %w", err)
	}
	return applied, nil
}

// MigrationVersion returns the current schema version and dirty flag.
func MigrationVersion(ctx context.Context, db liteorm.Session) (uint64, bool, error) {
	return migrate.New(db).Version(ctx)
}
