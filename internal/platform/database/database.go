// Package database owns the PostgreSQL connection, the LiteORM session, the
// migration runner and the transaction (unit of work) helpers.
//
// Repositories never hold a *liteorm.DB directly for writes. They ask for the
// current session with Session(ctx), which returns the transaction started by
// WithTx when one is active, so one application use case can span several
// repositories atomically without the use case importing LiteORM.
package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"liteorm.org"
	"liteorm.org/dialect/postgres"
)

// Open connects to PostgreSQL and verifies the connection.
// Pool sizing is configured through the DSN (pool_max_conns, pool_min_conns ...).
func Open(ctx context.Context, dsn string, logger *slog.Logger) (*liteorm.DB, error) {
	opts := []liteorm.Option{}
	if logger != nil {
		opts = append(opts, liteorm.WithLogger(logger))
	}
	db, err := postgres.Open(ctx, dsn, opts...)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := Ping(pingCtx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// Ping runs a trivial query to check the database is reachable.
func Ping(ctx context.Context, db liteorm.Session) error {
	rows, err := db.QueryContext(ctx, "SELECT 1")
	if err != nil {
		return fmt.Errorf("ping postgres: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
	}
	return rows.Err()
}

type txKey struct{}

// Session returns the transaction bound to ctx by WithTx, or db itself.
func Session(ctx context.Context, db *liteorm.DB) liteorm.Session {
	if tx, ok := ctx.Value(txKey{}).(*liteorm.BoundTx); ok && tx != nil {
		return tx
	}
	return db
}

// InTx reports whether ctx carries an active transaction.
func InTx(ctx context.Context) bool {
	tx, ok := ctx.Value(txKey{}).(*liteorm.BoundTx)
	return ok && tx != nil
}

// WithTx runs fn in a transaction. It commits when fn returns nil, rolls back
// on error or panic. Nested calls join the outer transaction.
func WithTx(ctx context.Context, db *liteorm.DB, fn func(tx liteorm.Session) error) error {
	return RunInTx(ctx, db, func(ctx context.Context) error {
		return fn(Session(ctx, db))
	})
}

// RunInTx is the context flavour of WithTx: repositories called with the
// ctx passed to fn automatically use the transaction.
func RunInTx(ctx context.Context, db *liteorm.DB, fn func(ctx context.Context) error) error {
	if InTx(ctx) {
		return fn(ctx)
	}
	return liteorm.Transaction(ctx, db, func(tx *liteorm.BoundTx) error {
		return fn(context.WithValue(ctx, txKey{}, tx))
	})
}

// TxRunner is the transport- and ORM-independent unit of work that
// application use cases depend on.
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// Runner adapts a *liteorm.DB to TxRunner.
type Runner struct{ DB *liteorm.DB }

func (r Runner) RunInTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return RunInTx(ctx, r.DB, fn)
}

// Normalized error helpers so modules don't import liteorm for checks.
func IsNotFound(err error) bool   { return errors.Is(err, liteorm.ErrNoRows) }
func IsUnique(err error) bool     { return errors.Is(err, liteorm.ErrUniqueViolation) }
func IsForeignKey(err error) bool { return errors.Is(err, liteorm.ErrForeignKey) }

// EscapeLike escapes LIKE/ILIKE wildcards in user search input.
func EscapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
