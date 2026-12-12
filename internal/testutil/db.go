// Package testutil provides helpers for integration tests that run against a
// real PostgreSQL database. Set LAUNDRYOS_TEST_DATABASE_URL to enable them.
package testutil

import (
	"context"
	"os"
	"sync"
	"testing"

	"liteorm.org"

	"github.com/snaquaye/laundaryOS/db"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

const envDSN = "LAUNDRYOS_TEST_DATABASE_URL"

var migrateOnce sync.Once
var migrateErr error

// DSN returns the integration test database URL or skips the test.
func DSN(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv(envDSN)
	if dsn == "" {
		t.Skipf("%s not set; skipping PostgreSQL integration test", envDSN)
	}
	return dsn
}

// DB opens a connection to the test database with all migrations applied.
func DB(t testing.TB) *liteorm.DB {
	t.Helper()
	dsn := DSN(t)
	ctx := context.Background()
	conn, err := database.Open(ctx, dsn, nil)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	migrateOnce.Do(func() {
		_, migrateErr = database.Migrate(ctx, conn, db.Migrations())
	})
	if migrateErr != nil {
		t.Fatalf("migrate test db: %v", migrateErr)
	}
	return conn
}

// Truncate empties the given tables (CASCADE) so tests start from a clean slate.
func Truncate(t testing.TB, conn liteorm.Session, tables ...string) {
	t.Helper()
	for _, tbl := range tables {
		if _, err := conn.ExecContext(context.Background(), "TRUNCATE TABLE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("truncate %s: %v", tbl, err)
		}
	}
}
