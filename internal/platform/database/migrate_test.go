package database_test

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/snaquaye/laundaryOS/db"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
	"github.com/snaquaye/laundaryOS/internal/testutil"
)

func TestMigrateIsIdempotentAndAtomic(t *testing.T) {
	conn := testutil.DB(t) // applies the real migrations
	ctx := context.Background()

	before, dirty, err := database.MigrationVersion(ctx, conn)
	if err != nil || dirty || before == 0 {
		t.Fatalf("version=%d dirty=%v err=%v", before, dirty, err)
	}
	if n, err := database.Migrate(ctx, conn, db.Migrations()); err != nil || n != 0 {
		t.Fatalf("re-running migrations should be a no-op: n=%d err=%v", n, err)
	}

	// A broken migration rolls back entirely: no partial table, no dirty ledger.
	broken := fstest.MapFS{}
	_ = fs.WalkDir(db.Migrations(), ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := fs.ReadFile(db.Migrations(), p)
			broken[p] = &fstest.MapFile{Data: b}
		}
		return nil
	})
	broken["9999_broken.up.sql"] = &fstest.MapFile{Data: []byte(
		"CREATE TABLE should_not_exist (id int);\nSELECT * FROM no_such_table;")}
	if _, err := database.Migrate(ctx, conn, broken); err == nil {
		t.Fatal("expected broken migration to fail")
	}
	after, dirty, err := database.MigrationVersion(ctx, conn)
	if err != nil || dirty || after != before {
		t.Fatalf("ledger changed: version=%d dirty=%v err=%v", after, dirty, err)
	}
	rows, err := conn.QueryContext(ctx, "SELECT to_regclass('should_not_exist') IS NULL")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var absent bool
	for rows.Next() {
		_ = rows.Scan(&absent)
	}
	if !absent {
		t.Fatal("partial migration left a table behind")
	}
}
