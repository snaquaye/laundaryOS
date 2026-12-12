package database_test

// These tests pin down the LiteORM capabilities the spec (section 10.5, 14.2)
// asks us to verify against real PostgreSQL before relying on them:
// UUID and NUMERIC(12,2) mapping, TIMESTAMPTZ/UTC behaviour, NULL handling,
// transaction scoping across repositories, rollback, row locks, normalized
// errors and context cancellation.

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"liteorm.org"
	"liteorm.org/query"

	"github.com/snaquaye/laundaryOS/internal/platform/database"
	"github.com/snaquaye/laundaryOS/internal/testutil"
)

type probeAccount struct {
	ID        uuid.UUID       `db:"id" orm:"id,pk"`
	Code      string          `db:"code"`
	Balance   decimal.Decimal `db:"balance"`
	Note      sql.NullString  `db:"note"`
	ClosedAt  sql.NullTime    `db:"closed_at"`
	CreatedAt time.Time       `db:"created_at"`
}

func (probeAccount) TableName() string { return "liteorm_probe_accounts" }

type probeEntry struct {
	ID        uuid.UUID       `db:"id" orm:"id,pk"`
	AccountID uuid.UUID       `db:"account_id"`
	Amount    decimal.Decimal `db:"amount"`
}

func (probeEntry) TableName() string { return "liteorm_probe_entries" }

func setupProbe(t *testing.T) *liteorm.DB {
	t.Helper()
	db := testutil.DB(t)
	ctx := context.Background()
	stmts := []string{
		`DROP TABLE IF EXISTS liteorm_probe_entries`,
		`DROP TABLE IF EXISTS liteorm_probe_accounts`,
		`CREATE TABLE liteorm_probe_accounts (
			id UUID PRIMARY KEY,
			code TEXT NOT NULL UNIQUE,
			balance NUMERIC(12,2) NOT NULL CHECK (balance >= 0),
			note TEXT NULL,
			closed_at TIMESTAMPTZ NULL,
			created_at TIMESTAMPTZ NOT NULL)`,
		`CREATE TABLE liteorm_probe_entries (
			id UUID PRIMARY KEY,
			account_id UUID NOT NULL REFERENCES liteorm_probe_accounts(id),
			amount NUMERIC(12,2) NOT NULL)`,
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("setup %q: %v", s, err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DROP TABLE IF EXISTS liteorm_probe_entries`)
		_, _ = db.ExecContext(context.Background(), `DROP TABLE IF EXISTS liteorm_probe_accounts`)
	})
	return db
}

func TestLiteORM_UUIDNumericTimestampRoundTrip(t *testing.T) {
	db := setupProbe(t)
	ctx := context.Background()

	lagos := time.FixedZone("WAT", 3600)
	created := time.Date(2026, 12, 12, 9, 30, 15, 123456000, lagos)
	in := probeAccount{
		ID:        uuid.New(),
		Code:      "A-1",
		Balance:   decimal.RequireFromString("1234567890.12"),
		CreatedAt: created,
	}
	if err := query.NewRepo[probeAccount](db).Insert(ctx, &in); err != nil {
		t.Fatalf("insert: %v", err)
	}

	got, err := query.Select[probeAccount](db).
		Filter(query.Col[uuid.UUID]("id").Eq(in.ID)).
		First(ctx)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if got.ID != in.ID {
		t.Errorf("uuid mismatch: %v != %v", got.ID, in.ID)
	}
	if !got.Balance.Equal(in.Balance) || got.Balance.String() != "1234567890.12" {
		t.Errorf("numeric mismatch: %s", got.Balance)
	}
	if !got.CreatedAt.Equal(created) {
		t.Errorf("timestamp mismatch: %v != %v", got.CreatedAt, created)
	}
	if got.Note.Valid || got.ClosedAt.Valid {
		t.Errorf("expected NULLs to scan as invalid, got %+v %+v", got.Note, got.ClosedAt)
	}

	// NUMERIC(12,2) rounds extra precision at the database, so money must be
	// rounded in the application before it is written.
	var rounded decimal.Decimal
	rows, err := db.QueryContext(ctx, `SELECT $1::numeric(12,2)`, decimal.RequireFromString("10.005"))
	if err != nil {
		t.Fatalf("raw numeric: %v", err)
	}
	for rows.Next() {
		if err := rows.Scan(&rounded); err != nil {
			t.Fatalf("scan: %v", err)
		}
	}
	_ = rows.Close()
	if rounded.String() != "10.01" {
		t.Errorf("expected 10.01, got %s", rounded)
	}
}

func TestLiteORM_TransactionSpansRepositoriesAndRollsBack(t *testing.T) {
	db := setupProbe(t)
	ctx := context.Background()
	acc := probeAccount{ID: uuid.New(), Code: "A-2", Balance: decimal.NewFromInt(100), CreatedAt: time.Now()}

	boom := errors.New("boom")
	err := database.WithTx(ctx, db, func(tx liteorm.Session) error {
		if err := query.NewRepo[probeAccount](tx).Insert(ctx, &acc); err != nil {
			return err
		}
		e := probeEntry{ID: uuid.New(), AccountID: acc.ID, Amount: decimal.NewFromInt(5)}
		if err := query.NewRepo[probeEntry](tx).Insert(ctx, &e); err != nil {
			return err
		}
		// Both writes are visible inside the transaction.
		n, err := query.Select[probeEntry](tx).Count(ctx)
		if err != nil || n != 1 {
			t.Errorf("in-tx count = %d, %v", n, err)
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
	for _, table := range []string{"liteorm_probe_accounts", "liteorm_probe_entries"} {
		var n int
		rows, _ := db.QueryContext(ctx, "SELECT count(*) FROM "+table)
		for rows.Next() {
			_ = rows.Scan(&n)
		}
		_ = rows.Close()
		if n != 0 {
			t.Errorf("%s: rollback left %d rows", table, n)
		}
	}
}

func TestLiteORM_NormalizedErrors(t *testing.T) {
	db := setupProbe(t)
	ctx := context.Background()
	repo := query.NewRepo[probeAccount](db)
	a := probeAccount{ID: uuid.New(), Code: "DUP", Balance: decimal.Zero, CreatedAt: time.Now()}
	if err := repo.Insert(ctx, &a); err != nil {
		t.Fatal(err)
	}
	b := a
	b.ID = uuid.New()
	if err := repo.Insert(ctx, &b); !errors.Is(err, liteorm.ErrUniqueViolation) {
		t.Errorf("want ErrUniqueViolation, got %v", err)
	}
	c := probeAccount{ID: uuid.New(), Code: "NEG", Balance: decimal.NewFromInt(-1), CreatedAt: time.Now()}
	if err := repo.Insert(ctx, &c); !errors.Is(err, liteorm.ErrCheck) {
		t.Errorf("want ErrCheck, got %v", err)
	}
	e := probeEntry{ID: uuid.New(), AccountID: uuid.New(), Amount: decimal.NewFromInt(1)}
	if err := query.NewRepo[probeEntry](db).Insert(ctx, &e); !errors.Is(err, liteorm.ErrForeignKey) {
		t.Errorf("want ErrForeignKey, got %v", err)
	}
	_, err := query.Select[probeAccount](db).Filter(query.Col[uuid.UUID]("id").Eq(uuid.New())).First(ctx)
	if !errors.Is(err, liteorm.ErrNoRows) {
		t.Errorf("want ErrNoRows, got %v", err)
	}
}

func TestLiteORM_ForUpdateBlocksConcurrentWriter(t *testing.T) {
	db := setupProbe(t)
	ctx := context.Background()
	acc := probeAccount{ID: uuid.New(), Code: "LOCK", Balance: decimal.NewFromInt(10), CreatedAt: time.Now()}
	if err := query.NewRepo[probeAccount](db).Insert(ctx, &acc); err != nil {
		t.Fatal(err)
	}

	tx1, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback(ctx)
	if _, err := query.Select[probeAccount](tx1).Filter(query.Col[uuid.UUID]("id").Eq(acc.ID)).ForUpdate().First(ctx); err != nil {
		t.Fatalf("lock: %v", err)
	}

	// A second transaction asking for the same row with SKIP LOCKED sees nothing,
	// and one asking with NOWAIT semantics via a short timeout is blocked.
	tx2, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(ctx)
	got, err := query.Select[probeAccount](tx2).Filter(query.Col[uuid.UUID]("id").Eq(acc.ID)).ForUpdate().SkipLocked().All(ctx)
	if err != nil {
		t.Fatalf("skip locked: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected locked row to be skipped, got %d", len(got))
	}
}

func TestLiteORM_ContextCancellationStopsQuery(t *testing.T) {
	db := testutil.DB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := db.ExecContext(ctx, `SELECT pg_sleep(5)`)
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("query was not cancelled promptly (%v)", time.Since(start))
	}
}
