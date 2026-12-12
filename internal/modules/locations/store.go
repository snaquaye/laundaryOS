package locations

import (
	"context"
	"time"

	"github.com/google/uuid"
	"liteorm.org"
	"liteorm.org/query"

	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

// row is the LiteORM persistence model; it never leaves this file.
type row struct {
	ID        uuid.UUID `db:"id" orm:"id,pk"`
	Name      string    `db:"name"`
	Code      string    `db:"code"`
	Type      string    `db:"type"`
	Address   *string   `db:"address"`
	Phone     *string   `db:"phone"`
	IsActive  bool      `db:"is_active"`
	CreatedAt time.Time `db:"created_at"`
	UpdatedAt time.Time `db:"updated_at"`
}

func (row) TableName() string { return "locations" }

func toRow(l *Location) row {
	return row{ID: l.ID, Name: l.Name, Code: l.Code, Type: string(l.Type), Address: l.Address,
		Phone: l.Phone, IsActive: l.IsActive, CreatedAt: l.CreatedAt, UpdatedAt: l.UpdatedAt}
}

func fromRow(r row) Location {
	return Location{ID: r.ID, Name: r.Name, Code: r.Code, Type: Type(r.Type), Address: r.Address,
		Phone: r.Phone, IsActive: r.IsActive, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

// Store implements Repository with LiteORM.
type Store struct{ DB *liteorm.DB }

func (s *Store) sess(ctx context.Context) liteorm.Session { return database.Session(ctx, s.DB) }

var sortColumns = map[string]string{"name": "name", "code": "code", "createdAt": "created_at", "type": "type"}

func (s *Store) List(ctx context.Context, f ListFilter) ([]Location, int64, error) {
	q := query.Select[row](s.sess(ctx))
	if f.IDs != nil {
		q = q.Filter(query.Col[uuid.UUID]("id").In(f.IDs...))
	}
	if f.Type != nil {
		q = q.Filter(query.Col[string]("type").Eq(string(*f.Type)))
	}
	if f.IsActive != nil {
		q = q.Filter(query.Col[bool]("is_active").Eq(*f.IsActive))
	}
	if f.Search != "" {
		like := "%" + database.EscapeLike(f.Search) + "%"
		q = q.Where("(name ILIKE ? OR code ILIKE ?)", like, like)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	col := sortColumns[f.SortBy]
	if col == "" {
		col = "name"
	}
	dir := " ASC"
	if f.Desc {
		dir = " DESC"
	}
	rows, err := q.OrderBy(col+dir, "id ASC").Limit(f.Limit).Offset(f.Offset).All(ctx)
	if err != nil {
		return nil, 0, err
	}
	out := make([]Location, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromRow(r))
	}
	return out, total, nil
}

func (s *Store) Get(ctx context.Context, id uuid.UUID) (Location, error) {
	r, err := query.NewRepo[row](s.sess(ctx)).Get(ctx, id)
	if err != nil {
		return Location{}, err
	}
	return fromRow(r), nil
}

func (s *Store) Insert(ctx context.Context, l *Location) error {
	r := toRow(l)
	return query.NewRepo[row](s.sess(ctx)).Insert(ctx, &r)
}

func (s *Store) Update(ctx context.Context, l *Location) error {
	r := toRow(l)
	return query.NewRepo[row](s.sess(ctx)).Update(ctx, &r)
}
