package staff

import (
	"context"
	"time"

	"github.com/google/uuid"
	"liteorm.org"
	"liteorm.org/query"

	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

type userRow struct {
	ID                 uuid.UUID  `db:"id" orm:"id,pk"`
	FullName           string     `db:"full_name"`
	Email              string     `db:"email"`
	PhoneNumber        *string    `db:"phone_number"`
	PasswordHash       string     `db:"password_hash"`
	MustChangePassword bool       `db:"must_change_password"`
	PasswordChangedAt  time.Time  `db:"password_changed_at"`
	IsActive           bool       `db:"is_active"`
	DeactivatedAt      *time.Time `db:"deactivated_at"`
	DeactivatedBy      *uuid.UUID `db:"deactivated_by"`
	LastLoginAt        *time.Time `db:"last_login_at"`
	CreatedAt          time.Time  `db:"created_at"`
	UpdatedAt          time.Time  `db:"updated_at"`
}

func (userRow) TableName() string { return "users" }

type userRoleRow struct {
	UserID uuid.UUID `db:"user_id"`
	Name   string    `db:"name"`
}

type userLocationRow struct {
	UserID    uuid.UUID `db:"user_id"`
	ID        uuid.UUID `db:"id"`
	Name      string    `db:"name"`
	Code      string    `db:"code"`
	Type      string    `db:"type"`
	IsActive  bool      `db:"is_active"`
	IsPrimary bool      `db:"is_primary"`
}

type locationRow struct {
	ID       uuid.UUID `db:"id"`
	Name     string    `db:"name"`
	Code     string    `db:"code"`
	Type     string    `db:"type"`
	IsActive bool      `db:"is_active"`
}

// Store is the LiteORM data access for staff.
type Store struct{ DB *liteorm.DB }

func (s *Store) sess(ctx context.Context) liteorm.Session { return database.Session(ctx, s.DB) }

var sortColumns = map[string]string{"fullName": "full_name", "email": "email", "createdAt": "created_at", "lastLoginAt": "last_login_at"}

func (s *Store) list(ctx context.Context, f ListFilter) ([]userRow, int64, error) {
	q := query.Select[userRow](s.sess(ctx))
	if f.ScopeLocationIDs != nil {
		q = q.Where("EXISTS (SELECT 1 FROM location_users lu WHERE lu.user_id = users.id AND lu.location_id = ANY(?))", f.ScopeLocationIDs)
	}
	if f.LocationID != nil {
		q = q.Where("EXISTS (SELECT 1 FROM location_users lu WHERE lu.user_id = users.id AND lu.location_id = ?)", *f.LocationID)
	}
	if f.Role != nil {
		q = q.Where("EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = users.id AND r.name = ?)", string(*f.Role))
	}
	if f.IsActive != nil {
		q = q.Filter(query.Col[bool]("is_active").Eq(*f.IsActive))
	}
	if f.Search != "" {
		like := "%" + database.EscapeLike(f.Search) + "%"
		q = q.Where("(full_name ILIKE ? OR email ILIKE ? OR phone_number ILIKE ?)", like, like, like)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	col := sortColumns[f.SortBy]
	if col == "" {
		col = "full_name"
	}
	dir := " ASC"
	if f.Desc {
		dir = " DESC"
	}
	rows, err := q.OrderBy(col+dir+" NULLS LAST", "id ASC").Limit(f.Limit).Offset(f.Offset).All(ctx)
	return rows, total, err
}

func (s *Store) get(ctx context.Context, id uuid.UUID, forUpdate bool) (*userRow, error) {
	q := query.Select[userRow](s.sess(ctx)).Filter(query.Col[uuid.UUID]("id").Eq(id))
	if forUpdate {
		q = q.ForUpdate()
	}
	r, err := q.First(ctx)
	if database.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) insert(ctx context.Context, r *userRow) error {
	return query.NewRepo[userRow](s.sess(ctx)).Insert(ctx, r)
}

func (s *Store) update(ctx context.Context, r *userRow) error {
	return query.NewRepo[userRow](s.sess(ctx)).Update(ctx, r)
}

func (s *Store) countUsers(ctx context.Context) (int64, error) {
	return query.Select[userRow](s.sess(ctx)).Count(ctx)
}

// rolesFor batch-loads role names for users (one query, no N+1).
func (s *Store) rolesFor(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]auth.Role, error) {
	out := map[uuid.UUID][]auth.Role{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := query.Raw[userRoleRow](ctx, s.sess(ctx),
		`SELECT ur.user_id, r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		  WHERE ur.user_id = ANY($1) ORDER BY r.name`, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.UserID] = append(out[r.UserID], auth.Role(r.Name))
	}
	return out, nil
}

// locationsFor batch-loads location assignments for users.
func (s *Store) locationsFor(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]userLocationRow, error) {
	out := map[uuid.UUID][]userLocationRow{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := query.Raw[userLocationRow](ctx, s.sess(ctx),
		`SELECT lu.user_id, l.id, l.name, l.code, l.type, l.is_active, lu.is_primary
		   FROM location_users lu JOIN locations l ON l.id = lu.location_id
		  WHERE lu.user_id = ANY($1) ORDER BY lu.is_primary DESC, l.name`, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.UserID] = append(out[r.UserID], r)
	}
	return out, nil
}

func (s *Store) locationsByID(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]locationRow, error) {
	out := map[uuid.UUID]locationRow{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := query.Raw[locationRow](ctx, s.sess(ctx),
		`SELECT id, name, code, type, is_active FROM locations WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ID] = r
	}
	return out, nil
}

func (s *Store) replaceRoles(ctx context.Context, userID uuid.UUID, roles []auth.Role, by *uuid.UUID, now time.Time) error {
	sess := s.sess(ctx)
	if _, err := sess.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = $1`, userID); err != nil {
		return err
	}
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, string(r))
	}
	_, err := sess.ExecContext(ctx,
		`INSERT INTO user_roles (user_id, role_id, assigned_at, assigned_by)
		 SELECT $1, id, $3, $4 FROM roles WHERE name = ANY($2)`, userID, names, now, by)
	return err
}

func (s *Store) replaceLocations(ctx context.Context, userID uuid.UUID, ids []uuid.UUID, primary *uuid.UUID, by *uuid.UUID, now time.Time) error {
	sess := s.sess(ctx)
	if _, err := sess.ExecContext(ctx, `DELETE FROM location_users WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, id := range ids {
		isPrimary := primary != nil && *primary == id
		if _, err := sess.ExecContext(ctx,
			`INSERT INTO location_users (user_id, location_id, is_primary, assigned_at, assigned_by) VALUES ($1, $2, $3, $4, $5)`,
			userID, id, isPrimary, now, by); err != nil {
			return err
		}
	}
	return nil
}

// lockOwners serialises changes that could remove the last active Owner and
// returns the ids of active owners.
func (s *Store) lockActiveOwners(ctx context.Context) ([]uuid.UUID, error) {
	type idRow struct {
		ID uuid.UUID `db:"id"`
	}
	rows, err := query.Raw[idRow](ctx, s.sess(ctx),
		`SELECT u.id FROM users u
		   JOIN user_roles ur ON ur.user_id = u.id
		   JOIN roles r ON r.id = ur.role_id AND r.name = 'Owner'
		  WHERE u.is_active
		  ORDER BY u.id
		  FOR UPDATE OF u`)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	return ids, nil
}
