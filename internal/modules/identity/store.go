package identity

import (
	"context"
	"time"

	"github.com/google/uuid"
	"liteorm.org"
	"liteorm.org/query"

	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

// userRow is the subset of users that identity needs.
type userRow struct {
	ID                 uuid.UUID `db:"id"`
	FullName           string    `db:"full_name"`
	Email              string    `db:"email"`
	PasswordHash       string    `db:"password_hash"`
	MustChangePassword bool      `db:"must_change_password"`
	IsActive           bool      `db:"is_active"`
}

type sessionRow struct {
	ID         uuid.UUID  `db:"id" orm:"id,pk"`
	UserID     uuid.UUID  `db:"user_id"`
	TokenHash  []byte     `db:"token_hash"`
	ClientType string     `db:"client_type"`
	IPAddress  *string    `db:"ip_address"`
	UserAgent  *string    `db:"user_agent"`
	CreatedAt  time.Time  `db:"created_at"`
	LastSeenAt time.Time  `db:"last_seen_at"`
	ExpiresAt  time.Time  `db:"expires_at"`
	RevokedAt  *time.Time `db:"revoked_at"`
	RevokedRsn *string    `db:"revoked_reason"`
}

func (sessionRow) TableName() string { return "auth_sessions" }

// Store is the LiteORM data access for identity.
type Store struct{ DB *liteorm.DB }

func (s *Store) sess(ctx context.Context) liteorm.Session { return database.Session(ctx, s.DB) }

const userCols = `id, full_name, email, password_hash, must_change_password, is_active`

func (s *Store) userByEmail(ctx context.Context, email string) (*userRow, error) {
	rows, err := query.Raw[userRow](ctx, s.sess(ctx), `SELECT `+userCols+` FROM users WHERE email = $1`, email)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func (s *Store) userByID(ctx context.Context, id uuid.UUID, forUpdate bool) (*userRow, error) {
	q := `SELECT ` + userCols + ` FROM users WHERE id = $1`
	if forUpdate {
		q += ` FOR UPDATE`
	}
	rows, err := query.Raw[userRow](ctx, s.sess(ctx), q, id)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

type roleRow struct {
	Name string `db:"name"`
}

type locationRow struct {
	ID        uuid.UUID `db:"id"`
	Name      string    `db:"name"`
	Code      string    `db:"code"`
	Type      string    `db:"type"`
	IsPrimary bool      `db:"is_primary"`
}

// access loads roles and active assigned locations for a user.
func (s *Store) access(ctx context.Context, userID uuid.UUID) ([]auth.Role, []auth.LocationAccess, error) {
	sess := s.sess(ctx)
	rr, err := query.Raw[roleRow](ctx, sess,
		`SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = $1 ORDER BY r.name`, userID)
	if err != nil {
		return nil, nil, err
	}
	roles := make([]auth.Role, 0, len(rr))
	for _, r := range rr {
		roles = append(roles, auth.Role(r.Name))
	}
	lr, err := query.Raw[locationRow](ctx, sess,
		`SELECT l.id, l.name, l.code, l.type, lu.is_primary
		   FROM location_users lu JOIN locations l ON l.id = lu.location_id
		  WHERE lu.user_id = $1 AND l.is_active
		  ORDER BY lu.is_primary DESC, l.name`, userID)
	if err != nil {
		return nil, nil, err
	}
	locs := make([]auth.LocationAccess, 0, len(lr))
	for _, l := range lr {
		locs = append(locs, auth.LocationAccess{ID: l.ID, Name: l.Name, Code: l.Code, Type: l.Type, IsPrimary: l.IsPrimary})
	}
	return roles, locs, nil
}

func (s *Store) activeLocation(ctx context.Context, id uuid.UUID) (*auth.LocationAccess, error) {
	lr, err := query.Raw[locationRow](ctx, s.sess(ctx),
		`SELECT id, name, code, type, false AS is_primary FROM locations WHERE id = $1 AND is_active`, id)
	if err != nil || len(lr) == 0 {
		return nil, err
	}
	l := lr[0]
	return &auth.LocationAccess{ID: l.ID, Name: l.Name, Code: l.Code, Type: l.Type}, nil
}

func (s *Store) createSession(ctx context.Context, r *sessionRow) error {
	return query.NewRepo[sessionRow](s.sess(ctx)).Insert(ctx, r)
}

type activeSession struct {
	SessionID          uuid.UUID `db:"session_id"`
	LastSeenAt         time.Time `db:"last_seen_at"`
	UserID             uuid.UUID `db:"user_id"`
	FullName           string    `db:"full_name"`
	Email              string    `db:"email"`
	MustChangePassword bool      `db:"must_change_password"`
}

// sessionByHash returns a live session (not revoked, not expired, not idle)
// whose user is active.
func (s *Store) sessionByHash(ctx context.Context, hash []byte, now time.Time, idle time.Duration) (*activeSession, error) {
	rows, err := query.Raw[activeSession](ctx, s.sess(ctx),
		`SELECT s.id AS session_id, s.last_seen_at,
		        u.id AS user_id, u.full_name, u.email, u.must_change_password
		   FROM auth_sessions s JOIN users u ON u.id = s.user_id
		  WHERE s.token_hash = $1
		    AND s.revoked_at IS NULL
		    AND s.expires_at > $2
		    AND s.last_seen_at > $3
		    AND u.is_active`, hash, now, now.Add(-idle))
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func (s *Store) touchSession(ctx context.Context, id uuid.UUID, now time.Time) error {
	_, err := query.Update[sessionRow](s.sess(ctx)).Set("last_seen_at", now).
		Filter(query.Col[uuid.UUID]("id").Eq(id)).Exec(ctx)
	return err
}

func (s *Store) revokeSession(ctx context.Context, id uuid.UUID, now time.Time, reason string) error {
	_, err := query.Update[sessionRow](s.sess(ctx)).Set("revoked_at", now).Set("revoked_reason", reason).
		Filter(query.Col[uuid.UUID]("id").Eq(id)).Where("revoked_at IS NULL").Exec(ctx)
	return err
}

// RevokeUserSessions revokes every live session of userID except keep.
func (s *Store) RevokeUserSessions(ctx context.Context, userID uuid.UUID, keep *uuid.UUID, reason string) (int64, error) {
	q := query.Update[sessionRow](s.sess(ctx)).Set("revoked_at", time.Now().UTC()).Set("revoked_reason", reason).
		Filter(query.Col[uuid.UUID]("user_id").Eq(userID)).Where("revoked_at IS NULL")
	if keep != nil {
		q = q.Filter(query.Col[uuid.UUID]("id").Ne(*keep))
	}
	return q.Exec(ctx)
}

func (s *Store) setPassword(ctx context.Context, userID uuid.UUID, hash string, now time.Time) error {
	_, err := s.sess(ctx).ExecContext(ctx,
		`UPDATE users SET password_hash = $2, must_change_password = false, password_changed_at = $3, updated_at = $3 WHERE id = $1`,
		userID, hash, now)
	return err
}

func (s *Store) setLastLogin(ctx context.Context, userID uuid.UUID, now time.Time) error {
	_, err := s.sess(ctx).ExecContext(ctx, `UPDATE users SET last_login_at = $2 WHERE id = $1`, userID, now)
	return err
}
