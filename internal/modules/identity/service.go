// Package identity implements authentication: login, logout, session
// validation, the current-user view and password changes (spec 3.1, 7.2).
//
// Auth scheme (Milestone 1 default, see docs/auth.md): opaque bearer session
// tokens. The server stores only a SHA-256 hash of each token in
// auth_sessions, enforces an idle timeout and an absolute lifetime, and can
// revoke sessions immediately (logout, deactivation, password reset, and
// device suspension in a later phase). The same identity works on web,
// phone and tablet clients.
package identity

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/modules/audit"
	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

type Config struct {
	IdleTimeout time.Duration
	MaxAge      time.Duration
	// TouchInterval limits how often last_seen_at is written.
	TouchInterval time.Duration
}

type Service struct {
	Store  *Store
	Tx     database.TxRunner
	Audit  audit.Recorder
	Hasher auth.PasswordHasher
	Cfg    Config
	Now    func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var invalidCredentials = apperr.Unauthorized("invalid-credentials", "The email or password is incorrect, or the account is inactive.")

type LoginInput struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	ClientType string `json:"clientType"`
}

// LoginMeta is request metadata captured by the transport layer.
type LoginMeta struct {
	IP        string
	UserAgent string
	RequestID string
}

type LoginResult struct {
	AccessToken        string    `json:"accessToken"`
	TokenType          string    `json:"tokenType"`
	ExpiresAt          time.Time `json:"expiresAt"`
	IdleTimeoutSeconds int64     `json:"idleTimeoutSeconds"`
	User               Me        `json:"user"`
}

var clientTypes = map[string]bool{"web": true, "mobile": true, "tablet": true, "other": true}

// Login verifies credentials and opens a session.
func (s *Service) Login(ctx context.Context, in LoginInput, meta LoginMeta) (LoginResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	fe := apperr.FieldErrors{}
	if email == "" {
		fe.Add("email", "is required")
	}
	if in.Password == "" {
		fe.Add("password", "is required")
	}
	if in.ClientType == "" {
		in.ClientType = "web"
	}
	if !clientTypes[in.ClientType] {
		fe.Add("clientType", "must be web, mobile, tablet or other")
	}
	if err := fe.Err(); err != nil {
		return LoginResult{}, err
	}

	u, err := s.Store.userByEmail(ctx, email)
	if err != nil {
		return LoginResult{}, err
	}
	if u == nil {
		s.Hasher.VerifyDummy(in.Password)
		return LoginResult{}, invalidCredentials
	}
	if !s.Hasher.Verify(u.PasswordHash, in.Password) || !u.IsActive {
		_ = s.Audit.Record(ctx, audit.Entry{
			Action: "auth.login_failed", EntityType: "user", EntityID: &u.ID, ActorID: &u.ID,
			New: map[string]any{"ip": meta.IP, "clientType": in.ClientType, "active": u.IsActive},
		})
		return LoginResult{}, invalidCredentials
	}

	token, hash, err := auth.NewSessionToken()
	if err != nil {
		return LoginResult{}, err
	}
	now := s.now()
	sess := sessionRow{
		ID: uuid.Must(uuid.NewV7()), UserID: u.ID, TokenHash: hash, ClientType: in.ClientType,
		IPAddress: nonEmpty(meta.IP), UserAgent: nonEmpty(truncate(meta.UserAgent, 512)),
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(s.Cfg.MaxAge),
	}
	var me Me
	err = s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		if err := s.Store.createSession(ctx, &sess); err != nil {
			return err
		}
		if err := s.Store.setLastLogin(ctx, u.ID, now); err != nil {
			return err
		}
		p, err := s.principal(ctx, u.ID, sess.ID, u.FullName, u.Email, u.MustChangePassword)
		if err != nil {
			return err
		}
		p.ActiveLocation = p.DefaultLocation()
		p.RequestID, p.ClientIP = meta.RequestID, meta.IP
		me = MeFromPrincipal(p)
		return s.Audit.Record(auth.WithPrincipal(ctx, p), audit.Entry{
			Action: "auth.login", EntityType: "user", EntityID: &u.ID,
			New: map[string]any{"sessionId": sess.ID, "clientType": in.ClientType},
		})
	})
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{
		AccessToken: token, TokenType: "Bearer", ExpiresAt: sess.ExpiresAt,
		IdleTimeoutSeconds: int64(s.Cfg.IdleTimeout.Seconds()), User: me,
	}, nil
}

func (s *Service) principal(ctx context.Context, userID, sessionID uuid.UUID, name, email string, mustChange bool) (*auth.Principal, error) {
	roles, locs, err := s.Store.access(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &auth.Principal{
		UserID: userID, SessionID: sessionID, FullName: name, Email: email,
		Roles: roles, Permissions: auth.PermissionsFor(roles), Locations: locs,
		MustChangePassword: mustChange,
	}, nil
}

// Authenticate implements httpx.Authenticator.
func (s *Service) Authenticate(ctx context.Context, token string) (*auth.Principal, error) {
	expired := apperr.Unauthorized("invalid-session", "The session is invalid or has expired. Please sign in again.")
	if !auth.LooksLikeToken(token) {
		return nil, expired
	}
	now := s.now()
	as, err := s.Store.sessionByHash(ctx, auth.HashToken(token), now, s.Cfg.IdleTimeout)
	if err != nil {
		return nil, err
	}
	if as == nil {
		return nil, expired
	}
	if now.Sub(as.LastSeenAt) >= s.Cfg.TouchInterval {
		if err := s.Store.touchSession(ctx, as.SessionID, now); err != nil {
			return nil, err
		}
	}
	return s.principal(ctx, as.UserID, as.SessionID, as.FullName, as.Email, as.MustChangePassword)
}

// LookupActiveLocation implements httpx.Authenticator.
func (s *Service) LookupActiveLocation(ctx context.Context, id uuid.UUID) (*auth.LocationAccess, error) {
	return s.Store.activeLocation(ctx, id)
}

// Logout revokes the caller's current session.
func (s *Service) Logout(ctx context.Context) error {
	p := auth.FromContext(ctx)
	if p == nil {
		return apperr.Unauthorized("authentication-required", "Authentication required.")
	}
	return s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		if err := s.Store.revokeSession(ctx, p.SessionID, s.now(), "logout"); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "auth.logout", EntityType: "user", EntityID: &p.UserID})
	})
}

type ChangePasswordInput struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

// ChangePassword verifies the current password, sets the new one, clears
// any must-change flag and signs out the user's other sessions.
func (s *Service) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	p := auth.FromContext(ctx)
	if p == nil {
		return apperr.Unauthorized("authentication-required", "Authentication required.")
	}
	fe := apperr.FieldErrors{}
	if in.CurrentPassword == "" {
		fe.Add("currentPassword", "is required")
	}
	if err := auth.ValidatePassword(in.NewPassword); err != nil {
		fe.Add("newPassword", err.Error())
	} else if in.NewPassword == in.CurrentPassword {
		fe.Add("newPassword", "must differ from the current password")
	}
	if err := fe.Err(); err != nil {
		return err
	}
	return s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		u, err := s.Store.userByID(ctx, p.UserID, true)
		if err != nil {
			return err
		}
		if u == nil || !u.IsActive {
			return apperr.Unauthorized("invalid-session", "The session is invalid.")
		}
		if !s.Hasher.Verify(u.PasswordHash, in.CurrentPassword) {
			return apperr.Validation("Current password is incorrect.", map[string]string{"currentPassword": "is incorrect"})
		}
		hash, err := s.Hasher.Hash(in.NewPassword)
		if err != nil {
			return err
		}
		if err := s.Store.setPassword(ctx, p.UserID, hash, s.now()); err != nil {
			return err
		}
		if _, err := s.Store.RevokeUserSessions(ctx, p.UserID, &p.SessionID, "password_changed"); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "auth.password_changed", EntityType: "user", EntityID: &p.UserID})
	})
}

// Me is the current-user view returned by GET /auth/me and login.
type Me struct {
	ID                 uuid.UUID    `json:"id"`
	FullName           string       `json:"fullName"`
	Email              string       `json:"email"`
	Roles              []auth.Role  `json:"roles"`
	Permissions        []string     `json:"permissions"`
	Locations          []MeLocation `json:"locations"`
	AllLocations       bool         `json:"allLocations"`
	ActiveLocation     *MeLocation  `json:"activeLocation"`
	MustChangePassword bool         `json:"mustChangePassword"`
}

type MeLocation struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Type      string    `json:"type"`
	IsPrimary bool      `json:"isPrimary"`
}

func MeFromPrincipal(p *auth.Principal) Me {
	m := Me{
		ID: p.UserID, FullName: p.FullName, Email: p.Email, Roles: p.Roles,
		Permissions: make([]string, 0, len(p.Permissions)), Locations: make([]MeLocation, 0, len(p.Locations)),
		AllLocations: p.AllLocations(), MustChangePassword: p.MustChangePassword,
	}
	if m.Roles == nil {
		m.Roles = []auth.Role{}
	}
	for _, perm := range p.Permissions {
		m.Permissions = append(m.Permissions, string(perm))
	}
	for _, l := range p.Locations {
		m.Locations = append(m.Locations, MeLocation(l))
	}
	if p.ActiveLocation != nil {
		al := MeLocation(*p.ActiveLocation)
		m.ActiveLocation = &al
	}
	return m
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
