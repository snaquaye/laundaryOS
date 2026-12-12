// Package staff manages the staff user lifecycle: creation, profile updates,
// activation/deactivation, admin password resets, and role and location
// assignments (spec 3.1, 7.2).
package staff

import (
	"context"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/modules/audit"
	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

// SessionRevoker signs a user out everywhere (implemented by identity).
type SessionRevoker interface {
	RevokeUserSessions(ctx context.Context, userID uuid.UUID, keep *uuid.UUID, reason string) (int64, error)
}

type Service struct {
	Store    *Store
	Tx       database.TxRunner
	Audit    audit.Recorder
	Hasher   auth.PasswordHasher
	Sessions SessionRevoker
	Now      func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Staff is the API representation of a staff member. It never includes the
// password hash.
type Staff struct {
	ID                 uuid.UUID       `json:"id"`
	FullName           string          `json:"fullName"`
	Email              string          `json:"email"`
	PhoneNumber        *string         `json:"phoneNumber"`
	IsActive           bool            `json:"isActive"`
	MustChangePassword bool            `json:"mustChangePassword"`
	Roles              []auth.Role     `json:"roles"`
	Locations          []StaffLocation `json:"locations"`
	LastLoginAt        *time.Time      `json:"lastLoginAt"`
	DeactivatedAt      *time.Time      `json:"deactivatedAt"`
	CreatedAt          time.Time       `json:"createdAt"`
	UpdatedAt          time.Time       `json:"updatedAt"`
}

type StaffLocation struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Type      string    `json:"type"`
	IsActive  bool      `json:"isActive"`
	IsPrimary bool      `json:"isPrimary"`
}

type ListFilter struct {
	Search     string
	Role       *auth.Role
	LocationID *uuid.UUID
	IsActive   *bool
	SortBy     string
	Desc       bool
	Limit      int
	Offset     int
	// ScopeLocationIDs restricts to staff assigned to any of these locations
	// (set by the service from the caller's access, never by the client).
	ScopeLocationIDs []uuid.UUID
}

func principal(ctx context.Context) (*auth.Principal, error) {
	p := auth.FromContext(ctx)
	if p == nil {
		return nil, apperr.Unauthorized("authentication-required", "Authentication required.")
	}
	return p, nil
}

func require(p *auth.Principal, perm auth.Permission) error {
	if !p.Can(perm) {
		return apperr.Forbidden("permission-denied", "You do not have permission to perform this action.")
	}
	return nil
}

// List returns staff visible to the caller: everyone for Owners, otherwise
// staff sharing at least one of the caller's locations.
func (s *Service) List(ctx context.Context, f ListFilter) ([]Staff, int64, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, 0, err
	}
	if err := require(p, auth.PermStaffRead); err != nil {
		return nil, 0, err
	}
	if !p.AllLocations() {
		f.ScopeLocationIDs = p.LocationIDs()
		if len(f.ScopeLocationIDs) == 0 {
			return []Staff{}, 0, nil
		}
	}
	rows, total, err := s.Store.list(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	out, err := s.hydrate(ctx, rows)
	return out, total, err
}

// Get returns one staff member if the caller may see them.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Staff, error) {
	p, err := principal(ctx)
	if err != nil {
		return Staff{}, err
	}
	if id != p.UserID {
		if err := require(p, auth.PermStaffRead); err != nil {
			return Staff{}, err
		}
	}
	st, err := s.load(ctx, id, false)
	if err != nil {
		return Staff{}, err
	}
	if id != p.UserID && !canSee(p, st) {
		return Staff{}, apperr.NotFound("Staff member")
	}
	return st, nil
}

func canSee(p *auth.Principal, st Staff) bool {
	if p.AllLocations() {
		return true
	}
	for _, l := range st.Locations {
		if p.CanAccessLocation(l.ID) {
			return true
		}
	}
	return false
}

func (s *Service) load(ctx context.Context, id uuid.UUID, forUpdate bool) (Staff, error) {
	r, err := s.Store.get(ctx, id, forUpdate)
	if err != nil {
		return Staff{}, err
	}
	if r == nil {
		return Staff{}, apperr.NotFound("Staff member")
	}
	out, err := s.hydrate(ctx, []userRow{*r})
	if err != nil {
		return Staff{}, err
	}
	return out[0], nil
}

func (s *Service) hydrate(ctx context.Context, rows []userRow) ([]Staff, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	roles, err := s.Store.rolesFor(ctx, ids)
	if err != nil {
		return nil, err
	}
	locs, err := s.Store.locationsFor(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]Staff, 0, len(rows))
	for _, r := range rows {
		st := Staff{
			ID: r.ID, FullName: r.FullName, Email: r.Email, PhoneNumber: r.PhoneNumber,
			IsActive: r.IsActive, MustChangePassword: r.MustChangePassword,
			Roles: roles[r.ID], Locations: []StaffLocation{}, LastLoginAt: r.LastLoginAt,
			DeactivatedAt: r.DeactivatedAt, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		}
		if st.Roles == nil {
			st.Roles = []auth.Role{}
		}
		for _, l := range locs[r.ID] {
			st.Locations = append(st.Locations, StaffLocation{ID: l.ID, Name: l.Name, Code: l.Code, Type: l.Type, IsActive: l.IsActive, IsPrimary: l.IsPrimary})
		}
		out = append(out, st)
	}
	return out, nil
}

type CreateInput struct {
	FullName          string      `json:"fullName"`
	Email             string      `json:"email"`
	PhoneNumber       *string     `json:"phoneNumber"`
	TemporaryPassword string      `json:"temporaryPassword"`
	Roles             []auth.Role `json:"roles"`
	LocationIDs       []uuid.UUID `json:"locationIds"`
	PrimaryLocationID *uuid.UUID  `json:"primaryLocationId"`
}

func normalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func validEmail(e string) bool {
	a, err := mail.ParseAddress(e)
	return err == nil && a.Address == e && len(e) <= 254
}

func trimOptional(v *string) *string {
	if v == nil {
		return nil
	}
	t := strings.TrimSpace(*v)
	if t == "" {
		return nil
	}
	return &t
}

// Create adds a staff member with a temporary password that must be changed
// at first sign-in.
func (s *Service) Create(ctx context.Context, in CreateInput) (Staff, error) {
	p, err := principal(ctx)
	if err != nil {
		return Staff{}, err
	}
	if err := require(p, auth.PermStaffManage); err != nil {
		return Staff{}, err
	}
	if err := require(p, auth.PermStaffAssignRole); err != nil {
		return Staff{}, err
	}
	in.FullName = strings.TrimSpace(in.FullName)
	in.Email = normalizeEmail(in.Email)
	in.PhoneNumber = trimOptional(in.PhoneNumber)
	fe := apperr.FieldErrors{}
	if in.FullName == "" || len(in.FullName) > 120 {
		fe.Add("fullName", "is required and must be at most 120 characters")
	}
	if !validEmail(in.Email) {
		fe.Add("email", "must be a valid email address")
	}
	if err := auth.ValidatePassword(in.TemporaryPassword); err != nil {
		fe.Add("temporaryPassword", err.Error())
	}
	if err := fe.Err(); err != nil {
		return Staff{}, err
	}

	var out Staff
	err = s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		if err := s.validateAssignments(ctx, in.Roles, in.LocationIDs, in.PrimaryLocationID); err != nil {
			return err
		}
		hash, err := s.Hasher.Hash(in.TemporaryPassword)
		if err != nil {
			return err
		}
		now := s.now()
		r := userRow{
			ID: uuid.Must(uuid.NewV7()), FullName: in.FullName, Email: in.Email, PhoneNumber: in.PhoneNumber,
			PasswordHash: hash, MustChangePassword: true, PasswordChangedAt: now, IsActive: true,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := s.Store.insert(ctx, &r); err != nil {
			if database.IsUnique(err) {
				return apperr.Conflict("email-taken", "A staff member with this email already exists.")
			}
			return err
		}
		if err := s.Store.replaceRoles(ctx, r.ID, dedupeRoles(in.Roles), &p.UserID, now); err != nil {
			return err
		}
		if err := s.Store.replaceLocations(ctx, r.ID, dedupeIDs(in.LocationIDs), primaryOrOnly(in.LocationIDs, in.PrimaryLocationID), &p.UserID, now); err != nil {
			return err
		}
		if out, err = s.load(ctx, r.ID, false); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "staff.created", EntityType: "user", EntityID: &r.ID, New: out})
	})
	return out, err
}

// validateAssignments enforces: at least one valid role; assigned locations
// exist and are active; the primary location is one of them; outlet roles
// need an outlet and factory roles need a factory (BR-06); non-Owner staff
// need at least one location.
func (s *Service) validateAssignments(ctx context.Context, roles []auth.Role, locIDs []uuid.UUID, primary *uuid.UUID) error {
	fe := apperr.FieldErrors{}
	if len(roles) == 0 {
		fe.Add("roles", "at least one role is required")
	}
	for _, r := range roles {
		if !r.Valid() {
			fe.Add("roles", "contains an unknown role: "+string(r))
		}
	}
	if primary != nil && !slices.Contains(locIDs, *primary) {
		fe.Add("primaryLocationId", "must be one of locationIds")
	}
	if err := fe.Err(); err != nil {
		return err
	}
	locs, err := s.Store.locationsByID(ctx, dedupeIDs(locIDs))
	if err != nil {
		return err
	}
	var hasOutlet, hasFactory bool
	for _, id := range locIDs {
		l, ok := locs[id]
		if !ok {
			fe.Add("locationIds", "contains an unknown location: "+id.String())
			continue
		}
		if !l.IsActive {
			fe.Add("locationIds", "contains an inactive location: "+l.Code)
		}
		hasOutlet = hasOutlet || l.Type == "Outlet"
		hasFactory = hasFactory || l.Type == "Factory"
	}
	isOwner := slices.Contains(roles, auth.RoleOwner)
	if !isOwner && len(locIDs) == 0 {
		fe.Add("locationIds", "staff without the Owner role need at least one location")
	}
	if (slices.Contains(roles, auth.RoleOutletManager) || slices.Contains(roles, auth.RoleOutletAttendant)) && !hasOutlet && !isOwner {
		fe.Add("locationIds", "outlet roles require at least one outlet location")
	}
	if (slices.Contains(roles, auth.RoleFactoryManager) || slices.Contains(roles, auth.RoleFactoryAttendant)) && !hasFactory && !isOwner {
		fe.Add("locationIds", "factory roles require the factory location")
	}
	return fe.Err()
}

type UpdateInput struct {
	FullName    *string `json:"fullName"`
	Email       *string `json:"email"`
	PhoneNumber *string `json:"phoneNumber"`
}

// Update changes profile fields.
func (s *Service) Update(ctx context.Context, id uuid.UUID, in UpdateInput) (Staff, error) {
	p, err := principal(ctx)
	if err != nil {
		return Staff{}, err
	}
	if err := require(p, auth.PermStaffManage); err != nil {
		return Staff{}, err
	}
	var out Staff
	err = s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		old, err := s.load(ctx, id, true)
		if err != nil {
			return err
		}
		r, err := s.Store.get(ctx, id, false)
		if err != nil {
			return err
		}
		fe := apperr.FieldErrors{}
		if in.FullName != nil {
			r.FullName = strings.TrimSpace(*in.FullName)
			if r.FullName == "" || len(r.FullName) > 120 {
				fe.Add("fullName", "is required and must be at most 120 characters")
			}
		}
		if in.Email != nil {
			r.Email = normalizeEmail(*in.Email)
			if !validEmail(r.Email) {
				fe.Add("email", "must be a valid email address")
			}
		}
		if in.PhoneNumber != nil {
			r.PhoneNumber = trimOptional(in.PhoneNumber)
		}
		if err := fe.Err(); err != nil {
			return err
		}
		r.UpdatedAt = s.now()
		if err := s.Store.update(ctx, r); err != nil {
			if database.IsUnique(err) {
				return apperr.Conflict("email-taken", "A staff member with this email already exists.")
			}
			return err
		}
		if out, err = s.load(ctx, id, false); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "staff.updated", EntityType: "user", EntityID: &id, Old: old, New: out})
	})
	return out, err
}

type ReasonInput struct {
	Reason string `json:"reason"`
}

func requireReason(reason string) (string, error) {
	r := strings.TrimSpace(reason)
	if r == "" || len(r) > 500 {
		return "", apperr.Validation("A reason is required.", map[string]string{"reason": "is required (max 500 characters)"})
	}
	return r, nil
}

// Deactivate blocks sign-in and revokes all sessions. The last active Owner
// cannot be deactivated, and nobody can deactivate themselves.
func (s *Service) Deactivate(ctx context.Context, id uuid.UUID, in ReasonInput) (Staff, error) {
	return s.setActive(ctx, id, false, in)
}

// Activate re-enables a deactivated staff member.
func (s *Service) Activate(ctx context.Context, id uuid.UUID, in ReasonInput) (Staff, error) {
	return s.setActive(ctx, id, true, in)
}

func (s *Service) setActive(ctx context.Context, id uuid.UUID, active bool, in ReasonInput) (Staff, error) {
	p, err := principal(ctx)
	if err != nil {
		return Staff{}, err
	}
	if err := require(p, auth.PermStaffManage); err != nil {
		return Staff{}, err
	}
	reason, err := requireReason(in.Reason)
	if err != nil {
		return Staff{}, err
	}
	if !active && id == p.UserID {
		return Staff{}, apperr.Conflict("cannot-deactivate-self", "You cannot deactivate your own account.")
	}
	var out Staff
	err = s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		owners, err := s.Store.lockActiveOwners(ctx)
		if err != nil {
			return err
		}
		r, err := s.Store.get(ctx, id, true)
		if err != nil {
			return err
		}
		if r == nil {
			return apperr.NotFound("Staff member")
		}
		if r.IsActive == active {
			return apperr.Conflict("no-change", map[bool]string{true: "Staff member is already active.", false: "Staff member is already inactive."}[active])
		}
		if !active && len(owners) == 1 && owners[0] == id {
			return apperr.Conflict("last-owner", "The last active Owner cannot be deactivated.")
		}
		now := s.now()
		r.IsActive = active
		r.UpdatedAt = now
		action := "staff.activated"
		if active {
			r.DeactivatedAt, r.DeactivatedBy = nil, nil
		} else {
			action = "staff.deactivated"
			r.DeactivatedAt, r.DeactivatedBy = &now, &p.UserID
			if _, err := s.Sessions.RevokeUserSessions(ctx, id, nil, "deactivated"); err != nil {
				return err
			}
		}
		if err := s.Store.update(ctx, r); err != nil {
			return err
		}
		if out, err = s.load(ctx, id, false); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: action, EntityType: "user", EntityID: &id,
			Old: map[string]bool{"isActive": !active}, New: map[string]bool{"isActive": active}, Reason: reason})
	})
	return out, err
}

type ResetPasswordInput struct {
	TemporaryPassword string `json:"temporaryPassword"`
	Reason            string `json:"reason"`
}

// ResetPassword sets a temporary password chosen by an administrator, forces
// a change at next sign-in and revokes the user's sessions.
func (s *Service) ResetPassword(ctx context.Context, id uuid.UUID, in ResetPasswordInput) error {
	p, err := principal(ctx)
	if err != nil {
		return err
	}
	if err := require(p, auth.PermStaffManage); err != nil {
		return err
	}
	if err := auth.ValidatePassword(in.TemporaryPassword); err != nil {
		return apperr.Validation("Invalid temporary password.", map[string]string{"temporaryPassword": err.Error()})
	}
	return s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		r, err := s.Store.get(ctx, id, true)
		if err != nil {
			return err
		}
		if r == nil {
			return apperr.NotFound("Staff member")
		}
		hash, err := s.Hasher.Hash(in.TemporaryPassword)
		if err != nil {
			return err
		}
		now := s.now()
		r.PasswordHash, r.MustChangePassword, r.PasswordChangedAt, r.UpdatedAt = hash, true, now, now
		if err := s.Store.update(ctx, r); err != nil {
			return err
		}
		if _, err := s.Sessions.RevokeUserSessions(ctx, id, nil, "password_reset"); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "staff.password_reset", EntityType: "user", EntityID: &id, Reason: strings.TrimSpace(in.Reason)})
	})
}

type RolesInput struct {
	Roles  []auth.Role `json:"roles"`
	Reason string      `json:"reason"`
}

// ReplaceRoles sets the user's roles. It refuses to remove the last active Owner.
func (s *Service) ReplaceRoles(ctx context.Context, id uuid.UUID, in RolesInput) (Staff, error) {
	p, err := principal(ctx)
	if err != nil {
		return Staff{}, err
	}
	if err := require(p, auth.PermStaffAssignRole); err != nil {
		return Staff{}, err
	}
	roles := dedupeRoles(in.Roles)
	var out Staff
	err = s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		owners, err := s.Store.lockActiveOwners(ctx)
		if err != nil {
			return err
		}
		old, err := s.load(ctx, id, true)
		if err != nil {
			return err
		}
		if err := s.validateAssignments(ctx, roles, locationIDs(old), primaryOf(old)); err != nil {
			return err
		}
		if slices.Contains(owners, id) && !slices.Contains(roles, auth.RoleOwner) && len(owners) == 1 {
			return apperr.Conflict("last-owner", "The last active Owner cannot lose the Owner role.")
		}
		if err := s.Store.replaceRoles(ctx, id, roles, &p.UserID, s.now()); err != nil {
			return err
		}
		if out, err = s.load(ctx, id, false); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "staff.roles_replaced", EntityType: "user", EntityID: &id,
			Old: old.Roles, New: out.Roles, Reason: strings.TrimSpace(in.Reason)})
	})
	return out, err
}

type LocationsInput struct {
	LocationIDs       []uuid.UUID `json:"locationIds"`
	PrimaryLocationID *uuid.UUID  `json:"primaryLocationId"`
	Reason            string      `json:"reason"`
}

// ReplaceLocations sets the locations a user may act in.
func (s *Service) ReplaceLocations(ctx context.Context, id uuid.UUID, in LocationsInput) (Staff, error) {
	p, err := principal(ctx)
	if err != nil {
		return Staff{}, err
	}
	if err := require(p, auth.PermStaffAssignRole); err != nil {
		return Staff{}, err
	}
	ids := dedupeIDs(in.LocationIDs)
	var out Staff
	err = s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		old, err := s.load(ctx, id, true)
		if err != nil {
			return err
		}
		if err := s.validateAssignments(ctx, old.Roles, ids, in.PrimaryLocationID); err != nil {
			return err
		}
		if err := s.Store.replaceLocations(ctx, id, ids, primaryOrOnly(ids, in.PrimaryLocationID), &p.UserID, s.now()); err != nil {
			return err
		}
		if out, err = s.load(ctx, id, false); err != nil {
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{Action: "staff.locations_replaced", EntityType: "user", EntityID: &id,
			Old: old.Locations, New: out.Locations, Reason: strings.TrimSpace(in.Reason)})
	})
	return out, err
}

// BootstrapOwner creates the first Owner when the users table is empty. It
// is a no-op otherwise. The password must be changed at first sign-in.
func (s *Service) BootstrapOwner(ctx context.Context, name, email, password string) (bool, error) {
	email = normalizeEmail(email)
	if !validEmail(email) {
		return false, apperr.Validation("BOOTSTRAP_ADMIN_EMAIL is not a valid email address.", nil)
	}
	if err := auth.ValidatePassword(password); err != nil {
		return false, apperr.Validation("BOOTSTRAP_ADMIN_PASSWORD "+err.Error(), nil)
	}
	created := false
	err := s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		n, err := s.Store.countUsers(ctx)
		if err != nil || n > 0 {
			return err
		}
		hash, err := s.Hasher.Hash(password)
		if err != nil {
			return err
		}
		now := s.now()
		r := userRow{ID: uuid.Must(uuid.NewV7()), FullName: strings.TrimSpace(name), Email: email, PasswordHash: hash,
			MustChangePassword: true, PasswordChangedAt: now, IsActive: true, CreatedAt: now, UpdatedAt: now}
		if r.FullName == "" {
			r.FullName = "Administrator"
		}
		if err := s.Store.insert(ctx, &r); err != nil {
			return err
		}
		if err := s.Store.replaceRoles(ctx, r.ID, []auth.Role{auth.RoleOwner}, nil, now); err != nil {
			return err
		}
		created = true
		return s.Audit.Record(ctx, audit.Entry{Action: "staff.bootstrap_owner", EntityType: "user", EntityID: &r.ID, ActorID: &r.ID,
			New: map[string]string{"email": email}})
	})
	return created, err
}

func dedupeRoles(in []auth.Role) []auth.Role {
	out := []auth.Role{}
	for _, r := range in {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func dedupeIDs(in []uuid.UUID) []uuid.UUID {
	out := []uuid.UUID{}
	for _, id := range in {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func primaryOrOnly(ids []uuid.UUID, primary *uuid.UUID) *uuid.UUID {
	if primary != nil {
		return primary
	}
	if u := dedupeIDs(ids); len(u) == 1 {
		return &u[0]
	}
	return nil
}

func locationIDs(st Staff) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(st.Locations))
	for _, l := range st.Locations {
		out = append(out, l.ID)
	}
	return out
}

func primaryOf(st Staff) *uuid.UUID {
	for _, l := range st.Locations {
		if l.IsPrimary {
			id := l.ID
			return &id
		}
	}
	return nil
}
