// Package locations manages outlet and factory configuration (spec 3.1,
// 7.3). Locations are records, not hard-coded: the initial deployment has two
// outlets and one central factory.
package locations

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/modules/audit"
	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

type Type string

const (
	TypeOutlet  Type = "Outlet"
	TypeFactory Type = "Factory"
)

func (t Type) Valid() bool { return t == TypeOutlet || t == TypeFactory }

// Location is the module's domain/DTO shape.
type Location struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Type      Type      `json:"type"`
	Address   *string   `json:"address"`
	Phone     *string   `json:"phone"`
	IsActive  bool      `json:"isActive"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ListFilter narrows location lists.
type ListFilter struct {
	Search   string
	Type     *Type
	IsActive *bool
	// IDs restricts results to these ids when non-nil (location scoping).
	IDs    []uuid.UUID
	SortBy string
	Desc   bool
	Limit  int
	Offset int
}

// Repository is the persistence port; the LiteORM implementation is in store.go.
type Repository interface {
	List(ctx context.Context, f ListFilter) ([]Location, int64, error)
	Get(ctx context.Context, id uuid.UUID) (Location, error)
	Insert(ctx context.Context, l *Location) error
	Update(ctx context.Context, l *Location) error
}

type Service struct {
	Repo  Repository
	Tx    database.TxRunner
	Audit audit.Recorder
	Now   func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// List returns the locations visible to the caller.
func (s *Service) List(ctx context.Context, f ListFilter) ([]Location, int64, error) {
	p := auth.FromContext(ctx)
	if p == nil {
		return nil, 0, apperr.Unauthorized("authentication-required", "Authentication required.")
	}
	if !p.AllLocations() {
		f.IDs = p.LocationIDs()
		if len(f.IDs) == 0 {
			return []Location{}, 0, nil
		}
	}
	return s.Repo.List(ctx, f)
}

// Get returns one location the caller may access.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Location, error) {
	if err := requireLocationAccess(ctx, id); err != nil {
		return Location{}, err
	}
	return s.get(ctx, id)
}

func (s *Service) get(ctx context.Context, id uuid.UUID) (Location, error) {
	l, err := s.Repo.Get(ctx, id)
	if database.IsNotFound(err) {
		return Location{}, apperr.NotFound("Location")
	}
	return l, err
}

func requireLocationAccess(ctx context.Context, id uuid.UUID) error {
	p := auth.FromContext(ctx)
	if p == nil {
		return apperr.Unauthorized("authentication-required", "Authentication required.")
	}
	if !p.CanAccessLocation(id) {
		return apperr.Forbidden("location-forbidden", "You do not have access to this location.")
	}
	return nil
}

type CreateInput struct {
	Name    string  `json:"name"`
	Code    string  `json:"code"`
	Type    Type    `json:"type"`
	Address *string `json:"address"`
	Phone   *string `json:"phone"`
}

var codePattern = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,15}$`)

func (in *CreateInput) normalize() error {
	in.Name = strings.TrimSpace(in.Name)
	in.Code = strings.ToUpper(strings.TrimSpace(in.Code))
	in.Address = trimOptional(in.Address)
	in.Phone = trimOptional(in.Phone)
	fe := apperr.FieldErrors{}
	if in.Name == "" || len(in.Name) > 120 {
		fe.Add("name", "is required and must be at most 120 characters")
	}
	if !codePattern.MatchString(in.Code) {
		fe.Add("code", "must be 1-16 characters: A-Z, 0-9, '-' or '_'")
	}
	if !in.Type.Valid() {
		fe.Add("type", "must be Outlet or Factory")
	}
	return fe.Err()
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

// Create adds a location (locations.manage).
func (s *Service) Create(ctx context.Context, in CreateInput) (Location, error) {
	if err := requirePermission(ctx, auth.PermLocationsManage); err != nil {
		return Location{}, err
	}
	if err := in.normalize(); err != nil {
		return Location{}, err
	}
	now := s.now()
	l := Location{
		ID: uuid.Must(uuid.NewV7()), Name: in.Name, Code: in.Code, Type: in.Type,
		Address: in.Address, Phone: in.Phone, IsActive: true, CreatedAt: now, UpdatedAt: now,
	}
	err := s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		if err := s.Repo.Insert(ctx, &l); err != nil {
			if database.IsUnique(err) {
				return apperr.Conflict("location-code-taken", "A location with this code already exists.")
			}
			return err
		}
		return s.Audit.Record(ctx, audit.Entry{
			Action: "location.created", EntityType: "location", EntityID: &l.ID, LocationID: &l.ID, New: l,
		})
	})
	return l, err
}

type UpdateInput struct {
	Name     *string `json:"name"`
	Code     *string `json:"code"`
	Address  *string `json:"address"`
	Phone    *string `json:"phone"`
	IsActive *bool   `json:"isActive"`
	Reason   string  `json:"reason"`
}

// Update changes permitted fields. Type is immutable once created because
// later milestones attach custody and workflow rules to it.
func (s *Service) Update(ctx context.Context, id uuid.UUID, in UpdateInput) (Location, error) {
	if err := requirePermission(ctx, auth.PermLocationsManage); err != nil {
		return Location{}, err
	}
	var out Location
	err := s.Tx.RunInTx(ctx, func(ctx context.Context) error {
		old, err := s.get(ctx, id)
		if err != nil {
			return err
		}
		l := old
		fe := apperr.FieldErrors{}
		if in.Name != nil {
			l.Name = strings.TrimSpace(*in.Name)
			if l.Name == "" || len(l.Name) > 120 {
				fe.Add("name", "is required and must be at most 120 characters")
			}
		}
		if in.Code != nil {
			l.Code = strings.ToUpper(strings.TrimSpace(*in.Code))
			if !codePattern.MatchString(l.Code) {
				fe.Add("code", "must be 1-16 characters: A-Z, 0-9, '-' or '_'")
			}
		}
		if in.Address != nil {
			l.Address = trimOptional(in.Address)
		}
		if in.Phone != nil {
			l.Phone = trimOptional(in.Phone)
		}
		action := "location.updated"
		if in.IsActive != nil && *in.IsActive != l.IsActive {
			l.IsActive = *in.IsActive
			if !l.IsActive {
				action = "location.deactivated"
				if strings.TrimSpace(in.Reason) == "" {
					fe.Add("reason", "is required when deactivating a location")
				}
			}
		}
		if err := fe.Err(); err != nil {
			return err
		}
		l.UpdatedAt = s.now()
		if err := s.Repo.Update(ctx, &l); err != nil {
			if database.IsUnique(err) {
				return apperr.Conflict("location-code-taken", "A location with this code already exists.")
			}
			return err
		}
		out = l
		return s.Audit.Record(ctx, audit.Entry{
			Action: action, EntityType: "location", EntityID: &l.ID, LocationID: &l.ID,
			Old: old, New: l, Reason: strings.TrimSpace(in.Reason),
		})
	})
	return out, err
}

func requirePermission(ctx context.Context, perm auth.Permission) error {
	p := auth.FromContext(ctx)
	if p == nil {
		return apperr.Unauthorized("authentication-required", "Authentication required.")
	}
	if !p.Can(perm) {
		return apperr.Forbidden("permission-denied", "You do not have permission to perform this action.")
	}
	return nil
}
