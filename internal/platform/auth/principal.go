package auth

import (
	"context"
	"slices"

	"github.com/google/uuid"
)

// LocationAccess is one location the principal may act in.
type LocationAccess struct {
	ID        uuid.UUID
	Name      string
	Code      string
	Type      string // Outlet | Factory
	IsPrimary bool
}

// Principal is the authenticated actor for a request. It is derived on the
// server from the session token; no part of it is accepted from the client
// except the choice of active location, which is validated against Locations.
type Principal struct {
	UserID             uuid.UUID
	SessionID          uuid.UUID
	FullName           string
	Email              string
	Roles              []Role
	Permissions        []Permission
	Locations          []LocationAccess // explicitly assigned locations
	ActiveLocation     *LocationAccess  // validated location context for this request
	MustChangePassword bool
	ClientIP           string
	RequestID          string
}

func (p *Principal) HasRole(r Role) bool { return slices.Contains(p.Roles, r) }

func (p *Principal) Can(perm Permission) bool { return slices.Contains(p.Permissions, perm) }

// AllLocations reports whether the principal may see every location.
func (p *Principal) AllLocations() bool { return p.Can(PermAllLocations) }

// CanAccessLocation reports whether the principal may act on records of loc.
func (p *Principal) CanAccessLocation(loc uuid.UUID) bool {
	if p.AllLocations() {
		return true
	}
	return slices.ContainsFunc(p.Locations, func(l LocationAccess) bool { return l.ID == loc })
}

// LocationIDs returns the explicitly assigned location ids.
func (p *Principal) LocationIDs() []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(p.Locations))
	for _, l := range p.Locations {
		ids = append(ids, l.ID)
	}
	return ids
}

// DefaultLocation returns the primary location, or the only one.
func (p *Principal) DefaultLocation() *LocationAccess {
	for i := range p.Locations {
		if p.Locations[i].IsPrimary {
			return &p.Locations[i]
		}
	}
	if len(p.Locations) == 1 {
		return &p.Locations[0]
	}
	return nil
}

type principalKey struct{}

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the principal for ctx, or nil when unauthenticated.
func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}
