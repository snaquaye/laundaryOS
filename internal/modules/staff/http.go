package staff

import (
	"strconv"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/httpx"
)

// Routes mounts /staff and /roles.
func Routes(r fiber.Router, s *Service) {
	r.Get("/roles", func(c fiber.Ctx) error {
		type roleDTO struct {
			Name        auth.Role `json:"name"`
			Permissions []string  `json:"permissions"`
		}
		out := make([]roleDTO, 0, len(auth.AllRoles))
		for _, role := range auth.AllRoles {
			perms := []string{}
			for _, p := range auth.PermissionsFor([]auth.Role{role}) {
				perms = append(perms, string(p))
			}
			out = append(out, roleDTO{Name: role, Permissions: perms})
		}
		return httpx.OK(c, out, "")
	})

	g := r.Group("/staff")
	g.Get("/", func(c fiber.Ctx) error {
		p, err := httpx.ParsePage(c, "fullName", "email", "createdAt", "lastLoginAt")
		if err != nil {
			return err
		}
		f := ListFilter{Search: p.Search, SortBy: p.SortBy, Desc: p.SortDirection == "desc", Limit: p.Size, Offset: p.Offset()}
		fe := apperr.FieldErrors{}
		if v := c.Query("role"); v != "" {
			role := auth.Role(v)
			if !role.Valid() {
				fe.Add("role", "is not a known role")
			}
			f.Role = &role
		}
		if v := c.Query("locationId"); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				fe.Add("locationId", "must be a UUID")
			}
			f.LocationID = &id
		}
		if v := c.Query("isActive"); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				fe.Add("isActive", "must be true or false")
			}
			f.IsActive = &b
		}
		if err := fe.Err(); err != nil {
			return err
		}
		items, total, err := s.List(c.Context(), f)
		if err != nil {
			return err
		}
		return httpx.List(c, items, p, total)
	})
	g.Post("/", func(c fiber.Ctx) error {
		var in CreateInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		st, err := s.Create(c.Context(), in)
		if err != nil {
			return err
		}
		return httpx.Created(c, st, "Staff member created")
	})
	g.Get("/:id", withID(func(c fiber.Ctx, id uuid.UUID) error {
		st, err := s.Get(c.Context(), id)
		if err != nil {
			return err
		}
		return httpx.OK(c, st, "")
	}))
	g.Patch("/:id", withID(func(c fiber.Ctx, id uuid.UUID) error {
		var in UpdateInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		st, err := s.Update(c.Context(), id, in)
		if err != nil {
			return err
		}
		return httpx.OK(c, st, "Staff member updated")
	}))
	g.Post("/:id/deactivate", withID(func(c fiber.Ctx, id uuid.UUID) error {
		var in ReasonInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		st, err := s.Deactivate(c.Context(), id, in)
		if err != nil {
			return err
		}
		return httpx.OK(c, st, "Staff member deactivated")
	}))
	g.Post("/:id/activate", withID(func(c fiber.Ctx, id uuid.UUID) error {
		var in ReasonInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		st, err := s.Activate(c.Context(), id, in)
		if err != nil {
			return err
		}
		return httpx.OK(c, st, "Staff member activated")
	}))
	g.Post("/:id/reset-password", withID(func(c fiber.Ctx, id uuid.UUID) error {
		var in ResetPasswordInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		if err := s.ResetPassword(c.Context(), id, in); err != nil {
			return err
		}
		return httpx.OK(c, nil, "Password reset; the staff member must change it at next sign-in")
	}))
	g.Put("/:id/roles", withID(func(c fiber.Ctx, id uuid.UUID) error {
		var in RolesInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		st, err := s.ReplaceRoles(c.Context(), id, in)
		if err != nil {
			return err
		}
		return httpx.OK(c, st, "Roles updated")
	}))
	g.Put("/:id/locations", withID(func(c fiber.Ctx, id uuid.UUID) error {
		var in LocationsInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		st, err := s.ReplaceLocations(c.Context(), id, in)
		if err != nil {
			return err
		}
		return httpx.OK(c, st, "Locations updated")
	}))
}

func withID(h func(fiber.Ctx, uuid.UUID) error) fiber.Handler {
	return func(c fiber.Ctx) error {
		id, err := httpx.PathUUID(c, "id")
		if err != nil {
			return err
		}
		return h(c, id)
	}
}
