package locations

import (
	"strconv"

	"github.com/gofiber/fiber/v3"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/httpx"
)

// Routes mounts /locations endpoints. Handlers only decode and map; the
// service enforces authorization and rules.
func Routes(r fiber.Router, s *Service) {
	g := r.Group("/locations")
	g.Get("/", httpx.RequirePermission(auth.PermLocationsRead), func(c fiber.Ctx) error {
		p, err := httpx.ParsePage(c, "name", "code", "type", "createdAt")
		if err != nil {
			return err
		}
		f := ListFilter{Search: p.Search, SortBy: p.SortBy, Desc: p.SortDirection == "desc", Limit: p.Size, Offset: p.Offset()}
		fe := apperr.FieldErrors{}
		if v := c.Query("type"); v != "" {
			t := Type(v)
			if !t.Valid() {
				fe.Add("type", "must be Outlet or Factory")
			}
			f.Type = &t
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
		l, err := s.Create(c.Context(), in)
		if err != nil {
			return err
		}
		return httpx.Created(c, l, "Location created")
	})
	g.Get("/:id", func(c fiber.Ctx) error {
		id, err := httpx.PathUUID(c, "id")
		if err != nil {
			return err
		}
		l, err := s.Get(c.Context(), id)
		if err != nil {
			return err
		}
		return httpx.OK(c, l, "")
	})
	g.Patch("/:id", func(c fiber.Ctx) error {
		id, err := httpx.PathUUID(c, "id")
		if err != nil {
			return err
		}
		var in UpdateInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		l, err := s.Update(c.Context(), id, in)
		if err != nil {
			return err
		}
		return httpx.OK(c, l, "Location updated")
	})
}
