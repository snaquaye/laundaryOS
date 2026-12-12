package audit

import (
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/httpx"
)

// Routes mounts GET /audit-logs (Owner / audit.read only).
func Routes(r fiber.Router, s *Store) {
	r.Get("/audit-logs", httpx.RequirePermission(auth.PermAuditRead), func(c fiber.Ctx) error {
		p, err := httpx.ParsePage(c, "createdAt")
		if err != nil {
			return err
		}
		f := Filter{EntityType: c.Query("entityType"), Limit: p.Size, Offset: p.Offset()}
		fe := apperr.FieldErrors{}
		if v := c.Query("entityId"); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				fe.Add("entityId", "must be a UUID")
			}
			f.EntityID = &id
		}
		if v := c.Query("userId"); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				fe.Add("userId", "must be a UUID")
			}
			f.UserID = &id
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
}
