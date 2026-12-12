package identity

import (
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/limiter"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/httpx"
)

// PublicRoutes mounts unauthenticated endpoints (login).
func PublicRoutes(r fiber.Router, s *Service, loginPerMinute int) {
	r.Post("/auth/login", limiter.New(limiter.Config{
		Max:        loginPerMinute,
		Expiration: time.Minute,
		LimitReached: func(c fiber.Ctx) error {
			return &apperr.Error{Kind: apperr.KindTooManyRequests, Code: "too-many-login-attempts",
				Detail: "Too many sign-in attempts. Please wait a minute and try again."}
		},
	}), func(c fiber.Ctx) error {
		var in LoginInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		res, err := s.Login(c.Context(), in, LoginMeta{IP: c.IP(), UserAgent: c.Get(fiber.HeaderUserAgent), RequestID: httpx.RequestID(c)})
		if err != nil {
			return err
		}
		c.Set(fiber.HeaderCacheControl, "no-store")
		return httpx.OK(c, res, "Signed in")
	})
}

// SessionRoutes mounts authenticated endpoints that stay reachable while a
// temporary password must be changed.
func SessionRoutes(r fiber.Router, s *Service) {
	r.Post("/auth/logout", func(c fiber.Ctx) error {
		if err := s.Logout(c.Context()); err != nil {
			return err
		}
		return httpx.OK(c, nil, "Signed out")
	})
	r.Get("/auth/me", func(c fiber.Ctx) error {
		return httpx.OK(c, MeFromPrincipal(auth.FromContext(c.Context())), "")
	})
	r.Post("/auth/change-password", func(c fiber.Ctx) error {
		var in ChangePasswordInput
		if err := httpx.Decode(c, &in); err != nil {
			return err
		}
		if err := s.ChangePassword(c.Context(), in); err != nil {
			return err
		}
		return httpx.OK(c, nil, "Password changed")
	})
}
