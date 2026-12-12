package httpx

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
)

// LocationHeader selects the active location for a request. The server
// validates it against the authenticated user's location assignments.
const LocationHeader = "X-Location-Id"

// RequestID returns the request id assigned by the requestid middleware.
func RequestID(c fiber.Ctx) string { return requestid.FromContext(c) }

// RequestContext derives the transport-independent context.Context used by
// use cases: it carries a timeout so database work is cancelled when the
// request budget is exhausted.
func RequestContext(timeout time.Duration) fiber.Handler {
	return func(c fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		c.SetContext(ctx)
		return c.Next()
	}
}

// AccessLog writes one structured line per request. It never logs bodies,
// headers or tokens.
func AccessLog(logger *slog.Logger) fiber.Handler {
	return func(c fiber.Ctx) error {
		start := time.Now()
		err := c.Next()
		status := c.Response().StatusCode()
		if err != nil {
			// The error handler runs after us; approximate the status for the log line.
			if ae, ok := apperr.As(err); ok {
				status = kindStatus[ae.Kind]
			} else if fe, ok := err.(*fiber.Error); ok {
				status = fe.Code
			} else {
				status = fiber.StatusInternalServerError
			}
		}
		attrs := []any{
			"request_id", RequestID(c),
			"method", c.Method(),
			"path", c.Path(),
			"status", status,
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", c.IP(),
		}
		if p := auth.FromContext(c.Context()); p != nil {
			attrs = append(attrs, "user_id", p.UserID.String())
		}
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		}
		logger.Log(c.Context(), level, "http_request", attrs...)
		return err
	}
}

// Authenticator validates a bearer token and returns the principal.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (*auth.Principal, error)
	// LookupActiveLocation returns an active location by id, for principals
	// that may act in locations they are not explicitly assigned to.
	LookupActiveLocation(ctx context.Context, id uuid.UUID) (*auth.LocationAccess, error)
}

// Authenticate requires a valid bearer session token, resolves the active
// location from X-Location-Id (or the user's default), and attaches the
// principal to the request context.
func Authenticate(a Authenticator) fiber.Handler {
	return func(c fiber.Ctx) error {
		token, ok := bearerToken(c.Get(fiber.HeaderAuthorization))
		if !ok {
			return apperr.Unauthorized("authentication-required", "A valid bearer token is required.")
		}
		p, err := a.Authenticate(c.Context(), token)
		if err != nil {
			return err
		}
		p.ClientIP = c.IP()
		p.RequestID = RequestID(c)
		if err := resolveLocation(c.Context(), a, p, c.Get(LocationHeader)); err != nil {
			return err
		}
		c.SetContext(auth.WithPrincipal(c.Context(), p))
		return c.Next()
	}
}

func bearerToken(h string) (string, bool) {
	scheme, token, found := strings.Cut(h, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func resolveLocation(ctx context.Context, a Authenticator, p *auth.Principal, header string) error {
	header = strings.TrimSpace(header)
	if header == "" {
		p.ActiveLocation = p.DefaultLocation()
		return nil
	}
	id, err := uuid.Parse(header)
	if err != nil {
		return apperr.Validation("Invalid location context.", map[string]string{LocationHeader: "must be a UUID"})
	}
	for i := range p.Locations {
		if p.Locations[i].ID == id {
			p.ActiveLocation = &p.Locations[i]
			return nil
		}
	}
	// Owners may act in any location, but it must exist and be active.
	if p.AllLocations() {
		loc, err := a.LookupActiveLocation(ctx, id)
		if err != nil {
			return err
		}
		if loc != nil {
			p.ActiveLocation = loc
			return nil
		}
	}
	return apperr.Forbidden("location-forbidden", "You do not have access to the requested location.")
}

// RequirePasswordCurrent blocks every route except the allow-listed ones while
// the user must change a temporary password.
func RequirePasswordCurrent() fiber.Handler {
	return func(c fiber.Ctx) error {
		p := auth.FromContext(c.Context())
		if p != nil && p.MustChangePassword {
			return apperr.Forbidden("password-change-required", "You must change your temporary password before continuing.")
		}
		return c.Next()
	}
}

// RequirePermission rejects principals that lack perm.
func RequirePermission(perm auth.Permission) fiber.Handler {
	return func(c fiber.Ctx) error {
		p := auth.FromContext(c.Context())
		if p == nil {
			return apperr.Unauthorized("authentication-required", "A valid bearer token is required.")
		}
		if !p.Can(perm) {
			return apperr.Forbidden("permission-denied", "You do not have permission to perform this action.")
		}
		return c.Next()
	}
}
