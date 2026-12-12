// Package app wires modules into the Fiber application.
package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"liteorm.org"

	"github.com/snaquaye/laundaryOS/api"
	"github.com/snaquaye/laundaryOS/internal/modules/audit"
	"github.com/snaquaye/laundaryOS/internal/modules/identity"
	"github.com/snaquaye/laundaryOS/internal/modules/locations"
	"github.com/snaquaye/laundaryOS/internal/modules/staff"
	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/config"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
	"github.com/snaquaye/laundaryOS/internal/platform/httpx"
)

// App holds the wired services, exposed for the CLI and tests.
type App struct {
	Fiber     *fiber.App
	DB        *liteorm.DB
	Identity  *identity.Service
	Staff     *staff.Service
	Locations *locations.Service
	Audit     *audit.Store
}

// New builds the application around an open database.
func New(cfg config.Config, db *liteorm.DB, logger *slog.Logger) *App {
	tx := database.Runner{DB: db}
	auditStore := &audit.Store{DB: db}
	hasher := auth.PasswordHasher{Cost: cfg.BcryptCost}
	identityStore := &identity.Store{DB: db}

	idSvc := &identity.Service{
		Store: identityStore, Tx: tx, Audit: auditStore, Hasher: hasher,
		Cfg: identity.Config{IdleTimeout: cfg.SessionIdleTimeout, MaxAge: cfg.SessionMaxAge, TouchInterval: time.Minute},
	}
	staffSvc := &staff.Service{Store: &staff.Store{DB: db}, Tx: tx, Audit: auditStore, Hasher: hasher, Sessions: identityStore}
	locSvc := &locations.Service{Repo: &locations.Store{DB: db}, Tx: tx, Audit: auditStore}

	fcfg := fiber.Config{
		AppName:      "LaundryOS API",
		BodyLimit:    cfg.BodyLimitBytes,
		ReadTimeout:  cfg.RequestTimeout,
		WriteTimeout: cfg.RequestTimeout,
		IdleTimeout:  60 * time.Second,
		ErrorHandler: httpx.ErrorHandler(logger),
	}
	if len(cfg.TrustedProxies) > 0 {
		fcfg.TrustProxy = true
		fcfg.ProxyHeader = fiber.HeaderXForwardedFor
		fcfg.TrustProxyConfig = fiber.TrustProxyConfig{Proxies: cfg.TrustedProxies}
	}
	f := fiber.New(fcfg)

	f.Use(requestid.New())
	f.Use(httpx.RequestContext(cfg.RequestTimeout))
	f.Use(httpx.AccessLog(logger))
	f.Use(recover.New(recover.Config{EnableStackTrace: !cfg.IsProduction()}))
	f.Use(helmet.New())
	if len(cfg.CORSOrigins) > 0 {
		f.Use(cors.New(cors.Config{
			AllowOrigins:  cfg.CORSOrigins,
			AllowHeaders:  []string{fiber.HeaderAuthorization, fiber.HeaderContentType, httpx.LocationHeader, "Idempotency-Key", fiber.HeaderXRequestID},
			ExposeHeaders: []string{fiber.HeaderXRequestID},
			MaxAge:        600,
		}))
	}

	// Liveness: the process is up. Readiness: the database answers and the
	// schema is migrated and clean.
	f.Get("/healthz", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})
	f.Get("/readyz", func(c fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.Context(), 2*time.Second)
		defer cancel()
		if err := database.Ping(ctx, db); err != nil {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"status": "unavailable", "database": "unreachable"})
		}
		v, dirty, err := database.MigrationVersion(ctx, db)
		if err != nil || dirty || v == 0 {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"status": "unavailable", "database": "schema not migrated"})
		}
		return c.JSON(fiber.Map{"status": "ok", "schemaVersion": v})
	})

	v1 := f.Group("/api/v1")
	v1.Get("/openapi.yaml", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "application/yaml")
		return c.Send(api.OpenAPI)
	})
	identity.PublicRoutes(v1, idSvc, cfg.LoginRateLimit)

	authed := v1.Group("", httpx.Authenticate(idSvc))
	identity.SessionRoutes(authed, idSvc)

	// Everything below requires a current (non-temporary) password.
	protected := authed.Group("", httpx.RequirePasswordCurrent())
	staff.Routes(protected, staffSvc)
	locations.Routes(protected, locSvc)
	audit.Routes(protected, auditStore)

	f.Use(func(c fiber.Ctx) error {
		return fiber.NewError(fiber.StatusNotFound, "No route matches "+c.Method()+" "+c.Path())
	})

	return &App{Fiber: f, DB: db, Identity: idSvc, Staff: staffSvc, Locations: locSvc, Audit: auditStore}
}
