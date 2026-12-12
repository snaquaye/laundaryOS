// Command laundryos-api runs the LaundryOS HTTP API.
//
//	laundryos-api            start the server (default; migrates first when MIGRATE_ON_START=true)
//	laundryos-api migrate    apply pending migrations and exit
//	laundryos-api version    print the schema version and exit
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/snaquaye/laundaryOS/db"
	"github.com/snaquaye/laundaryOS/internal/app"
	"github.com/snaquaye/laundaryOS/internal/platform/config"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
	"github.com/snaquaye/laundaryOS/internal/platform/observability"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "laundryos-api:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := observability.NewLogger(os.Stdout, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := database.Open(ctx, cfg.DatabaseURL, logger.With("component", "liteorm"))
	if err != nil {
		return err
	}
	defer conn.Close()

	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "migrate":
		n, err := database.Migrate(ctx, conn, db.Migrations())
		if err != nil {
			return err
		}
		logger.Info("migrations applied", "count", n)
		return nil
	case "version":
		v, dirty, err := database.MigrationVersion(ctx, conn)
		if err != nil {
			return err
		}
		fmt.Printf("schema version %d (dirty=%v)\n", v, dirty)
		return nil
	case "serve":
	default:
		return fmt.Errorf("unknown command %q (want serve, migrate or version)", cmd)
	}

	if cfg.MigrateOnStart {
		n, err := database.Migrate(ctx, conn, db.Migrations())
		if err != nil {
			return err
		}
		logger.Info("migrations applied", "count", n)
	}

	a := app.New(cfg, conn, logger)
	if cfg.BootstrapAdminEmail != "" {
		created, err := a.Staff.BootstrapOwner(ctx, cfg.BootstrapAdminName, cfg.BootstrapAdminEmail, cfg.BootstrapAdminPassword)
		if err != nil {
			return fmt.Errorf("bootstrap owner: %w", err)
		}
		if created {
			logger.Warn("bootstrap Owner account created; sign in and change the password", "email", cfg.BootstrapAdminEmail)
		}
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		errCh <- a.Fiber.Listen(cfg.HTTPAddr, fiberListenConfig())
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := a.Fiber.ShutdownWithContext(shutdownCtx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
