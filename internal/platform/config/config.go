// Package config loads runtime configuration from environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Env             string // development | production | test
	HTTPAddr        string
	DatabaseURL     string
	LogLevel        string
	LogFormat       string // json | text
	MigrateOnStart  bool
	CORSOrigins     []string
	TrustedProxies  []string
	BodyLimitBytes  int
	RequestTimeout  time.Duration
	ShutdownTimeout time.Duration

	SessionIdleTimeout time.Duration
	SessionMaxAge      time.Duration
	LoginRateLimit     int // attempts per minute per IP

	BcryptCost int

	// Optional first-run bootstrap: when no users exist, create an Owner.
	BootstrapAdminEmail    string
	BootstrapAdminPassword string
	BootstrapAdminName     string
}

func (c Config) IsProduction() bool { return c.Env == "production" }

// Load reads configuration from the environment and validates it.
func Load() (Config, error) {
	c := Config{
		Env:                    env("APP_ENV", "development"),
		HTTPAddr:               env("HTTP_ADDR", ":8080"),
		DatabaseURL:            env("DATABASE_URL", ""),
		LogLevel:               env("LOG_LEVEL", "info"),
		LogFormat:              env("LOG_FORMAT", "json"),
		CORSOrigins:            list(env("CORS_ALLOWED_ORIGINS", "")),
		TrustedProxies:         list(env("TRUSTED_PROXIES", "")),
		BootstrapAdminEmail:    strings.ToLower(strings.TrimSpace(env("BOOTSTRAP_ADMIN_EMAIL", ""))),
		BootstrapAdminPassword: env("BOOTSTRAP_ADMIN_PASSWORD", ""),
		BootstrapAdminName:     env("BOOTSTRAP_ADMIN_NAME", "Administrator"),
	}
	var errs []string
	c.MigrateOnStart = boolean("MIGRATE_ON_START", true, &errs)
	c.BodyLimitBytes = integer("HTTP_BODY_LIMIT_BYTES", 1<<20, &errs)
	c.RequestTimeout = duration("HTTP_REQUEST_TIMEOUT", 15*time.Second, &errs)
	c.ShutdownTimeout = duration("HTTP_SHUTDOWN_TIMEOUT", 20*time.Second, &errs)
	c.SessionIdleTimeout = duration("SESSION_IDLE_TIMEOUT", 2*time.Hour, &errs)
	c.SessionMaxAge = duration("SESSION_MAX_AGE", 24*time.Hour, &errs)
	c.LoginRateLimit = integer("LOGIN_RATE_LIMIT_PER_MINUTE", 10, &errs)
	c.BcryptCost = integer("BCRYPT_COST", 12, &errs)

	if c.DatabaseURL == "" {
		errs = append(errs, "DATABASE_URL is required")
	}
	if c.SessionIdleTimeout <= 0 || c.SessionMaxAge <= 0 || c.SessionIdleTimeout > c.SessionMaxAge {
		errs = append(errs, "SESSION_IDLE_TIMEOUT must be positive and not exceed SESSION_MAX_AGE")
	}
	if c.BcryptCost < 10 || c.BcryptCost > 15 {
		errs = append(errs, "BCRYPT_COST must be between 10 and 15")
	}
	if (c.BootstrapAdminEmail == "") != (c.BootstrapAdminPassword == "") {
		errs = append(errs, "BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must be set together")
	}
	if len(errs) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return c, nil
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func list(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func integer(key string, def int, errs *[]string) int {
	v := env(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, key+" must be an integer")
	}
	return n
}

func boolean(key string, def bool, errs *[]string) bool {
	v := env(key, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, key+" must be a boolean")
	}
	return b
}

func duration(key string, def time.Duration, errs *[]string) time.Duration {
	v := env(key, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, key+" must be a duration such as 30m or 12h")
	}
	return d
}
