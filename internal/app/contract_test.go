package app_test

import (
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/snaquaye/laundaryOS/api"
	"github.com/snaquaye/laundaryOS/internal/app"
	"github.com/snaquaye/laundaryOS/internal/platform/config"
)

// TestRoutesAreDocumented keeps the OpenAPI contract in step with the router:
// every /api/v1 route must be documented with the same method.
func TestRoutesAreDocumented(t *testing.T) {
	cfg := config.Config{BodyLimitBytes: 1 << 20, RequestTimeout: time.Second, SessionIdleTimeout: time.Hour, SessionMaxAge: time.Hour, LoginRateLimit: 10, BcryptCost: 4}
	a := app.New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	spec := string(api.OpenAPI)
	documented := map[string]bool{}
	var current string
	pathRe := regexp.MustCompile(`^  (/[^:]*):\s*$`)
	opRe := regexp.MustCompile(`^    (get|post|put|patch|delete):`)
	for _, line := range strings.Split(spec, "\n") {
		if m := pathRe.FindStringSubmatch(line); m != nil {
			current = m[1]
			continue
		}
		if m := opRe.FindStringSubmatch(line); m != nil && current != "" {
			documented[strings.ToUpper(m[1])+" "+current] = true
		}
	}
	param := regexp.MustCompile(`:(\w+)`)
	seen := 0
	for _, r := range a.Fiber.GetRoutes(true) {
		if !strings.HasPrefix(r.Path, "/api/v1/") || r.Path == "/api/v1/openapi.yaml" || r.Method == "HEAD" {
			continue
		}
		p := param.ReplaceAllString(strings.TrimSuffix(strings.TrimPrefix(r.Path, "/api/v1"), "/"), "{$1}")
		key := r.Method + " " + p
		seen++
		if !documented[key] {
			t.Errorf("route %s is not documented in api/openapi.yaml", key)
		}
	}
	if seen < 19 {
		t.Fatalf("expected at least 19 API routes, found %d", seen)
	}
}
