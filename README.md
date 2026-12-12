# LaundryOS

Internal operations system for a laundry business with two customer-facing
outlets and one central processing factory. One Go API and one PostgreSQL
database serve the Next.js web app and the React Native phone and tablet apps
(spec v1.4).

This repository currently contains the **backend foundation (Milestone 1 /
Phase 0)**: Go Fiber modular monolith, LiteORM on PostgreSQL, versioned SQL
migrations, staff authentication, roles, location-scoped authorization, audit
log, OpenAPI 3.1 contract and Docker Compose.

## Quick start

```sh
cp .env.example .env          # set BOOTSTRAP_ADMIN_* for the first run
docker compose up --build -d
curl localhost:8080/readyz
curl -X POST localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"ChangeMe2026"}'
```

The bootstrap Owner must change the password (`POST /api/v1/auth/change-password`)
before any other endpoint is available. Then create locations and staff.

Without Docker: run PostgreSQL 16, set `DATABASE_URL`, then `make run`.

## Layout

```
cmd/laundryos-api/        entrypoint: serve (default), migrate, version
internal/app/             wiring of modules into the Fiber app
internal/platform/
  config/                 environment configuration
  database/               LiteORM connection, unit of work, migration runner
  httpx/                  envelopes, RFC 9457 problems, pagination, middleware
  auth/                   roles, permissions, principal, passwords, tokens
  observability/          slog setup with redaction
internal/modules/
  identity/               login, logout, sessions, /auth/me, change password
  staff/                  staff lifecycle, roles and location assignments
  locations/              outlets and factory
  audit/                  append-only audit log
db/migrations/            versioned SQL (golang-migrate file format)
api/openapi.yaml          OpenAPI 3.1 contract (served at /api/v1/openapi.yaml)
docs/                     design decisions
```

Later modules (customers, services, orders, transfers, processing, quality,
payments, collections, reporting, devices) slot into `internal/modules/` the
same way: handler → service (authorization + rules) → repository (LiteORM).
`apps/web`, `apps/mobile` and `packages/api-client` will live alongside.

## Tests

```sh
make test               # unit tests; PostgreSQL tests are skipped
make test-integration   # needs PostgreSQL; set TEST_DATABASE_URL if not the default
make openapi-lint
```

Integration tests cover the LiteORM capability checks the spec asks for, the
migration runner, and HTTP flows for login, temporary passwords, location
authorization, staff lifecycle and audit. A contract test fails if a route is
missing from `api/openapi.yaml`.

See [docs/foundation-decisions.md](docs/foundation-decisions.md) for the auth
scheme, LiteORM findings and open questions.
