# Foundation decisions (Milestone 1)

## Authentication: opaque server-side session tokens

The spec leaves the scheme open. Default chosen:

- `POST /auth/login` returns a random 256-bit bearer token (`los_…`). Only its
  SHA-256 hash is stored, in `auth_sessions`.
- Every request looks the session up, so revocation is immediate: logout,
  deactivation, admin password reset and password change (other sessions)
  all revoke. Phase 3 device suspension will revoke the same way, which
  satisfies v1.4 §3.4 ("a suspended device cannot continue using valid sessions").
- Idle timeout (`SESSION_IDLE_TIMEOUT`, default 2h) and absolute lifetime
  (`SESSION_MAX_AGE`, default 24h). `last_seen_at` is written at most once a minute.
- Same identity on web, phone and tablet (`clientType` is recorded per session).
- Passwords: bcrypt (`golang.org/x/crypto`), cost 12, 10–72 bytes with a
  letter and a digit. Unknown emails still pay a bcrypt compare to equalise timing.
- New and reset accounts get a temporary password; until it is changed only
  `/auth/me`, `/auth/logout` and `/auth/change-password` work.
- Login is rate limited per IP (`LOGIN_RATE_LIMIT_PER_MINUTE`, in-memory;
  fine for one API instance).

Why not JWT: revocation and device suspension need a server lookup anyway, and
at this scale (three locations) one indexed query per request is cheap.
Clients: the Next.js app should hold the token server-side (httpOnly cookie on
its own domain, BFF style); React Native keeps it in platform secure storage.

## Authorization

- Permissions are derived from roles in code (`internal/platform/auth/permissions.go`).
  Milestone 1 matrix: Owner has everything; Outlet/Factory managers can read
  staff in their locations; everyone can read their own locations.
- Location scope is separate from permissions: non-Owners only see and act on
  their assigned, active locations. Owners may act in any active location.
- `X-Location-Id` selects the active location per request and is validated
  server-side; without it the user's primary location is used. A client can
  never widen its access by changing this value.
- Staff and role management is Owner-only for now, to avoid privilege
  escalation by managers. Easy to relax later if outlet managers should manage
  their own attendants.
- Outlet roles require an outlet assignment and factory roles require the
  factory (supports BR-06). The last active Owner cannot be deactivated or lose
  the Owner role (row-locked to be race-safe).

## LiteORM verification (spec §10.5, §14.2)

Package: `liteorm.org` v0.14.0 + `liteorm.org/dialect/postgres` v0.14.0
(Apache-2.0, pre-1.0, pgx/v5 underneath). Requires Go 1.25+.

Verified against PostgreSQL 16 in `internal/platform/database/liteorm_capabilities_test.go`:

| Capability | Result |
| --- | --- |
| UUID primary/foreign keys (`google/uuid`) | Works |
| NUMERIC(12,2) money (`shopspring/decimal`) | Works, exact; DB rounds extra scale, so round in app |
| TIMESTAMPTZ / UTC, NULL scanning | Works |
| One transaction across several repositories, rollback | Works (`Session` is either DB or tx) |
| Row locks (`FOR UPDATE`, `SKIP LOCKED`) | Works |
| Normalised errors (unique, check, FK, no rows) | Works |
| Context cancellation / timeouts | Works |
| Migrations | Runner reads golang-migrate files but runs statements one by one and can leave a dirty ledger. We run the whole batch in one transaction with an advisory lock instead (PostgreSQL has transactional DDL). |

Notes: UUID and decimal support is not documented; it works because pgx
handles those types natively, so the tests guard against regressions on
upgrade. Builder `Where` uses `?` placeholders; `query.Raw` passes SQL straight
to pgx and uses `$1`. Pin the version, and since it is pre-1.0, review the
changelog before upgrading.

Unit of work: use cases call `TxRunner.RunInTx(ctx, fn)`; repositories call
`database.Session(ctx, db)` and automatically join the transaction. Use cases
never import LiteORM.

## Not in this milestone

- Device registration endpoints and table (Phase 3); the session design is ready for them.
- Idempotency keys (needed from payments/transfers onwards).
- Self-service "forgot password" (needs email/SMS); admins reset passwords instead.
