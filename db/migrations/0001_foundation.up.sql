-- Milestone 1 / Phase 0 foundation: staff identity, roles, locations,
-- location access, authenticated sessions and the audit log.
-- Conventions (spec 6.1): UUID keys, TIMESTAMPTZ in UTC, explicit constraints.

CREATE TABLE users (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name            TEXT        NOT NULL CHECK (btrim(full_name) <> ''),
    email                TEXT        NOT NULL CHECK (email = lower(btrim(email)) AND email <> ''),
    phone_number         TEXT        NULL,
    password_hash        TEXT        NOT NULL,
    must_change_password BOOLEAN     NOT NULL DEFAULT false,
    password_changed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    is_active            BOOLEAN     NOT NULL DEFAULT true,
    deactivated_at       TIMESTAMPTZ NULL,
    deactivated_by       UUID        NULL REFERENCES users (id),
    last_login_at        TIMESTAMPTZ NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_email_key UNIQUE (email),
    CONSTRAINT users_deactivation_consistent CHECK (is_active OR deactivated_at IS NOT NULL)
);

CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    CONSTRAINT roles_name_key UNIQUE (name)
);

-- Role names are referenced by the permission matrix in code
-- (internal/platform/auth/permissions.go); keep them in sync.
INSERT INTO roles (name, description) VALUES
    ('Owner',            'Owner / Administrator: all locations, staff, configuration, financials, audit and overrides'),
    ('OutletManager',    'Manages an assigned outlet: staff, orders, garments, transfers, receipts, collections, reports'),
    ('OutletAttendant',  'Registers customers, orders and garments, records payments, prepares transfers, records collections'),
    ('FactoryManager',   'Receives garments, manages the factory queue, assigns tasks, supervises processing, QC and dispatch'),
    ('FactoryAttendant', 'Works on assigned factory tasks and submits garments for QC; cannot self-assign');

CREATE TABLE user_roles (
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id     UUID        NOT NULL REFERENCES roles (id),
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    assigned_by UUID        NULL REFERENCES users (id),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX user_roles_role_idx ON user_roles (role_id);

CREATE TABLE locations (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT        NOT NULL CHECK (btrim(name) <> ''),
    code       TEXT        NOT NULL CHECK (code ~ '^[A-Z0-9][A-Z0-9_-]{0,15}$'),
    type       TEXT        NOT NULL CHECK (type IN ('Outlet', 'Factory')),
    address    TEXT        NULL,
    phone      TEXT        NULL,
    is_active  BOOLEAN     NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT locations_code_key UNIQUE (code)
);
CREATE INDEX locations_type_idx ON locations (type) WHERE is_active;

CREATE TABLE location_users (
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    location_id UUID        NOT NULL REFERENCES locations (id),
    is_primary  BOOLEAN     NOT NULL DEFAULT false,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    assigned_by UUID        NULL REFERENCES users (id),
    PRIMARY KEY (user_id, location_id)
);
CREATE INDEX location_users_location_idx ON location_users (location_id);
-- At most one primary location per user.
CREATE UNIQUE INDEX location_users_one_primary_idx ON location_users (user_id) WHERE is_primary;

-- Server-side sessions. Only a SHA-256 hash of the opaque bearer token is
-- stored, so a database leak does not leak usable tokens. Sessions can be
-- revoked immediately (logout, deactivation, password reset, device suspension).
CREATE TABLE auth_sessions (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash     BYTEA       NOT NULL,
    client_type    TEXT        NOT NULL DEFAULT 'web' CHECK (client_type IN ('web', 'mobile', 'tablet', 'other')),
    ip_address     TEXT        NULL,
    user_agent     TEXT        NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ NULL,
    revoked_reason TEXT        NULL,
    CONSTRAINT auth_sessions_token_hash_key UNIQUE (token_hash),
    CONSTRAINT auth_sessions_expiry_after_creation CHECK (expires_at > created_at)
);
CREATE INDEX auth_sessions_user_active_idx ON auth_sessions (user_id) WHERE revoked_at IS NULL;

-- Audit log: who changed what (distinct from garment domain histories).
CREATE TABLE audit_logs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID        NULL REFERENCES users (id),
    location_id UUID        NULL REFERENCES locations (id),
    action      TEXT        NOT NULL CHECK (btrim(action) <> ''),
    entity_type TEXT        NOT NULL CHECK (btrim(entity_type) <> ''),
    entity_id   UUID        NULL,
    old_values  JSONB       NULL,
    new_values  JSONB       NULL,
    reason      TEXT        NULL,
    request_id  TEXT        NULL,
    ip_address  TEXT        NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_entity_idx ON audit_logs (entity_type, entity_id, created_at DESC);
CREATE INDEX audit_logs_created_idx ON audit_logs (created_at DESC);
CREATE INDEX audit_logs_user_idx ON audit_logs (user_id, created_at DESC);

-- Audit entries are append-only.
CREATE FUNCTION audit_logs_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only' USING ERRCODE = 'check_violation';
END;
$$;

CREATE TRIGGER audit_logs_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
