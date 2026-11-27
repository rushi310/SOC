-- V1: Tenant foundation.
-- Every business table added in later phases (users, alerts, incidents ...) carries a
-- tenant_id foreign key to this table. That is how data isolation between organisations works.
-- gen_random_uuid() is built into PostgreSQL 13+.

CREATE TABLE tenants (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        VARCHAR(63)  NOT NULL,
    name        VARCHAR(200) NOT NULL,
    status      VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT uq_tenants_slug        UNIQUE (slug),
    CONSTRAINT ck_tenants_slug_format CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    CONSTRAINT ck_tenants_status      CHECK (status IN ('ACTIVE', 'SUSPENDED'))
);

COMMENT ON TABLE tenants IS 'Customer organisations. Root of tenant-level data isolation.';
