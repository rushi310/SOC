# CyberSOC Enterprise: Database Schema

PostgreSQL 16, database `cybersoc_db`. Flyway owns the schema (`cybersoc-api/src/main/resources/db/migration`).
Synthetic demo data lives in `db/seed` and is applied only in the `local` and `test` profiles.

## Conventions
- Primary keys: `UUID DEFAULT gen_random_uuid()`.
- Every tenant-owned table has `tenant_id UUID NOT NULL REFERENCES tenants(id)` and every query filters by it.
  The tenant always comes from the authenticated JWT (`tid` claim), never from a request parameter.
- `TIMESTAMPTZ` for every timestamp (stored in UTC). `created_at` and `updated_at` on mutable tables.
- Enumerations are `VARCHAR` + `CHECK` constraints (readable, easy to extend in a migration).
- Optimistic locking: a `version BIGINT` column on rows that users edit concurrently.
- Human-friendly references (`ALT-000123`, `INC-000045`) come from a sequence via a generated column.

## ER diagram (Batch 2)

```
tenants 1───* users *───* roles *───* permissions
   │            │  (user_roles)   (role_permissions)
   │            ├──* refresh_sessions        (rotation family, hashed tokens)
   │            └──* audit_logs (actor)
   └──* audit_logs
```

## Migrations

| Version | File | Contents |
|---|---|---|
| V1 | `V1__create_tenants.sql` | `tenants` |
| V2 | `V2__identity_and_access.sql` | `users`, `roles`, `permissions`, `user_roles`, `role_permissions`, `refresh_sessions`, `audit_logs`, role/permission catalogue |

| Seed (local/test only) | Contents |
|---|---|
| `R__01_demo_tenant.sql` | Demo tenant `enterprise-soc` |
| `R__02_demo_users.sql` | One synthetic user per role + extra analysts (BCrypt hashes) |

## Tables

### Identity and access (V2)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `users` | `tenant_id`, `email`, `display_name`, `password_hash` (BCrypt), `status`, `failed_login_attempts`, `locked_until`, `last_login_at`, `version` | `UNIQUE (lower(email))`; `status IN (ACTIVE, DISABLED)`; `failed_login_attempts >= 0`; index `(tenant_id)` |
| `roles` | `code`, `name`, `description` | `UNIQUE (code)` |
| `permissions` | `code` (e.g. `alerts.read`), `description` | `UNIQUE (code)`; `code ~ '^[a-z]+\.[a-z]+$'` |
| `user_roles` | `user_id`, `role_id` | PK both; cascade on user delete |
| `role_permissions` | `role_id`, `permission_id` | PK both |
| `refresh_sessions` | `user_id`, `family_id`, `token_hash` (SHA-256 hex), `expires_at`, `absolute_expires_at`, `revoked_at`, `revoked_reason`, `replaced_by_id`, `ip_address`, `user_agent` | `UNIQUE (token_hash)`; `revoked_reason IN (ROTATED, LOGOUT, REUSE_DETECTED, USER_DISABLED)`; indexes `(user_id)`, `(family_id)` |
| `audit_logs` | `tenant_id`, `actor_user_id`, `actor_email`, `action`, `outcome`, `target_type`, `target_id`, `ip_address`, `user_agent`, `trace_id`, `details JSONB`, `created_at` | `outcome IN (SUCCESS, FAILURE)`; index `(tenant_id, created_at DESC)`; append-only by convention |

**Refresh token rotation:** each login starts a *family*. Every refresh revokes the presented row
(`ROTATED`, `replaced_by_id` → new row) and inserts a new row in the same family. Presenting an already-rotated
token outside the 10-second grace window means it was stolen or replayed, so every active row of that family
is revoked (`REUSE_DETECTED`). `absolute_expires_at` caps the whole family (30 days) whatever the rotation.

### Role → permission matrix (seeded by V2)
| Permission | Owner | Manager | Tier 1 | Tier 2 | Hunter | Detection Eng. | TI Analyst | Auditor |
|---|---|---|---|---|---|---|---|---|
| dashboard.read | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| alerts.read | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| alerts.assign | ✔ | ✔ | ✔ | ✔ | | | | |
| alerts.close | ✔ | ✔ | ✔ | ✔ | | | | |
| incidents.read | ✔ | ✔ | ✔ | ✔ | ✔ | | ✔ | ✔ |
| incidents.update | ✔ | ✔ | | ✔ | | | | |
| incidents.contain | ✔ | ✔ | | ✔ | | | | |
| investigations.read | ✔ | ✔ | | ✔ | ✔ | | ✔ | ✔ |
| intel.read | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| playbooks.approve | ✔ | ✔ | | | | | | |
| detections.deploy | ✔ | | | | | ✔ | | |
| users.manage | ✔ | ✔ | | | | | | |
| audit.read | ✔ | ✔ | | | | | | ✔ |
