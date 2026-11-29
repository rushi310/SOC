# Security Migration Design

> Status: design of Phase 18. **Implemented: step 2 of the rollout (RS256 accepted, JWKS published, Phase 19.7), see [JWT_KEYS.md](JWT_KEYS.md).**
> Everything else is design only; tokens are still issued with HS256.
> It must be approved and implemented before a second service may verify tokens.

## 1. Today
| Topic | Implementation | Why it does not fit several services |
|---|---|---|
| Signature | HS256, one secret (`JwtConfig`) | A service that can verify can also forge |
| Rotation | `JWT_SECRET_PREVIOUS`, no key id | Works, but every service needs the secret |
| Audience | None | A token for one service is valid everywhere |
| Revocation | `sv` compared with `users.security_version` (5 s cache) | Needs the `users` and `tenants` tables |
| Permissions | In the token | Fine |
| Tenant | `tid` claim, predicates, composite foreign keys | Foreign keys end at a service boundary |
| Background calls | In process | No caller identity |

## 2. Signing: RS256 with published keys
- Identity holds RSA private keys (3072 bit). Other services receive **only** the public keys, from
  `GET /.well-known/jwks.json` (no authentication, internal network and gateway, `Cache-Control: max-age=300`).
- Header: `alg=RS256`, `kid`. Claims: today's, plus `aud` (`cybersoc-api`), `nbf`.
- Verifiers accept **exactly** the configured algorithm per key type. An RS256 key must never be used as an HMAC secret
  (algorithm confusion); `none` is refused. A `kid` only selects among configured keys, never a URL or file.
- Private keys come from the environment's secret store as PKCS#8, never from the repository, never in logs; startup
  fails if a configured key cannot be parsed or is shorter than 2048 bit.

### Rollout (each step is one deployment and can be reverted)
| Step | Issue | Accept | Revert |
|---|---|---|---|
| 1 | HS256 | HS256 | |
| 2 | HS256 | HS256 + RS256 | Redeploy step 1 |
| 3 | **RS256** | HS256 + RS256 | Back to step 2; nobody is signed out |
| 4 | RS256 | RS256 (after ≥ 20 minutes, longer than the token lifetime plus clock skew) | Back to step 3 |

Refresh tokens are opaque and stored hashed, so sessions survive every step. The browser is not involved. `aud` is required
only from step 4.

### Key rotation
1. Publish the new public key; keep signing with the old one for at least the JWKS cache time (10 minutes).
2. Sign with the new key.
3. Remove the old public key after 20 minutes.

Planned: every 90 days. **Emergency** (private key leaked): remove the old key at once, shorten the verifiers' cache by a
forced refresh, and raise every `security_version` (this makes clients refresh; only removing the key stops forged tokens). All users need one refresh; services reject old tokens as soon as
their key cache refreshes (at most 5 minutes; verifiers refetch on an unknown `kid`, at most once per 30 s).

## 3. Session revocation
Source of truth stays `users.security_version` and the tenant status, in Identity. Other services read a copy.

| Element | Design |
|---|---|
| Store | Redis key `sv:{userId}` = version, user active, tenant active. TTL 1 hour, refreshed on read-through |
| Write | Identity updates the database and appends `session.invalidated` to the outbox in one transaction; a consumer writes Redis. A version may only increase (compare-and-set), so late or duplicate events are harmless |
| Fast path | After commit Identity also writes Redis directly; the outbox repairs a failed write |
| Read | Local cache (5 s, as today) → Redis → Identity internal endpoint |
| Redis down | Identity endpoint with a 300 ms timeout and circuit breaker |
| Both down | **Refuse (503, not 401)**, so the browser does not sign out. No fallback to "signature is valid" |
| Delay | At most the 5 s local cache after Redis is written; the outbox interval (1 s) plus that if the direct write failed |

Tests required: revoke during a Redis outage; old event after a new one; Redis flushed; clock skew; suspended tenant;
Identity restarted; the present `SecurityHardeningIT` scenarios against two services.

## 4. Service-to-service identity
| Call | Credential |
|---|---|
| On behalf of a user | The user's access token is forwarded unchanged. The called service repeats signature, audience, session, permission and tenant checks |
| Background (events, schedules) | A token signed by Identity for the service: `sub=service:playbook`, `aud=<callee>`, explicit `scope`, lifetime 5 minutes, **`tid` for exactly one tenant** |

A background caller cannot ask for an arbitrary tenant: Identity issues `tid` only for a scope registered to that service,
and the issue is audited. Plain headers such as `X-Tenant-Id` are never trusted, and the gateway strips them.
Events carry the tenant from the producer's verified context; consumers write only to that tenant. Network policies limit
who can reach whom, but are not the only control.

## 5. Tenant isolation without foreign keys
Thirteen cross-service foreign keys (and 61 to `users`) will disappear at service boundaries, most of which include `tenant_id`.

| Layer | Control |
|---|---|
| Write | Linking a foreign record calls its owner with the user's token; unknown and other-tenant ids answer alike (404). The reference is stored with `tenant_id` |
| Read | The tenant predicate stays in every query; details of foreign records come from the owner or from a local copy keyed by (`tenant_id`, id) |
| Database | One schema and **login role per service**, no grants on other schemas. The audit table's role may only insert and select, which also closes today's gap that the application role owns the table |
| Row-level security | Added per extracted schema: policy `tenant_id = current_setting('app.tenant_id')::uuid`, set with `SET LOCAL` in each transaction, `FORCE ROW LEVEL SECURITY`. Jobs that span tenants use a separate, audited role. Needs a performance test and care with connection pooling |
| Events | Tenant in the key and envelope; a consumer rejects a payload whose tenant differs |
| Detection | Nightly reconciliation of references against their owners; every mismatch is an alert |
| Tests | `TenantIsolationIT` and the endpoint sweep run per service; a two-tenant test for every internal endpoint and consumer |

Thirteen foreign keys between tenant tables omit the tenant; five of them matter most (`alerts.assignee_id`, `alerts.integration_id`, `incidents.assignee_id`,
`audit_logs.actor_user_id`, `password_tokens.created_by`). They should become composite in a separate, tested migration.

## 6. Authorization
Permissions stay in the token and are enforced in each service with `@PreAuthorize`. Identity owns the registry; a service
declares its permissions in a manifest, checked in CI against the registry. Role changes keep using `sv`. A test limits the
token to 8 KB for a user with every permission (the header limit is 16 KB).

## 7. Order of work and gates
1. Accept RS256 (step 2), behind configuration; tests for algorithm confusion, unknown `kid`, wrong audience.
2. Database roles on a copy of the database; then audit insert-only.
3. `session.invalidated` through the outbox; Redis copy, written but not yet read.
4. Compare Redis with the database for a week; then let a second service read it.
5. Issue RS256 (steps 3 and 4).
6. Service tokens. 7. Row-level security with the first extracted schema.

No extraction before 1–6 are done and the security tests pass on two running services.

## 8. Open decisions
| Question | Recommendation |
|---|---|
| Where the private key lives on one host | Docker secret file; cloud: KMS-backed secret |
| RS256 or ES256 | RS256 (widest support); revisit if token size matters |
| Redis persistence | None: it is a cache and can be rebuilt |
| Token lifetime | Keep 15 minutes |
