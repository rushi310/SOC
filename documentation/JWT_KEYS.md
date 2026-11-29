# Access-Token Keys (HS256 and RS256)

> Status: Phase 19.7. The API **issues HS256 only** and **accepts HS256 and RS256**. RS256 is off until public keys are configured.
> Issuing RS256 is a later step and needs its own approval (Review B in [PHASE_19_PLAN.md](PHASE_19_PLAN.md)).

## How a token is verified
```mermaid
flowchart LR
  T[Bearer token] --> H{alg in header}
  H -- RS256 --> K{kid configured<br/>and not revoked?}
  K -- no --> R[401]
  K -- yes --> P[that one RSA public key]
  H -- anything else --> S["HS256: JWT_SECRET,<br/>then JWT_SECRET_PREVIOUS"]
  P --> C[expiry, issuer, tenant, audience]
  S --> C2[expiry, issuer, tenant]
  C --> G[SessionGuard: user, tenant, security version]
  C2 --> G
  G --> A[permissions per endpoint]
```

| Rule | RS256 | HS256 (unchanged) |
|---|---|---|
| Key | Chosen by `kid`, exactly one, no other is tried | `JWT_SECRET`, then `JWT_SECRET_PREVIOUS` |
| Missing or unknown `kid` | 401 | `kid` is ignored (issued tokens have none) |
| Expiry | Required | Checked |
| `aud` | Optional; if present it must contain `cybersoc-api` | Not checked |
| `typ` | `JWT` or absent | Not checked |
| Issuer, `tid`, `sv`, user, tenant, permissions | Same | Same |
| Any other algorithm, `none` | 401 | 401 |

- **Algorithm confusion:** each verifier is bound to one algorithm and one kind of key. A public key never serves as an HMAC secret.
- **Keys in tokens** (`jwk`, `jku`, `x5u`, `x5c`) are never used; nothing is fetched.
- **Security version:** must be *equal* to the user's current one. Until 19.6 only older ones were refused, so whoever had a signing key could make
  up a high version that survived every sign-out.
- **Tenant:** the cached session state belongs to a user *and* tenant; a token naming another tenant is refused.
- **Answers** are the same for every refused token (401 `UNAUTHENTICATED`; `TOKEN_EXPIRED` for expired ones). Tokens, key ids of unknown keys
  and key material are never logged.

## Configuration
| Variable | Content |
|---|---|
| `JWT_RSA_PUBLIC_KEYS` | Comma-separated RSA **public** keys (Base64 of the DER form), at most 5. Empty: RS256 is refused |
| `JWT_REVOKED_KIDS` | Comma-separated key ids that are never accepted or published, even if their key is listed |
| `JWT_SECRET`, `JWT_SECRET_PREVIOUS` | HS256, as before |

The application **never holds a private RSA key**. `kid` is the RFC 7638 thumbprint, computed from the key, so it cannot be mistyped, shared by
two keys, or reused for another key; a revoked key cannot return under another name.

**The start fails** (nothing is accepted by accident) on: a private key, fewer than 2048 or more than 8192 bits, an unsafe exponent, an unreadable
value, a non-RSA key, a duplicate, more than 5 keys, a revoked id that is not a valid key id. The message names the position, never the value.

**Protect `JWT_RSA_PUBLIC_KEYS` like a secret.** Public keys are not confidential, but whoever can *add* one can forge tokens for every user. It belongs in
the secret store (Compose: `.env.prod`; Kubernetes: the External Secret), with the same write permissions as `JWT_SECRET`.

## Public keys: `GET /.well-known/jwks.json`
| | |
|---|---|
| Content | RFC 7517: `kty`, `n`, `e`, `kid`, `use=sig`, `alg=RS256` per accepted key. `{"keys":[]}` without keys |
| Access | API port, no sign-in, GET only. Not routed by Nginx (404) or the ingress: internal network only |
| Caching | `Cache-Control: max-age=300, public` |
| Limit | 120 requests per minute and client, per instance (429) |
| Not published | Revoked or removed keys, the HS256 secret (it must stay symmetric and private) |

It is not part of the product API, so the OpenAPI document keeps its 255 operations. A verifying service must use a **fixed, configured** address on the
internal network (TLS or network policy in production), accept `RS256` only, keep keys at most 5 minutes, refetch on an unknown `kid` at most once per 30 s,
and refuse tokens when it has no trusted keys. A hostile JWKS answer would equal a forged key.

## Generate a key pair
On a trusted machine, outside the repository (`*.pem`, `*.key`, `*.p8`, `*.der` are git-ignored as a second line of defence):
```bash
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /secure/jwt-signing.pem     # private: secret store only
openssl pkey -in /secure/jwt-signing.pem -pubout -outform DER | base64 -w0                   # public: JWT_RSA_PUBLIC_KEYS
```
Until RS256 is issued, no private key is needed outside tests. The `kid` is in the start log (`RS256 verification keys: [...]`) and in the JWKS.

## Rotation (no interruption)
| Step | `JWT_RSA_PUBLIC_KEYS` | Signs (a later phase) | Wait |
|---|---|---|---|
| 1 | old | old | |
| 2 Publish | old, **new** | old | 10 minutes on **all** instances (twice the cache time) |
| 3 Switch | old, new | **new** | 20 minutes (15 min lifetime, clock skew, reserve) |
| 4 Retire | **new** | new | |

Every step is a rolling restart; keys are read at start only. Refresh tokens are opaque and independent of keys: nobody is signed out. If an instance
does not start, the others keep the previous set: correct the value. Planned every 90 days.

## Emergency revocation
**RS256 private key leaked or suspected**
1. Put its `kid` into `JWT_REVOKED_KIDS` and restart all instances. This wins over the key list. *Only refusing the key stops forged tokens.*
2. Check: the JWKS no longer shows it on any instance; the start log warns `Revoked RS256 keys are still configured`; `cybersoc_access_tokens_total{alg="RS256",result="unknown_key"}`
   counts attempts.
3. Other verifiers follow within 5 minutes, or at once after a restart.
4. Add and switch to a new key (steps 2 and 3 above, without waiting). Access tokens of the old key end; browsers refresh silently.
5. Remove the key from the list; **keep the `kid` revoked**.
6. Look for misuse: audit entries since the suspected time. If a signed-in account may have been taken over, revoke its sessions.

**`JWT_SECRET` leaked:** replace it **without** `JWT_SECRET_PREVIOUS` and restart all instances. Browsers refresh once. Refresh tokens do not depend on it.

**A foreign key was added to `JWT_RSA_PUBLIC_KEYS`:** as for a leaked key (note its `kid` from the JWKS first), then find who could write the configuration.

**Switch RS256 off:** empty `JWT_RSA_PUBLIC_KEYS` and restart. HS256 users notice nothing.

Raising security versions ("sign out everywhere") does **not** stop someone who holds a key: they can read or guess the next version. Refuse the key first.

## Rollback
To the previous image: HS256 tokens and refresh cookies keep working in both directions (verified); it ignores the RS256 variables. There is no migration.

## Monitoring
`cybersoc_access_tokens_total{alg="HS256|RS256|other", result="accepted|refused|unknown_key"}`. Expect no `RS256` at all while only HS256 is issued:
alert on any `RS256` with `accepted` that nobody planned, and on a rise of `refused` or `unknown_key`.
