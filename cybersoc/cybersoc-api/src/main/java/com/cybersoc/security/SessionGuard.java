package com.cybersoc.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Makes access-token revocation immediate.
 *
 * <p>Access tokens carry the user's permissions so requests need no role lookup, but that alone means a role change,
 * a disabled account or a stolen session would keep working until the token expires (15 minutes). Every token
 * therefore also carries {@code users.security_version} ("sv"). Changes that must end access at once call one of the
 * {@code invalidate*} methods, which increment it; {@link #check} refuses a token whose version differs, whose user is
 * no longer active, or whose tenant is suspended. The browser then refreshes once and receives a token with the
 * current permissions, or is signed out if its session was revoked.
 *
 * <p>The state is cached per user for {@code cybersoc.security.session-check-ttl} (default 5 s): on the instance that
 * made the change the cache entry is dropped when the transaction commits, so the effect is immediate there; other
 * instances notice within the TTL. One indexed primary-key lookup per user per TTL is the whole cost.
 */
@Component
public class SessionGuard {

    private static final Logger log = LoggerFactory.getLogger(SessionGuard.class);
    private static final int MAX_CACHED_USERS = 50_000;

    /** Why a token was refused; the code is logged, the client only sees 401. */
    public enum Refusal { STALE_PERMISSIONS, USER_INACTIVE, TENANT_SUSPENDED, UNKNOWN_USER }

    record State(UUID tenantId, long securityVersion, boolean userActive, boolean tenantActive, Instant loadedAt) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final Clock clock;
    private final Duration ttl;
    private final ConcurrentHashMap<UUID, State> cache = new ConcurrentHashMap<>();

    public SessionGuard(NamedParameterJdbcTemplate jdbc, Clock clock,
                        @Value("${cybersoc.security.session-check-ttl:5s}") Duration ttl) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.ttl = ttl;
    }

    /** The version to embed in a new access token (read inside the issuing transaction). */
    public long currentVersion(UUID userId) {
        Long version = jdbc.queryForObject("SELECT security_version FROM users WHERE id = :id",
                new MapSqlParameterSource("id", userId), Long.class);
        return version == null ? 0 : version;
    }

    /** Empty when the token may be used; otherwise why not. */
    public Optional<Refusal> check(UUID userId, UUID tenantId, long tokenVersion) {
        State state = state(userId, tenantId);
        if (state != null && tokenVersion > state.securityVersion()) {
            // Either another instance raised the version and this cache is behind, or it was made up: ask the database.
            state = load(userId, tenantId);
        }
        if (state == null) {
            return Optional.of(Refusal.UNKNOWN_USER);
        }
        if (!state.userActive()) {
            return Optional.of(Refusal.USER_INACTIVE);
        }
        if (!state.tenantActive()) {
            return Optional.of(Refusal.TENANT_SUSPENDED);
        }
        if (tokenVersion != state.securityVersion()) {
            return Optional.of(Refusal.STALE_PERMISSIONS);
        }
        return Optional.empty();
    }

    // ---- invalidation -------------------------------------------------------------------------------------------

    /** Ends every access token of one user (role change, disable, password, sign-out, token theft). */
    public void invalidateUser(UUID userId) {
        int n = jdbc.update("UPDATE users SET security_version = security_version + 1 WHERE id = :id",
                new MapSqlParameterSource("id", userId));
        evictAfterCommit(List.of(userId));
        log.debug("Security version bumped for user {} ({} row)", userId, n);
    }

    /** Ends the access tokens of everyone holding a role whose permissions changed or which was deleted. */
    public void invalidateRoleHolders(UUID roleId) {
        List<UUID> ids = jdbc.queryForList("""
                UPDATE users SET security_version = security_version + 1
                 WHERE id IN (SELECT user_id FROM user_roles WHERE role_id = :roleId)
                RETURNING id""", new MapSqlParameterSource("roleId", roleId), UUID.class);
        evictAfterCommit(ids);
    }

    /** Ends the access tokens of a whole tenant (suspension). */
    public void invalidateTenant(UUID tenantId) {
        List<UUID> ids = jdbc.queryForList("""
                UPDATE users SET security_version = security_version + 1 WHERE tenant_id = :tenantId RETURNING id""",
                new MapSqlParameterSource("tenantId", tenantId), UUID.class);
        evictAfterCommit(ids);
    }

    // ---- cache --------------------------------------------------------------------------------------------------

    private State state(UUID userId, UUID tenantId) {
        State cached = cache.get(userId);
        // The tenant is part of the match: a cached user never vouches for a token that names another tenant.
        if (cached != null && cached.tenantId().equals(tenantId) && clock.instant().isBefore(cached.loadedAt().plus(ttl))) {
            return cached;
        }
        return load(userId, tenantId);
    }

    private State load(UUID userId, UUID tenantId) {
        Instant now = clock.instant();
        State loaded = jdbc.query("""
                SELECT u.security_version, u.status = 'ACTIVE' AS user_active,
                       (t.status = 'ACTIVE' AND t.suspended_at IS NULL) AS tenant_active
                  FROM users u JOIN tenants t ON t.id = u.tenant_id
                 WHERE u.id = :userId AND u.tenant_id = :tenantId""",
                new MapSqlParameterSource("userId", userId).addValue("tenantId", tenantId),
                (rs, i) -> new State(tenantId, rs.getLong(1), rs.getBoolean(2), rs.getBoolean(3), now))
                .stream().findFirst().orElse(null);
        if (loaded != null) {
            if (cache.size() >= MAX_CACHED_USERS) {
                cache.clear();
            }
            cache.put(userId, loaded);
        }
        return loaded;
    }

    private void evictAfterCommit(Collection<UUID> userIds) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            // Evicting before commit would let a concurrent request re-cache the old version for a whole TTL.
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCompletion(int status) {
                    userIds.forEach(cache::remove);
                }
            });
        } else {
            userIds.forEach(cache::remove);
        }
    }

    /** Test hook: forget every cached state. */
    void clear() {
        cache.clear();
    }
}
