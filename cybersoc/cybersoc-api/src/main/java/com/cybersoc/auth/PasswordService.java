package com.cybersoc.auth;

import com.cybersoc.security.SessionGuard;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog.Outcome;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.tenant.TenantDirectory;
import com.cybersoc.user.User;
import com.cybersoc.user.UserRepository;
import com.cybersoc.user.UserStatus;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Passwords without e-mail delivery: an administrator issues a one-time link (activation for invited users, reset for
 * others) and hands it over; the user opens it and chooses a password. Tokens are 256-bit random, stored only as
 * SHA-256, single-use, expire (72 h activation, 24 h reset) and supersede earlier links of the same user. Setting a
 * password signs the account out everywhere. Users can also change their own password (current one required).
 */
@Service
public class PasswordService {

    public enum Purpose { ACTIVATION, RESET }

    /** The raw token: returned once to the administrator, never stored or logged. */
    public record IssuedLink(String token, Purpose purpose, Instant expiresAt) {

        @Override
        public String toString() {
            return "IssuedLink[token=***, purpose=" + purpose + ", expiresAt=" + expiresAt + "]";
        }
    }

    public record TokenInfo(String email, String displayName, Purpose purpose, Instant expiresAt, int minLength) {}

    private record TokenRow(UUID id, UUID userId, Purpose purpose, Instant expiresAt, Instant usedAt, Instant revokedAt) {}

    static final Duration ACTIVATION_TTL = Duration.ofHours(72);
    static final Duration RESET_TTL = Duration.ofHours(24);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final NamedParameterJdbcTemplate jdbc;
    private final UserRepository users;
    private final RefreshSessionRepository sessions;
    private final TenantDirectory tenants;
    private final PasswordEncoder encoder;
    private final AuditService audit;
    private final Clock clock;
    private final SessionGuard sessionGuard;

    @SuppressWarnings("java:S107")
    public PasswordService(NamedParameterJdbcTemplate jdbc, UserRepository users, RefreshSessionRepository sessions,
                           TenantDirectory tenants, PasswordEncoder encoder, AuditService audit, Clock clock,
                           SessionGuard sessionGuard) {
        this.sessionGuard = sessionGuard;
        this.jdbc = jdbc;
        this.users = users;
        this.sessions = sessions;
        this.tenants = tenants;
        this.encoder = encoder;
        this.audit = audit;
        this.clock = clock;
    }

    /** Issues a new link for the user, revoking any earlier unused one. Joins the caller's transaction. */
    @Transactional
    public IssuedLink issue(User user, Purpose purpose, UUID createdBy) {
        Instant now = clock.instant();
        jdbc.update("UPDATE password_tokens SET revoked_at = :now WHERE user_id = :userId AND used_at IS NULL AND revoked_at IS NULL",
                new MapSqlParameterSource("userId", user.getId()).addValue("now", ts(now)));
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant expires = now.plus(purpose == Purpose.ACTIVATION ? ACTIVATION_TTL : RESET_TTL);
        jdbc.update("""
                INSERT INTO password_tokens (tenant_id, user_id, purpose, token_hash, expires_at, created_by, created_at)
                VALUES (:tenantId, :userId, :purpose, :hash, :expires, :by, :now)
                """, new MapSqlParameterSource("tenantId", user.getTenantId()).addValue("userId", user.getId())
                .addValue("purpose", purpose.name()).addValue("hash", TokenService.hash(token)).addValue("expires", ts(expires))
                .addValue("by", createdBy).addValue("now", ts(now)));
        return new IssuedLink(token, purpose, expires);
    }

    /** What the reset page shows before the user chooses a password. Any problem is the same generic error. */
    @Transactional(readOnly = true)
    public TokenInfo inspect(String token) {
        TokenRow row = usable(find(token, false));
        User user = users.findById(row.userId()).orElseThrow(PasswordService::invalidToken);
        return new TokenInfo(user.getEmail(), user.getDisplayName(), row.purpose(), row.expiresAt(),
                tenants.passwordMinLength(user.getTenantId()));
    }

    @Transactional
    public void reset(String token, String newPassword, ClientInfo client) {
        TokenRow row = usable(find(token, true));
        User user = users.findById(row.userId()).orElseThrow(PasswordService::invalidToken);
        if (user.getStatus() == UserStatus.DISABLED || !tenants.isActive(user.getTenantId())) {
            throw invalidToken();
        }
        PasswordPolicy.validate(newPassword, tenants.passwordMinLength(user.getTenantId()), user.getEmail());
        Instant now = clock.instant();
        user.changePassword(encoder.encode(newPassword), now);
        users.flush();
        jdbc.update("UPDATE password_tokens SET used_at = :now WHERE id = :id",
                new MapSqlParameterSource("id", row.id()).addValue("now", ts(now)));
        int revoked = sessions.revokeAllForUser(user.getId(), now, RefreshSession.RevocationReason.PASSWORD_CHANGED);
        sessionGuard.invalidateUser(user.getId());
        audit.record(new AuditEvent(user.getTenantId(), user.getId(), user.getEmail(),
                row.purpose() == Purpose.ACTIVATION ? "AUTH_ACCOUNT_ACTIVATED" : "AUTH_PASSWORD_RESET", Outcome.SUCCESS, "user",
                user.getId().toString(), client, Map.of("revokedSessions", revoked)));
    }

    /** The signed-in user changes their own password; their other sessions are signed out. */
    @Transactional
    public void change(CurrentUser current, String currentPassword, String newPassword, UUID keepFamily, ClientInfo client) {
        User user = users.findById(current.userId()).filter(u -> u.getTenantId().equals(current.tenantId()))
                .orElseThrow(() -> new BusinessException(HttpStatus.NOT_FOUND, "RESOURCE_NOT_FOUND", "User not found."));
        if (!encoder.matches(currentPassword, user.getPasswordHash())) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_PASSWORD", "The current password is not correct.");
        }
        if (encoder.matches(newPassword, user.getPasswordHash())) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", "Choose a password you have not used here.");
        }
        PasswordPolicy.validate(newPassword, tenants.passwordMinLength(user.getTenantId()), user.getEmail());
        Instant now = clock.instant();
        user.changePassword(encoder.encode(newPassword), now);
        users.flush();
        int revoked = keepFamily == null
                ? sessions.revokeAllForUser(user.getId(), now, RefreshSession.RevocationReason.PASSWORD_CHANGED)
                : sessions.revokeOthers(user.getId(), keepFamily, now, RefreshSession.RevocationReason.PASSWORD_CHANGED);
        // Other devices' access tokens end now; this browser refreshes once (its session family is kept).
        sessionGuard.invalidateUser(user.getId());
        audit.record(new AuditEvent(user.getTenantId(), user.getId(), user.getEmail(), "AUTH_PASSWORD_CHANGED", Outcome.SUCCESS,
                "user", user.getId().toString(), client, Map.of("revokedSessions", revoked)));
    }

    // ---- helpers -------------------------------------------------------------------------

    private TokenRow find(String token, boolean lock) {
        if (token == null || token.isBlank() || token.length() > 100) {
            throw invalidToken();
        }
        List<TokenRow> rows = jdbc.query("SELECT id, user_id, purpose, expires_at, used_at, revoked_at FROM password_tokens"
                        + " WHERE token_hash = :hash" + (lock ? " FOR UPDATE" : ""),
                new MapSqlParameterSource("hash", TokenService.hash(token.trim())), (rs, n) -> new TokenRow(
                        rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class), Purpose.valueOf(rs.getString("purpose")),
                        rs.getTimestamp("expires_at").toInstant(),
                        rs.getTimestamp("used_at") == null ? null : rs.getTimestamp("used_at").toInstant(),
                        rs.getTimestamp("revoked_at") == null ? null : rs.getTimestamp("revoked_at").toInstant()));
        if (rows.isEmpty()) {
            throw invalidToken();
        }
        return rows.get(0);
    }

    private TokenRow usable(TokenRow row) {
        if (row.usedAt() != null || row.revokedAt() != null || !row.expiresAt().isAfter(clock.instant())) {
            throw invalidToken();
        }
        return row;
    }

    private static BusinessException invalidToken() {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN",
                "This link is invalid, expired or already used. Ask an administrator for a new one.");
    }

    private static Object ts(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }
}
