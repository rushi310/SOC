package com.cybersoc.auth;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog.Outcome;
import com.cybersoc.audit.AuditService;
import com.cybersoc.auth.dto.AuthDtos.AuthUserResponse;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.SecurityProperties;
import com.cybersoc.security.SessionGuard;
import com.cybersoc.tenant.TenantDirectory;
import com.cybersoc.user.User;
import com.cybersoc.user.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Login, refresh-token rotation, logout.
 *
 * <p>Every rejection throws {@link AuthenticationFailedException}; transactions are marked
 * {@code noRollbackFor} it so the side effects of a failure (failed-attempt counter, lockout,
 * family revocation, audit row) are committed rather than rolled back.
 */
@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    /** Result handed to the controller: the raw refresh token goes into the cookie, nowhere else. */
    public record AuthResult(String accessToken, long expiresInSeconds, String refreshToken,
                             Duration refreshTokenMaxAge, AuthUserResponse user) {}

    private final UserRepository users;
    private final RefreshSessionRepository sessions;
    private final TokenService tokens;
    private final PasswordEncoder passwordEncoder;
    private final AuditService audit;
    private final SecurityProperties properties;
    private final Clock clock;
    private final TenantDirectory tenants;
    private final SessionGuard sessionGuard;
    /** Compared against when the account is unknown, so response time does not reveal whether it exists. */
    private final String dummyHash;

    public AuthService(UserRepository users, RefreshSessionRepository sessions, TokenService tokens,
                       PasswordEncoder passwordEncoder, AuditService audit, SecurityProperties properties, Clock clock,
                       TenantDirectory tenants, SessionGuard sessionGuard) {
        this.tenants = tenants;
        this.sessionGuard = sessionGuard;
        this.users = users;
        this.sessions = sessions;
        this.tokens = tokens;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
        this.properties = properties;
        this.clock = clock;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    // ------------------------------------------------------------------------------------------
    // Login
    // ------------------------------------------------------------------------------------------

    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public AuthResult login(String email, String password, ClientInfo client) {
        Instant now = clock.instant();
        User user = users.findForLogin(email.trim()).orElse(null);

        if (user == null) {
            passwordEncoder.matches(password, dummyHash);
            auditLogin(null, email, Outcome.FAILURE, "UNKNOWN_USER", client);
            throw AuthenticationFailedException.invalidCredentials();
        }
        if (!user.isActive() || user.isLocked(now) || !tenants.isActive(user.getTenantId())) {
            passwordEncoder.matches(password, dummyHash);
            String reason = !user.isActive() ? "ACCOUNT_" + user.getStatus().name()
                    : user.isLocked(now) ? "ACCOUNT_LOCKED" : "TENANT_SUSPENDED";
            auditLogin(user, email, Outcome.FAILURE, reason, client);
            throw AuthenticationFailedException.invalidCredentials();
        }
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            SecurityProperties.Login policy = properties.login();
            boolean lockedNow = user.registerFailedLogin(now, policy.maxFailedAttempts(), policy.lockoutDuration());
            auditLogin(user, email, Outcome.FAILURE, "BAD_PASSWORD", client);
            if (lockedNow) {
                audit.record(new AuditEvent(user.getTenantId(), user.getId(), user.getEmail(),
                        AuditEvent.Actions.ACCOUNT_LOCKED, Outcome.SUCCESS, "user", user.getId().toString(), client,
                        Map.of("lockedUntil", user.getLockedUntil().toString())));
            }
            throw AuthenticationFailedException.invalidCredentials();
        }

        user.registerSuccessfulLogin(now);
        String refreshToken = tokens.newRefreshToken();
        RefreshSession session = sessions.save(RefreshSession.start(user.getId(), TokenService.hash(refreshToken), now,
                properties.refreshToken().idleTtl(), properties.refreshToken().absoluteTtl(),
                client.ipAddress(), client.userAgent()));
        auditLogin(user, email, Outcome.SUCCESS, null, client);
        return result(user, refreshToken, session, now);
    }

    // ------------------------------------------------------------------------------------------
    // Refresh (rotation + reuse detection)
    // ------------------------------------------------------------------------------------------

    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public AuthResult refresh(String presentedToken, ClientInfo client) {
        if (presentedToken == null || presentedToken.isBlank()) {
            throw AuthenticationFailedException.invalidRefreshToken();
        }
        Instant now = clock.instant();
        RefreshSession current = sessions.findByTokenHashForUpdate(TokenService.hash(presentedToken))
                .orElseThrow(AuthenticationFailedException::invalidRefreshToken);

        if (current.isRevoked()) {
            if (!current.wasRotatedWithin(properties.refreshToken().reuseGracePeriod(), now)) {
                // An old token came back: whoever holds it is not the legitimate client (or both are
                // now suspect). Kill the whole login family; the real user simply signs in again.
                int revoked = sessions.revokeFamily(current.getFamilyId(), now,
                        RefreshSession.RevocationReason.REUSE_DETECTED);
                // A stolen refresh token may already have minted access tokens: end those as well.
                sessionGuard.invalidateUser(current.getUserId());
                log.warn("Refresh token reuse detected for user {} (family {}, {} sessions revoked)",
                        current.getUserId(), current.getFamilyId(), revoked);
                users.findById(current.getUserId()).ifPresent(u -> audit.record(new AuditEvent(
                        u.getTenantId(), u.getId(), u.getEmail(), AuditEvent.Actions.REFRESH_TOKEN_REUSE,
                        Outcome.FAILURE, "refresh_session_family", current.getFamilyId().toString(), client,
                        Map.of("revokedSessions", revoked))));
            }
            throw AuthenticationFailedException.invalidRefreshToken();
        }
        if (current.isExpired(now)) {
            throw AuthenticationFailedException.invalidRefreshToken();
        }

        User user = users.findWithRolesById(current.getUserId())
                .orElseThrow(AuthenticationFailedException::invalidRefreshToken);
        if (!user.isActive()) {
            sessions.revokeFamily(current.getFamilyId(), now, RefreshSession.RevocationReason.USER_DISABLED);
            throw AuthenticationFailedException.invalidRefreshToken();
        }
        if (!tenants.isActive(user.getTenantId())) {
            sessions.revokeFamily(current.getFamilyId(), now, RefreshSession.RevocationReason.TENANT_SUSPENDED);
            throw AuthenticationFailedException.invalidRefreshToken();
        }

        String nextToken = tokens.newRefreshToken();
        RefreshSession next = sessions.save(current.rotate(TokenService.hash(nextToken), now,
                properties.refreshToken().idleTtl(), client.ipAddress(), client.userAgent()));
        current.revoke(now, RefreshSession.RevocationReason.ROTATED, next.getId());
        return result(user, nextToken, next, now);
    }

    // ------------------------------------------------------------------------------------------
    // Logout and profile
    // ------------------------------------------------------------------------------------------

    /** Idempotent: an unknown or already-revoked token is simply ignored. */
    @Transactional
    public void logout(String presentedToken, ClientInfo client) {
        if (presentedToken == null || presentedToken.isBlank()) {
            return;
        }
        Instant now = clock.instant();
        sessions.findByTokenHash(TokenService.hash(presentedToken))
                .filter(session -> !session.isRevoked())
                .ifPresent(session -> {
                    session.revoke(now, RefreshSession.RevocationReason.LOGOUT, null);
                    // The signed-out tab's access token must not outlive the session; other devices refresh once.
                    sessionGuard.invalidateUser(session.getUserId());
                    users.findById(session.getUserId()).ifPresent(u -> audit.record(new AuditEvent(
                            u.getTenantId(), u.getId(), u.getEmail(), AuditEvent.Actions.LOGOUT, Outcome.SUCCESS,
                            "refresh_session_family", session.getFamilyId().toString(), client, Map.of())));
                });
    }

    @Transactional(readOnly = true)
    public AuthUserResponse profile(CurrentUser currentUser) {
        return users.findWithRolesById(currentUser.userId())
                .filter(u -> u.getTenantId().equals(currentUser.tenantId()))
                .map(AuthUserResponse::from)
                .orElseThrow(() -> new ResourceNotFoundException("User", currentUser.userId()));
    }

    // ------------------------------------------------------------------------------------------

    private AuthResult result(User user, String refreshToken, RefreshSession session, Instant now) {
        TokenService.AccessToken access = tokens.issueAccessToken(user);
        return new AuthResult(access.value(), access.expiresInSeconds(), refreshToken,
                Duration.between(now, session.getExpiresAt()), AuthUserResponse.from(user));
    }

    private void auditLogin(User user, String attemptedEmail, Outcome outcome, String reason, ClientInfo client) {
        audit.record(new AuditEvent(
                user == null ? null : user.getTenantId(),
                user == null ? null : user.getId(),
                user == null ? truncate(attemptedEmail) : user.getEmail(),
                AuditEvent.Actions.LOGIN, outcome, "user", user == null ? null : user.getId().toString(),
                client, reason == null ? Map.of() : Map.of("reason", reason)));
    }

    private static String truncate(String value) {
        return value == null ? null : value.substring(0, Math.min(value.length(), 254));
    }
}
