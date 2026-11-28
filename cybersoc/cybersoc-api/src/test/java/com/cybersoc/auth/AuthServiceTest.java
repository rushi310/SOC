package com.cybersoc.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.cybersoc.audit.AuditService;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.SecurityProperties;
import com.cybersoc.tenant.TenantDirectory;
import com.cybersoc.user.User;
import com.cybersoc.user.UserRepository;
import com.cybersoc.user.UserStatus;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

/** Business rules of AuthService with a fixed clock and mocked collaborators. */
class AuthServiceTest {

    private static final Instant NOW = Instant.parse("2026-11-26T10:00:00Z");
    private static final ClientInfo CLIENT = new ClientInfo("198.51.100.7", "JUnit");

    private final UserRepository users = mock(UserRepository.class);
    private final RefreshSessionRepository sessions = mock(RefreshSessionRepository.class);
    private final TokenService tokens = mock(TokenService.class);
    private final PasswordEncoder encoder = mock(PasswordEncoder.class);
    private final AuditService audit = mock(AuditService.class);
    private final TenantDirectory tenants = mock(TenantDirectory.class);
    private final SecurityProperties properties = new SecurityProperties(
            new SecurityProperties.Jwt("unit-test-secret-0123456789abcdef0123", "cybersoc-api", Duration.ofMinutes(15)),
            new SecurityProperties.RefreshToken("cs_refresh", true, Duration.ofDays(7), Duration.ofDays(30), Duration.ofSeconds(10)),
            new SecurityProperties.Login(5, Duration.ofMinutes(15), 10),
            4, new SecurityProperties.Cors(List.of()));

    private AuthService service;
    private User user;

    @BeforeEach
    void setUp() {
        when(encoder.encode(anyString())).thenReturn("$2a$04$dummy");
        service = new AuthService(users, sessions, tokens, encoder, audit, properties, Clock.fixed(NOW, ZoneOffset.UTC), tenants,
                mock(com.cybersoc.security.SessionGuard.class));
        when(tenants.isActive(any())).thenReturn(true);
        user = new User(UUID.randomUUID(), "Analyst@Test.example", "Analyst", "$2a$04$real", NOW);
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        when(tokens.issueAccessToken(any())).thenReturn(new TokenService.AccessToken("jwt", NOW.plusSeconds(900), 900));
        when(tokens.newRefreshToken()).thenReturn("new-refresh-token");
        when(sessions.save(any(RefreshSession.class))).thenAnswer(inv -> {
            RefreshSession s = inv.getArgument(0);
            ReflectionTestUtils.setField(s, "id", UUID.randomUUID());
            return s;
        });
    }

    @Test
    void unknownEmailStillRunsAPasswordComparisonToEqualiseTiming() {
        when(users.findForLogin("ghost@test.example")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login("ghost@test.example", "pw", CLIENT))
                .isInstanceOf(AuthenticationFailedException.class)
                .hasMessage("Invalid email or password.");
        verify(encoder).matches("pw", "$2a$04$dummy");
    }

    @Test
    void emailIsNormalisedToLowerCaseOnTheEntity() {
        assertThat(user.getEmail()).isEqualTo("analyst@test.example");
    }

    @Test
    void successfulLoginStartsANewSessionFamilyAndResetsFailures() {
        when(users.findForLogin(anyString())).thenReturn(Optional.of(user));
        when(encoder.matches("right", "$2a$04$real")).thenReturn(true);
        user.registerFailedLogin(NOW, 5, Duration.ofMinutes(15));

        AuthService.AuthResult result = service.login("analyst@test.example", "right", CLIENT);

        assertThat(result.refreshToken()).isEqualTo("new-refresh-token");
        assertThat(result.refreshTokenMaxAge()).isEqualTo(Duration.ofDays(7));
        assertThat(user.getFailedLoginAttempts()).isZero();
        assertThat(user.getLastLoginAt()).isEqualTo(NOW);
    }

    @Test
    void lockedAccountIsRejectedWithoutCheckingTheRealPassword() {
        for (int i = 0; i < 5; i++) {
            user.registerFailedLogin(NOW, 5, Duration.ofMinutes(15));
        }
        when(users.findForLogin(anyString())).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> service.login("analyst@test.example", "right", CLIENT))
                .isInstanceOf(AuthenticationFailedException.class);
        verify(encoder, never()).matches("right", "$2a$04$real");
    }

    @Test
    void disabledAccountIsRejected() {
        user.setStatus(UserStatus.DISABLED);
        when(users.findForLogin(anyString())).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> service.login("analyst@test.example", "right", CLIENT))
                .isInstanceOf(AuthenticationFailedException.class);
    }

    @Test
    void refreshRotatesAndLinksTheOldSessionToTheNewOne() {
        RefreshSession current = RefreshSession.start(user.getId(), TokenService.hash("old"), NOW.minusSeconds(60),
                Duration.ofDays(7), Duration.ofDays(30), null, null);
        when(sessions.findByTokenHashForUpdate(TokenService.hash("old"))).thenReturn(Optional.of(current));
        when(users.findWithRolesById(user.getId())).thenReturn(Optional.of(user));

        AuthService.AuthResult result = service.refresh("old", CLIENT);

        assertThat(result.refreshToken()).isEqualTo("new-refresh-token");
        assertThat(current.getRevokedReason()).isEqualTo(RefreshSession.RevocationReason.ROTATED);
        assertThat(current.getReplacedById()).isNotNull();
    }

    @Test
    void reuseOutsideGraceWindowRevokesTheFamily() {
        RefreshSession rotated = RefreshSession.start(user.getId(), TokenService.hash("old"), NOW.minusSeconds(120),
                Duration.ofDays(7), Duration.ofDays(30), null, null);
        rotated.revoke(NOW.minusSeconds(60), RefreshSession.RevocationReason.ROTATED, UUID.randomUUID());
        when(sessions.findByTokenHashForUpdate(anyString())).thenReturn(Optional.of(rotated));

        assertThatThrownBy(() -> service.refresh("old", CLIENT)).isInstanceOf(AuthenticationFailedException.class);
        verify(sessions).revokeFamily(eq(rotated.getFamilyId()), eq(NOW), eq(RefreshSession.RevocationReason.REUSE_DETECTED));
    }

    @Test
    void reuseInsideGraceWindowDoesNotRevokeTheFamily() {
        RefreshSession rotated = RefreshSession.start(user.getId(), TokenService.hash("old"), NOW.minusSeconds(30),
                Duration.ofDays(7), Duration.ofDays(30), null, null);
        rotated.revoke(NOW.minusSeconds(3), RefreshSession.RevocationReason.ROTATED, UUID.randomUUID());
        when(sessions.findByTokenHashForUpdate(anyString())).thenReturn(Optional.of(rotated));

        assertThatThrownBy(() -> service.refresh("old", CLIENT)).isInstanceOf(AuthenticationFailedException.class);
        verify(sessions, never()).revokeFamily(any(), any(), any());
    }

    @Test
    void unknownRefreshTokenIsRejected() {
        when(sessions.findByTokenHashForUpdate(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.refresh("nope", CLIENT))
                .isInstanceOf(AuthenticationFailedException.class)
                .extracting("code").isEqualTo("INVALID_REFRESH_TOKEN");
    }

    @Test
    void blankRefreshTokenIsRejectedWithoutADatabaseLookup() {
        assertThatThrownBy(() -> service.refresh(" ", CLIENT)).isInstanceOf(AuthenticationFailedException.class);
        verify(sessions, never()).findByTokenHashForUpdate(anyString());
    }

    @Test
    void logoutIgnoresAnAlreadyRevokedSession() {
        RefreshSession revoked = RefreshSession.start(user.getId(), TokenService.hash("t"), NOW, Duration.ofDays(7),
                Duration.ofDays(30), null, null);
        revoked.revoke(NOW, RefreshSession.RevocationReason.LOGOUT, null);
        when(sessions.findByTokenHash(TokenService.hash("t"))).thenReturn(Optional.of(revoked));

        service.logout("t", CLIENT);

        verify(audit, never()).record(any());
    }
}
