package com.cybersoc.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.security.LoginRateLimiter;
import com.cybersoc.security.SecurityProperties;
import com.cybersoc.user.User;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/** Pure domain rules: lockout, session expiry, rate limiting, configuration validation. */
class DomainRulesTest {

    private static final Instant NOW = Instant.parse("2026-11-26T10:00:00Z");

    @Nested
    class Lockout {

        private final User user = new User(UUID.randomUUID(), "a@test.example", "A", "hash", NOW);

        @Test
        void locksOnTheFifthConsecutiveFailure() {
            for (int i = 1; i <= 4; i++) {
                assertThat(user.registerFailedLogin(NOW, 5, Duration.ofMinutes(15))).isFalse();
            }
            assertThat(user.registerFailedLogin(NOW, 5, Duration.ofMinutes(15))).isTrue();
            assertThat(user.isLocked(NOW.plusSeconds(60))).isTrue();
            assertThat(user.isLocked(NOW.plus(Duration.ofMinutes(15)))).isFalse();
        }

        @Test
        void counterStartsFreshAfterTheLockoutExpires() {
            for (int i = 0; i < 5; i++) {
                user.registerFailedLogin(NOW, 5, Duration.ofMinutes(15));
            }
            Instant later = NOW.plus(Duration.ofMinutes(16));

            assertThat(user.registerFailedLogin(later, 5, Duration.ofMinutes(15))).isFalse();
            assertThat(user.getFailedLoginAttempts()).isEqualTo(1);
            assertThat(user.isLocked(later)).isFalse();
        }
    }

    @Nested
    class Sessions {

        @Test
        void rotationNeverExtendsBeyondTheAbsoluteLifetime() {
            RefreshSession first = RefreshSession.start(UUID.randomUUID(), "h1", NOW, Duration.ofDays(7),
                    Duration.ofDays(30), null, null);
            Instant day28 = NOW.plus(Duration.ofDays(28));

            RefreshSession late = first.rotate("h2", day28, Duration.ofDays(7), null, null);

            assertThat(late.getFamilyId()).isEqualTo(first.getFamilyId());
            assertThat(late.getExpiresAt()).isEqualTo(NOW.plus(Duration.ofDays(30)));
        }

        @Test
        void expiryIsInclusiveOfTheExpiryInstant() {
            RefreshSession session = RefreshSession.start(UUID.randomUUID(), "h", NOW, Duration.ofDays(7),
                    Duration.ofDays(30), null, null);

            assertThat(session.isExpired(NOW.plus(Duration.ofDays(7)).minusMillis(1))).isFalse();
            assertThat(session.isExpired(NOW.plus(Duration.ofDays(7)))).isTrue();
        }

        @Test
        void tokenHashIsDeterministicHexSha256() {
            assertThat(TokenService.hash("abc"))
                    .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        }
    }

    @Nested
    class RateLimiting {

        /** A clock the test can move forward. */
        static final class MutableClock extends Clock {
            Instant now = NOW;

            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return now; }
        }

        private final MutableClock clock = new MutableClock();
        private final LoginRateLimiter limiter = new LoginRateLimiter(properties(3), clock);

        @Test
        void allowsUpToTheLimitThenRejectsWith429() {
            limiter.check("1.2.3.4");
            limiter.check("1.2.3.4");
            limiter.check("1.2.3.4");

            assertThatThrownBy(() -> limiter.check("1.2.3.4"))
                    .isInstanceOf(BusinessException.class)
                    .extracting("code").isEqualTo("RATE_LIMITED");
        }

        @Test
        void limitsArePerClientAndResetAfterTheWindow() {
            for (int i = 0; i < 3; i++) {
                limiter.check("1.2.3.4");
            }
            limiter.check("5.6.7.8"); // a different client is unaffected

            clock.now = NOW.plusSeconds(61);
            limiter.check("1.2.3.4"); // new window
        }

        private static SecurityProperties properties(int perMinute) {
            return new SecurityProperties(
                    new SecurityProperties.Jwt("unit-test-secret-0123456789abcdef0123", "iss", Duration.ofMinutes(15)),
                    new SecurityProperties.RefreshToken("c", true, Duration.ofDays(7), Duration.ofDays(30), Duration.ofSeconds(10)),
                    new SecurityProperties.Login(5, Duration.ofMinutes(15), perMinute), 4, new SecurityProperties.Cors(List.of()));
        }
    }

    @Test
    void jwtSecretShorterThan32BytesIsRejectedAtStartup() {
        assertThatThrownBy(() -> new SecurityProperties.Jwt("unit-test-secret-0123456789abcdef0123", "iss", Duration.ofMinutes(15), "short"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SecurityProperties.Jwt("unit-test-secret-0123456789abcdef0123", "iss", Duration.ofMinutes(15),
                "unit-test-secret-0123456789abcdef0123")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SecurityProperties.Jwt("too-short", "iss", Duration.ofMinutes(15)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("at least 32 bytes");
    }
}
