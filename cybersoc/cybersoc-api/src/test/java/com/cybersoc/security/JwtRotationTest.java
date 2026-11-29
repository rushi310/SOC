package com.cybersoc.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;

/** Signing-key rotation: tokens of the previous key stay valid during the rollover; nothing else does. */
class JwtRotationTest {

    private static final String OLD = "old-signing-key-0123456789abcdef0123456789";
    private static final String NEW = "new-signing-key-0123456789abcdef0123456789";
    private static final String OTHER = "unrelated-key-0123456789abcdef0123456789ab";

    private final SessionGuard guard = mock(SessionGuard.class);

    JwtRotationTest() {
        when(guard.check(any(), any(), anyLong())).thenReturn(Optional.empty());
    }

    private static SecurityProperties props(String secret, String previous) {
        return new SecurityProperties(new SecurityProperties.Jwt(secret, "cybersoc-api", Duration.ofMinutes(15), previous),
                new SecurityProperties.RefreshToken("cs_refresh", true, Duration.ofDays(7), Duration.ofDays(30), Duration.ofSeconds(10)),
                new SecurityProperties.Login(5, Duration.ofMinutes(15), 10), 4, null);
    }

    private static String sign(String secret, Instant expiresAt) {
        JwtConfig config = new JwtConfig(props(secret, null));
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer("cybersoc-api").subject(UUID.randomUUID().toString())
                .issuedAt(expiresAt.minusSeconds(900)).expiresAt(expiresAt).claim("tid", UUID.randomUUID().toString())
                .claim("sv", 0).claim("perms", List.of("alerts.read")).build();
        return config.jwtEncoder().encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
    }

    private JwtDecoder decoder(String secret, String previous) {
        SecurityProperties p = props(secret, previous);
        return new JwtConfig(p).jwtDecoder(p, Clock.systemUTC(), guard, new RsaVerificationKeys("", ""),
                new SimpleMeterRegistry());
    }

    @Test
    void tokensOfThePreviousKeyAreAcceptedDuringTheRollover() {
        Instant later = Instant.now().plusSeconds(600);
        JwtDecoder rotating = decoder(NEW, OLD);
        assertThat(rotating.decode(sign(NEW, later)).getClaimAsString("tid")).isNotBlank();
        assertThat(rotating.decode(sign(OLD, later)).getClaimAsString("tid")).isNotBlank();
        assertThatThrownBy(() -> rotating.decode(sign(OTHER, later))).isInstanceOf(JwtException.class);
    }

    @Test
    void withoutAPreviousKeyOldTokensAreRefused() {
        assertThatThrownBy(() -> decoder(NEW, null).decode(sign(OLD, Instant.now().plusSeconds(600))))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void claimFailuresAreFinalAndNotRetriedWithThePreviousKey() {
        // An expired token signed with the new key must fail as expired, not as a signature error of the old key.
        assertThatThrownBy(() -> decoder(NEW, OLD).decode(sign(NEW, Instant.now().minusSeconds(120))))
                .isInstanceOf(JwtValidationException.class).hasMessageContaining("expired");
    }
}
