package com.cybersoc.security;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import io.micrometer.core.instrument.MeterRegistry;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

/**
 * JWT signing (HS256, symmetric key from {@code JWT_SECRET}) and verification (HS256, and RS256 with the public keys of
 * {@link RsaVerificationKeys}).
 *
 * <p>RS256 is only accepted, not issued: it prepares for other services that verify tokens with a public key. Without
 * configured RSA keys every RS256 token is refused. Session, tenant and permission checks are the same for both.
 */
@Configuration
public class JwtConfig {

    /** The audience of access tokens for this API (optional in RS256 tokens, absent in HS256 tokens). */
    static final String AUDIENCE = "cybersoc-api";

    public static final String CLAIM_TENANT = "tid";
    public static final String CLAIM_EMAIL = "email";
    public static final String CLAIM_NAME = "name";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_PERMISSIONS = "perms";
    /** users.security_version when the token was issued; see {@link SessionGuard}. */
    public static final String CLAIM_SECURITY_VERSION = "sv";

    private final SecretKey key;

    public JwtConfig(SecurityProperties properties) {
        this.key = new SecretKeySpec(properties.jwt().secret().getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    @Bean
    public JwtEncoder jwtEncoder() {
        return new NimbusJwtEncoder(new ImmutableSecret<>(key));
    }

    @Bean
    public JwtDecoder jwtDecoder(SecurityProperties properties, Clock clock, SessionGuard sessionGuard,
                                 RsaVerificationKeys rsaKeys, MeterRegistry metrics) {
        JwtTimestampValidator timestamps = new JwtTimestampValidator(Duration.ofSeconds(30));
        timestamps.setClock(clock);
        OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
                timestamps,
                new JwtIssuerValidator(properties.jwt().issuer()),
                new JwtClaimValidator<String>(CLAIM_TENANT, Objects::nonNull),
                new SessionStateValidator(sessionGuard));
        Map<String, JwtDecoder> rs256 = new HashMap<>();
        rsaKeys.accepted().forEach((kid, rsaKey) -> rs256.put(kid, rs256Decoder(rsaKey, validator)));
        return new AccessTokenDecoder(hs256Decoder(properties, validator), rs256, metrics);
    }

    private static JwtDecoder rs256Decoder(RSAPublicKey rsaKey, OAuth2TokenValidator<Jwt> validator) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(rsaKey).signatureAlgorithm(SignatureAlgorithm.RS256).build();
        OAuth2TokenValidator<Jwt> type = JwtTypeValidator.jwt();
        decoder.setJwtValidator(jwt -> {
            // Before the shared checks, which end with a database lookup.
            if (type.validate(jwt).hasErrors() || jwt.getExpiresAt() == null || isForAnotherAudience(jwt)) {
                return OAuth2TokenValidatorResult.failure(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "not an access token for this service", null));
            }
            return validator.validate(jwt);
        });
        return decoder;
    }

    /** The audience is not required yet, but a token made for another service is not valid here. */
    private static boolean isForAnotherAudience(Jwt jwt) {
        List<String> audience = jwt.getAudience();
        return audience != null && !audience.isEmpty() && !audience.contains(AUDIENCE);
    }

    private JwtDecoder hs256Decoder(SecurityProperties properties, OAuth2TokenValidator<Jwt> validator) {
        NimbusJwtDecoder current = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        current.setJwtValidator(validator);
        String previousSecret = properties.jwt().previousSecret();
        if (previousSecret == null) {
            return current;
        }
        // Key rotation: a token whose signature does not match the current key is tried against the previous one.
        // Claim checks (expiry, issuer, session state) are the same for both, and their failures are final.
        NimbusJwtDecoder previous = NimbusJwtDecoder.withSecretKey(new SecretKeySpec(
                previousSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256")).macAlgorithm(MacAlgorithm.HS256).build();
        previous.setJwtValidator(validator);
        return token -> {
            try {
                return current.decode(token);
            } catch (JwtValidationException invalidClaims) {
                throw invalidClaims;
            } catch (BadJwtException wrongKey) {
                return previous.decode(token);
            }
        };
    }

    /**
     * Refuses tokens of disabled users, suspended tenants, or with an outdated security version (permissions changed,
     * password changed, signed out). Runs after the signature and expiry checks, so only genuine tokens reach the DB.
     */
    static final class SessionStateValidator implements OAuth2TokenValidator<Jwt> {

        private static final Logger log = LoggerFactory.getLogger(SessionStateValidator.class);
        private final SessionGuard guard;

        SessionStateValidator(SessionGuard guard) {
            this.guard = guard;
        }

        @Override
        public OAuth2TokenValidatorResult validate(Jwt jwt) {
            UUID userId;
            UUID tenantId;
            try {
                userId = UUID.fromString(jwt.getSubject());
                tenantId = UUID.fromString(jwt.getClaimAsString(CLAIM_TENANT));
            } catch (RuntimeException malformed) {
                return refuse("malformed subject or tenant");
            }
            Object sv = jwt.getClaims().get(CLAIM_SECURITY_VERSION);
            if (!(sv instanceof Number version)) {
                return refuse("missing security version");
            }
            return guard.check(userId, tenantId, version.longValue())
                    .map(reason -> {
                        log.debug("Access token of user {} refused: {}", userId, reason);
                        return refuse("session changed (" + reason + ")");
                    })
                    .orElseGet(OAuth2TokenValidatorResult::success);
        }

        private static OAuth2TokenValidatorResult refuse(String description) {
            return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, description, null));
        }
    }

    /** perms claim → authorities used by hasAuthority(...); roles claim → ROLE_* authorities. */
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            List<GrantedAuthority> authorities = new ArrayList<>();
            List<String> permissions = jwt.getClaimAsStringList(CLAIM_PERMISSIONS);
            List<String> roles = jwt.getClaimAsStringList(CLAIM_ROLES);
            if (permissions != null) {
                permissions.forEach(p -> authorities.add(new SimpleGrantedAuthority(p)));
            }
            if (roles != null) {
                roles.forEach(r -> authorities.add(new SimpleGrantedAuthority("ROLE_" + r)));
            }
            return authorities;
        });
        return converter;
    }
}
