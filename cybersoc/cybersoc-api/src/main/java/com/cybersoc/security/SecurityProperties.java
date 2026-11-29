package com.cybersoc.security;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.validation.annotation.Validated;

/**
 * Typed, validated view of {@code cybersoc.security.*} in application.yml.
 * Startup fails if a value is missing or invalid (for example a JWT secret shorter than 32 bytes).
 */
@Validated
@ConfigurationProperties("cybersoc.security")
public record SecurityProperties(
        @Valid @NotNull Jwt jwt,
        @Valid @NotNull RefreshToken refreshToken,
        @Valid @NotNull Login login,
        @Min(4) @Max(31) int bcryptStrength,
        @Valid Cors cors) {

    /**
     * @param previousSecret optional: the key being retired during a rotation (JWT_SECRET_PREVIOUS). Tokens signed with
     *                       it are still accepted; new tokens are always signed with {@code secret}. Remove it once
     *                       the access-token TTL (15 min) has passed since the rollout.
     */
    public record Jwt(@NotBlank String secret, @NotBlank String issuer, @NotNull Duration accessTokenTtl, String previousSecret) {
        @ConstructorBinding // two constructors: tell Spring which one binds the properties
        public Jwt {
            // HS256 needs a key of at least 256 bits; a short key can be brute-forced offline.
            if (secret != null && secret.getBytes(StandardCharsets.UTF_8).length < 32) {
                throw new IllegalArgumentException("cybersoc.security.jwt.secret must be at least 32 bytes");
            }
            previousSecret = previousSecret == null || previousSecret.isBlank() ? null : previousSecret;
            if (previousSecret != null && previousSecret.getBytes(StandardCharsets.UTF_8).length < 32) {
                throw new IllegalArgumentException("cybersoc.security.jwt.previous-secret must be at least 32 bytes");
            }
            if (previousSecret != null && previousSecret.equals(secret)) {
                throw new IllegalArgumentException("cybersoc.security.jwt.previous-secret must differ from the secret");
            }
        }

        /** Never shows the keys, wherever this record ends up (exception, debug log). */
        @Override
        public String toString() {
            return "Jwt[issuer=" + issuer + ", accessTokenTtl=" + accessTokenTtl + ", keys hidden]";
        }

        public Jwt(String secret, String issuer, Duration accessTokenTtl) {
            this(secret, issuer, accessTokenTtl, null);
        }
    }

    public record RefreshToken(
            @NotBlank String cookieName,
            boolean cookieSecure,
            @NotNull Duration idleTtl,
            @NotNull Duration absoluteTtl,
            @NotNull Duration reuseGracePeriod) {}

    public record Login(@Min(1) int maxFailedAttempts, @NotNull Duration lockoutDuration, @Min(1) int rateLimitPerMinute) {}

    public record Cors(List<String> allowedOrigins) {
        public Cors {
            allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
        }
    }

    public SecurityProperties {
        cors = cors == null ? new Cors(List.of()) : cors;
    }
}
