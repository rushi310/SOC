package com.cybersoc.auth;

import com.cybersoc.security.JwtConfig;
import com.cybersoc.security.SecurityProperties;
import com.cybersoc.security.SessionGuard;
import com.cybersoc.user.User;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

/** Creates access JWTs and opaque refresh tokens, and hashes refresh tokens for storage. */
@Service
public class TokenService {

    public record AccessToken(String value, Instant expiresAt, long expiresInSeconds) {}

    private static final int REFRESH_TOKEN_BYTES = 32; // 256 bits of entropy

    private final JwtEncoder encoder;
    private final SecurityProperties.Jwt properties;
    private final Clock clock;
    private final SessionGuard sessionGuard;
    private final SecureRandom random = new SecureRandom();

    public TokenService(JwtEncoder encoder, SecurityProperties properties, Clock clock, SessionGuard sessionGuard) {
        this.sessionGuard = sessionGuard;
        this.encoder = encoder;
        this.properties = properties.jwt();
        this.clock = clock;
    }

    /**
     * Permissions are embedded so each request is authorised without a role lookup. The user's security version
     * ("sv") is embedded too: {@link SessionGuard} refuses the token as soon as it is bumped (role change, disable,
     * password change, sign-out), so the client refreshes and gets the current permissions immediately.
     */
    public AccessToken issueAccessToken(User user) {
        Instant now = clock.instant();
        Duration ttl = properties.accessTokenTtl();
        Instant expiresAt = now.plus(ttl);
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .subject(user.getId().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(expiresAt)
                .claim(JwtConfig.CLAIM_TENANT, user.getTenantId().toString())
                .claim(JwtConfig.CLAIM_EMAIL, user.getEmail())
                .claim(JwtConfig.CLAIM_NAME, user.getDisplayName())
                .claim(JwtConfig.CLAIM_ROLES, List.copyOf(user.roleCodes()))
                .claim(JwtConfig.CLAIM_PERMISSIONS, List.copyOf(user.permissionCodes()))
                .claim(JwtConfig.CLAIM_SECURITY_VERSION, sessionGuard.currentVersion(user.getId()))
                .build();
        String token = encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
                .getTokenValue();
        return new AccessToken(token, expiresAt, ttl.toSeconds());
    }

    /** 256-bit random, URL-safe. Opaque: it means nothing without the database row. */
    public String newRefreshToken() {
        byte[] bytes = new byte[REFRESH_TOKEN_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * SHA-256 (not BCrypt) is right here: the token is already 256 bits of randomness, so a fast
     * hash cannot be brute-forced, and lookups must be fast and deterministic.
     */
    public static String hash(String refreshToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(refreshToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
