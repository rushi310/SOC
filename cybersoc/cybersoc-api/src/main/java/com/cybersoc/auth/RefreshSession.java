package com.cybersoc.auth;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * One issued refresh token. Only the SHA-256 hash of the token is stored, so a database leak
 * does not hand out usable sessions. Each login starts a family; every refresh adds a row.
 */
@Entity
@Table(name = "refresh_sessions")
public class RefreshSession {

    public enum RevocationReason {
        ROTATED, LOGOUT, REUSE_DETECTED, USER_DISABLED, PASSWORD_CHANGED, ADMIN_REVOKED, TENANT_SUSPENDED
    }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @Column(name = "family_id", nullable = false, updatable = false)
    private UUID familyId;

    @Column(name = "token_hash", nullable = false, updatable = false)
    private String tokenHash;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "absolute_expires_at", nullable = false, updatable = false)
    private Instant absoluteExpiresAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "revoked_reason")
    private RevocationReason revokedReason;

    @Column(name = "replaced_by_id")
    private UUID replacedById;

    @Column(name = "ip_address", updatable = false)
    private String ipAddress;

    @Column(name = "user_agent", updatable = false)
    private String userAgent;

    protected RefreshSession() {
        // for JPA
    }

    private RefreshSession(UUID userId, UUID familyId, String tokenHash, Instant now, Instant expiresAt,
                           Instant absoluteExpiresAt, String ipAddress, String userAgent) {
        this.userId = userId;
        this.familyId = familyId;
        this.tokenHash = tokenHash;
        this.createdAt = now;
        this.expiresAt = expiresAt;
        this.absoluteExpiresAt = absoluteExpiresAt;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
    }

    /** First token of a new login. */
    public static RefreshSession start(UUID userId, String tokenHash, Instant now, Duration idleTtl,
                                       Duration absoluteTtl, String ipAddress, String userAgent) {
        Instant absolute = now.plus(absoluteTtl);
        return new RefreshSession(userId, UUID.randomUUID(), tokenHash, now, min(now.plus(idleTtl), absolute),
                absolute, ipAddress, userAgent);
    }

    /** Successor of this token in the same family; never outlives the family's absolute expiry. */
    public RefreshSession rotate(String newTokenHash, Instant now, Duration idleTtl, String ipAddress, String userAgent) {
        return new RefreshSession(userId, familyId, newTokenHash, now, min(now.plus(idleTtl), absoluteExpiresAt),
                absoluteExpiresAt, ipAddress, userAgent);
    }

    public void revoke(Instant now, RevocationReason reason, UUID replacedBy) {
        this.revokedAt = now;
        this.revokedReason = reason;
        this.replacedById = replacedBy;
    }

    public boolean isRevoked() {
        return revokedAt != null;
    }

    public boolean isExpired(Instant now) {
        return !now.isBefore(expiresAt);
    }

    /** A token rotated moments ago being presented again is almost always two tabs refreshing at once. */
    public boolean wasRotatedWithin(Duration grace, Instant now) {
        return revokedReason == RevocationReason.ROTATED && now.isBefore(revokedAt.plus(grace));
    }

    private static Instant min(Instant a, Instant b) {
        return a.isBefore(b) ? a : b;
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public UUID getFamilyId() { return familyId; }
    public String getTokenHash() { return tokenHash; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getAbsoluteExpiresAt() { return absoluteExpiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public RevocationReason getRevokedReason() { return revokedReason; }
    public UUID getReplacedById() { return replacedById; }
}
