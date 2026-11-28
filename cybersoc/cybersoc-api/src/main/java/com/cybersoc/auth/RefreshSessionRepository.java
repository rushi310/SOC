package com.cybersoc.auth;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RefreshSessionRepository extends JpaRepository<RefreshSession, UUID> {

    /** Row lock: two concurrent refreshes with the same token are processed one after the other. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from RefreshSession s where s.tokenHash = :hash")
    Optional<RefreshSession> findByTokenHashForUpdate(@Param("hash") String hash);

    Optional<RefreshSession> findByTokenHash(String tokenHash);

    /** Revokes every still-active token of a login family (token reuse or disabled user). */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            update RefreshSession s set s.revokedAt = :now, s.revokedReason = :reason
            where s.familyId = :familyId and s.revokedAt is null
            """)
    int revokeFamily(@Param("familyId") UUID familyId, @Param("now") Instant now,
                     @Param("reason") RefreshSession.RevocationReason reason);

    /** Revokes every active session of a user. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            update RefreshSession s set s.revokedAt = :now, s.revokedReason = :reason
            where s.userId = :userId and s.revokedAt is null
            """)
    int revokeAllForUser(@Param("userId") UUID userId, @Param("now") Instant now,
                         @Param("reason") RefreshSession.RevocationReason reason);

    /** Revokes every active session of a user except one login family (the session that changed the password). */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            update RefreshSession s set s.revokedAt = :now, s.revokedReason = :reason
            where s.userId = :userId and s.revokedAt is null and s.familyId <> :keepFamily
            """)
    int revokeOthers(@Param("userId") UUID userId, @Param("keepFamily") UUID keepFamily, @Param("now") Instant now,
                     @Param("reason") RefreshSession.RevocationReason reason);

    @Query("select count(s) from RefreshSession s where s.userId = :userId and s.revokedAt is null and s.expiresAt > :now")
    long countActive(@Param("userId") UUID userId, @Param("now") Instant now);

    long countByFamilyIdAndRevokedAtIsNull(UUID familyId);
}
