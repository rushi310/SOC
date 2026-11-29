package com.cybersoc.playbook;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

interface PlaybookRunRepository extends JpaRepository<PlaybookRun, UUID> {
    Optional<PlaybookRun> findByIdAndTenantId(UUID id, UUID tenantId);

    /** Every change of a run locks its row first, so two requests, or a request and the worker, take turns. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from PlaybookRun r where r.id = :id and r.tenantId = :tenantId")
    Optional<PlaybookRun> lockByIdAndTenantId(@Param("id") UUID id, @Param("tenantId") UUID tenantId);

    /** For the worker, which gets the id from the database, not from a request. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from PlaybookRun r where r.id = :id")
    Optional<PlaybookRun> lockById(@Param("id") UUID id);

    boolean existsByPlaybookIdAndAlertIdAndTriggerType(UUID playbookId, UUID alertId, PlaybookEnums.TriggerType triggerType);

    long countByPlaybookIdAndTriggerTypeAndStartedAtAfter(UUID playbookId, PlaybookEnums.TriggerType triggerType,
                                                         Instant after);
}
