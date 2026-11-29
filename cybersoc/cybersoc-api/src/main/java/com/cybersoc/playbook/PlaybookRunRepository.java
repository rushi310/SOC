package com.cybersoc.playbook;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface PlaybookRunRepository extends JpaRepository<PlaybookRun, UUID> {
    Optional<PlaybookRun> findByIdAndTenantId(UUID id, UUID tenantId);

    boolean existsByPlaybookIdAndAlertIdAndTriggerType(UUID playbookId, UUID alertId, PlaybookEnums.TriggerType triggerType);

    long countByPlaybookIdAndTriggerTypeAndStartedAtAfter(UUID playbookId, PlaybookEnums.TriggerType triggerType,
                                                         Instant after);
}
