package com.cybersoc.playbook;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface PlaybookRepository extends JpaRepository<Playbook, UUID> {
    Optional<Playbook> findByIdAndTenantId(UUID id, UUID tenantId);

    boolean existsByTenantIdAndNameIgnoreCase(UUID tenantId, String name);

    boolean existsByTenantIdAndNameIgnoreCaseAndIdNot(UUID tenantId, String name, UUID id);

    List<Playbook> findByTenantIdAndStatusAndTriggerType(UUID tenantId, PlaybookEnums.PlaybookStatus status,
                                                         PlaybookEnums.TriggerType triggerType);
}
