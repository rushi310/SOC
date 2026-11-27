package com.cybersoc.incident;

import com.cybersoc.incident.IncidentEnums.ContainmentStatus;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface ContainmentActionRepository extends JpaRepository<ContainmentAction, UUID> {

    Optional<ContainmentAction> findByIdAndIncidentIdAndTenantId(UUID id, UUID incidentId, UUID tenantId);

    long countByIncidentIdAndStatusIn(UUID incidentId, Collection<ContainmentStatus> statuses);
}
