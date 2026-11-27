package com.cybersoc.incident;

import com.cybersoc.incident.IncidentEnums.TaskStatus;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface IncidentTaskRepository extends JpaRepository<IncidentTask, UUID> {

    Optional<IncidentTask> findByIdAndIncidentIdAndTenantId(UUID id, UUID incidentId, UUID tenantId);

    long countByIncidentIdAndStatusIn(UUID incidentId, Collection<TaskStatus> statuses);
}
