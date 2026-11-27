package com.cybersoc.alert;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Write-side access to alerts. Every lookup is scoped by tenant: an alert of another tenant is "not found". */
interface AlertRepository extends JpaRepository<Alert, UUID> {

    Optional<Alert> findByIdAndTenantId(UUID id, UUID tenantId);

    List<Alert> findByTenantIdAndIdIn(UUID tenantId, Collection<UUID> ids);
}
