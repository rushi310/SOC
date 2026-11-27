package com.cybersoc.intel;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface ThreatActorRepository extends JpaRepository<ThreatActor, UUID> {
    Optional<ThreatActor> findByIdAndTenantId(UUID id, UUID tenantId);

    boolean existsByTenantIdAndNameIgnoreCaseAndIdNot(UUID tenantId, String name, UUID id);

    boolean existsByTenantIdAndNameIgnoreCase(UUID tenantId, String name);
}
