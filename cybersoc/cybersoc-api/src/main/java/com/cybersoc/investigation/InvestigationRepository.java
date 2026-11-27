package com.cybersoc.investigation;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface InvestigationRepository extends JpaRepository<Investigation, UUID> {
    Optional<Investigation> findByIdAndTenantId(UUID id, UUID tenantId);

    List<Investigation> findByTenantIdAndIdIn(UUID tenantId, Collection<UUID> ids);
}
