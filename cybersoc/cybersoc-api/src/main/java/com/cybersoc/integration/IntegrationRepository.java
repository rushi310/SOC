package com.cybersoc.integration;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface IntegrationRepository extends JpaRepository<Integration, UUID> {
    Optional<Integration> findByIdAndTenantId(UUID id, UUID tenantId);

    Optional<Integration> findByIngestTokenHash(String hash);

    boolean existsByTenantIdAndNameIgnoreCase(UUID tenantId, String name);

    boolean existsByTenantIdAndNameIgnoreCaseAndIdNot(UUID tenantId, String name, UUID id);

    List<Integration> findByEnabledTrue();
}
