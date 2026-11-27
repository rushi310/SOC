package com.cybersoc.intel;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface IntelReportRepository extends JpaRepository<IntelReport, UUID> {
    Optional<IntelReport> findByIdAndTenantId(UUID id, UUID tenantId);
}
