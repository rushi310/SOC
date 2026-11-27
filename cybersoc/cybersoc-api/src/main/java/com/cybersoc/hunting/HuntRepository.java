package com.cybersoc.hunting;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface HuntRepository extends JpaRepository<Hunt, UUID> {
    Optional<Hunt> findByIdAndTenantId(UUID id, UUID tenantId);
}
