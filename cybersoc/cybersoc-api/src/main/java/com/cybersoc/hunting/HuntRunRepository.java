package com.cybersoc.hunting;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface HuntRunRepository extends JpaRepository<HuntRun, UUID> {
    Optional<HuntRun> findByIdAndHuntIdAndTenantId(UUID id, UUID huntId, UUID tenantId);
}
