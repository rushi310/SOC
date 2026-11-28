package com.cybersoc.exposure;

import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface ExposureRepository extends JpaRepository<Exposure, UUID> {

    Optional<Exposure> findByIdAndTenantId(UUID id, UUID tenantId);

    List<Exposure> findByStatusAndAcceptedUntilLessThanEqual(ExposureStatus status, Instant now);
}
