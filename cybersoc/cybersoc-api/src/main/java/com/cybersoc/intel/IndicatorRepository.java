package com.cybersoc.intel;

import com.cybersoc.common.domain.ObservableType;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface IndicatorRepository extends JpaRepository<Indicator, UUID> {
    Optional<Indicator> findByIdAndTenantId(UUID id, UUID tenantId);

    Optional<Indicator> findByTenantIdAndTypeAndValue(UUID tenantId, ObservableType type, String value);

    List<Indicator> findByTenantIdAndIdIn(UUID tenantId, Collection<UUID> ids);
}
