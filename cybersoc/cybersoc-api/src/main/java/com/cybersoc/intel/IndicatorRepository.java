package com.cybersoc.intel;

import com.cybersoc.common.domain.ObservableType;
import jakarta.persistence.LockModeType;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface IndicatorRepository extends JpaRepository<Indicator, UUID> {
    Optional<Indicator> findByIdAndTenantId(UUID id, UUID tenantId);

    /** Results of an enrichment are applied one after the other. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select i from Indicator i where i.id = :id and i.tenantId = :tenantId")
    Optional<Indicator> lockByIdAndTenantId(@Param("id") UUID id, @Param("tenantId") UUID tenantId);

    Optional<Indicator> findByTenantIdAndTypeAndValue(UUID tenantId, ObservableType type, String value);

    List<Indicator> findByTenantIdAndIdIn(UUID tenantId, Collection<UUID> ids);
}
