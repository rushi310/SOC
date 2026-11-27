package com.cybersoc.investigation;

import com.cybersoc.common.domain.ObservableType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface InvestigationObservableRepository extends JpaRepository<InvestigationObservable, UUID> {
    Optional<InvestigationObservable> findByIdAndInvestigationIdAndTenantId(UUID id, UUID investigationId, UUID tenantId);

    boolean existsByInvestigationIdAndTypeAndValue(UUID investigationId, ObservableType type, String value);
}
