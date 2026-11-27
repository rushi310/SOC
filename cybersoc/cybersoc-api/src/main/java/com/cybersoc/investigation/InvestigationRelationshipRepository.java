package com.cybersoc.investigation;

import com.cybersoc.investigation.InvestigationEnums.Relation;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Tenant-scoped lookups: a row of another tenant is simply "not found". */
interface InvestigationRelationshipRepository extends JpaRepository<InvestigationRelationship, UUID> {
    Optional<InvestigationRelationship> findByIdAndInvestigationIdAndTenantId(UUID id, UUID investigationId, UUID tenantId);

    boolean existsBySourceIdAndTargetIdAndRelation(UUID sourceId, UUID targetId, Relation relation);
}
