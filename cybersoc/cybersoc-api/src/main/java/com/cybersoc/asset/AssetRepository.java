package com.cybersoc.asset;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface AssetRepository extends JpaRepository<Asset, UUID> {

    Optional<Asset> findByIdAndTenantId(UUID id, UUID tenantId);

    boolean existsByTenantIdAndHostname(UUID tenantId, String hostname);

    boolean existsByTenantIdAndHostnameAndIdNot(UUID tenantId, String hostname, UUID id);
}
