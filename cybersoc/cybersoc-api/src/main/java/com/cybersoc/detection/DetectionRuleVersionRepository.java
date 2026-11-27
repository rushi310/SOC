package com.cybersoc.detection;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface DetectionRuleVersionRepository extends JpaRepository<DetectionRuleVersion, UUID> {
    Optional<DetectionRuleVersion> findByRuleIdAndVersionNo(UUID ruleId, int versionNo);
}
