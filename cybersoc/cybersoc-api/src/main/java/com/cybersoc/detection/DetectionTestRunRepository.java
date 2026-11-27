package com.cybersoc.detection;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface DetectionTestRunRepository extends JpaRepository<DetectionTestRun, UUID> {
    Optional<DetectionTestRun> findFirstByRuleIdAndVersionNoOrderByCreatedAtDesc(UUID ruleId, int versionNo);
}
