package com.cybersoc.detection;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface DetectionTestCaseRepository extends JpaRepository<DetectionTestCase, UUID> {
    List<DetectionTestCase> findByRuleIdOrderByCreatedAt(UUID ruleId);

    Optional<DetectionTestCase> findByIdAndRuleId(UUID id, UUID ruleId);

    long countByRuleId(UUID ruleId);
}
