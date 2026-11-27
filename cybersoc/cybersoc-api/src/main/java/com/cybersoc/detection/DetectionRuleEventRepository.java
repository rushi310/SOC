package com.cybersoc.detection;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface DetectionRuleEventRepository extends JpaRepository<DetectionRuleEvent, UUID> {}
