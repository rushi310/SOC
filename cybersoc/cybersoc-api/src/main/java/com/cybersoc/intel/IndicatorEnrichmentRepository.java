package com.cybersoc.intel;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface IndicatorEnrichmentRepository extends JpaRepository<IndicatorEnrichment, UUID> {}
