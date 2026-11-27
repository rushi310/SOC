package com.cybersoc.incident;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface IncidentEvidenceRepository extends JpaRepository<IncidentEvidence, UUID> {}
