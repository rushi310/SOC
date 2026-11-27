package com.cybersoc.investigation;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface InvestigationEvidenceRepository extends JpaRepository<InvestigationEvidence, UUID> {}
