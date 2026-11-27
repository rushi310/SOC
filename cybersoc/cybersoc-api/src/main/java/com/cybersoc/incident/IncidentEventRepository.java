package com.cybersoc.incident;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface IncidentEventRepository extends JpaRepository<IncidentEvent, UUID> {}
