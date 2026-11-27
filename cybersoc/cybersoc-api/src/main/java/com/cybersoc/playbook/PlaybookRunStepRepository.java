package com.cybersoc.playbook;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface PlaybookRunStepRepository extends JpaRepository<PlaybookRunStep, UUID> {
    List<PlaybookRunStep> findByRunIdOrderByStepIndex(UUID runId);

    Optional<PlaybookRunStep> findByIdAndRunId(UUID id, UUID runId);

    List<PlaybookRunStep> findByStatusAndNextAttemptAtLessThanEqual(PlaybookEnums.StepStatus status, Instant at);
}
