package com.cybersoc.audit;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Read-only audit trail for the caller's tenant. The admin UI for it arrives in Phase 13. */
@RestController
@RequestMapping("/api/v1/audit-logs")
@Tag(name = "Audit")
public class AuditLogController {

    public record AuditLogResponse(
            UUID id, String action, String outcome, UUID actorUserId, String actorEmail,
            String targetType, String targetId, String ipAddress, String traceId,
            Map<String, Object> details, Instant createdAt) {

        static AuditLogResponse from(AuditLog log) {
            return new AuditLogResponse(log.getId(), log.getAction(), log.getOutcome().name(), log.getActorUserId(),
                    log.getActorEmail(), log.getTargetType(), log.getTargetId(), log.getIpAddress(),
                    log.getTraceId(), log.getDetails(), log.getCreatedAt());
        }
    }

    private final AuditLogRepository repository;
    private final CurrentUserProvider currentUserProvider;

    public AuditLogController(AuditLogRepository repository, CurrentUserProvider currentUserProvider) {
        this.repository = repository;
        this.currentUserProvider = currentUserProvider;
    }

    @GetMapping
    @PreAuthorize("hasAuthority('" + Permissions.AUDIT_READ + "')")
    @Transactional(readOnly = true)
    @Operation(summary = "Audit events for the caller's tenant, newest first")
    public PageResponse<AuditLogResponse> list(
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        UUID tenantId = currentUserProvider.require().tenantId();
        return PageResponse.from(
                repository.findByTenantIdOrderByCreatedAtDesc(tenantId, PageRequest.of(page, size)),
                AuditLogResponse::from);
    }
}
