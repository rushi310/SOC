package com.cybersoc.audit;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.export.CsvExport;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Read-only audit trail of the caller's tenant: search with filters, the actions in use, and a bounded CSV export. */
@RestController
@RequestMapping("/api/v1/audit-logs")
@Validated
@Tag(name = "Audit")
public class AuditLogController {

    public record AuditLogResponse(
            UUID id, String action, String outcome, UUID actorUserId, String actorEmail,
            String targetType, String targetId, String ipAddress, String traceId,
            Map<String, Object> details, Instant createdAt) {

        static AuditLogResponse from(AuditQueryRepository.Row r) {
            return new AuditLogResponse(r.id(), r.action(), r.outcome(), r.actorUserId(), r.actorEmail(), r.targetType(),
                    r.targetId(), r.ipAddress(), r.traceId(), r.details(), r.createdAt());
        }
    }

    static final int EXPORT_LIMIT = 10_000;
    private static final String READ = "hasAuthority('" + Permissions.AUDIT_READ + "')";

    private final AuditQueryRepository queries;
    private final AuditService audit;
    private final CurrentUserProvider currentUserProvider;
    private final ObjectMapper json;

    public AuditLogController(AuditQueryRepository queries, AuditService audit, CurrentUserProvider currentUserProvider,
                              ObjectMapper json) {
        this.queries = queries;
        this.audit = audit;
        this.currentUserProvider = currentUserProvider;
        this.json = json;
    }

    @GetMapping
    @PreAuthorize(READ)
    @Transactional(readOnly = true)
    @Operation(summary = "Audit events for the caller's tenant, newest first; q matches actor, action, target id or details")
    @SuppressWarnings("java:S107")
    public PageResponse<AuditLogResponse> list(
            @RequestParam(required = false) String q,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String outcome,
            @RequestParam(required = false) String targetType,
            @RequestParam(required = false) String targetId,
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        UUID tenantId = currentUserProvider.require().tenantId();
        PageResponse<AuditQueryRepository.Row> rows = queries.search(tenantId,
                filter(q, action, outcome, targetType, targetId, from, to), page, size);
        return new PageResponse<>(rows.content().stream().map(AuditLogResponse::from).toList(), rows.page(), rows.size(),
                rows.totalElements(), rows.totalPages());
    }

    @GetMapping("/actions")
    @PreAuthorize(READ)
    @Transactional(readOnly = true)
    @Operation(summary = "The actions recorded for the caller's tenant (filter choices)")
    public List<String> actions() {
        return queries.actions(currentUserProvider.require().tenantId());
    }

    @GetMapping("/export")
    @PreAuthorize(READ)
    @Transactional
    @Operation(summary = "CSV of the matching events (newest 10,000), formula-safe; the export itself is audited")
    @SuppressWarnings("java:S107")
    public ResponseEntity<byte[]> export(
            @RequestParam(required = false) String q,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String outcome,
            @RequestParam(required = false) String targetType,
            @RequestParam(required = false) String targetId,
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to) {
        CurrentUser user = currentUserProvider.require();
        List<AuditQueryRepository.Row> rows = queries.export(user.tenantId(),
                filter(q, action, outcome, targetType, targetId, from, to), EXPORT_LIMIT);
        StringBuilder csv = new StringBuilder(CsvExport.BOM).append(CsvExport.row(List.of("Time (UTC)", "Action", "Outcome",
                "Actor", "Target type", "Target id", "IP address", "Trace id", "Details")));
        for (AuditQueryRepository.Row r : rows) {
            csv.append(CsvExport.row(Arrays.asList(r.createdAt().toString(), r.action(), r.outcome(), r.actorEmail(),
                    r.targetType(), r.targetId(), r.ipAddress(), r.traceId(), write(r.details()))));
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("rows", rows.size());
        putIfSet(details, "q", q);
        putIfSet(details, "action", action);
        putIfSet(details, "outcome", outcome);
        putIfSet(details, "targetType", targetType);
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), "AUDIT_EXPORTED", AuditLog.Outcome.SUCCESS,
                "audit_log", null, ClientInfo.current(), details));
        return ResponseEntity.ok().contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename("audit-log.csv").build().toString())
                .header("X-Content-Type-Options", "nosniff")
                .body(csv.toString().getBytes(StandardCharsets.UTF_8));
    }

    @SuppressWarnings("java:S107")
    private static AuditQueryRepository.Filter filter(String q, String action, String outcome, String targetType,
                                                      String targetId, String from, String to) {
        if (outcome != null && !outcome.isBlank() && !outcome.equalsIgnoreCase("SUCCESS") && !outcome.equalsIgnoreCase("FAILURE")
                && !outcome.equalsIgnoreCase("REQUESTED")) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "outcome must be SUCCESS, FAILURE or REQUESTED.");
        }
        for (String text : new String[] {q, action, targetType, targetId}) {
            if (text != null && text.length() > 200) {
                throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "Filters are limited to 200 characters.");
            }
        }
        return new AuditQueryRepository.Filter(q, action, outcome, targetType, targetId, instant(from), instant(to));
    }

    private static Instant instant(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(text.trim());
        } catch (DateTimeParseException e) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "Dates use ISO-8601, e.g. 2026-11-27T00:00:00Z.");
        }
    }

    private static void putIfSet(Map<String, Object> map, String key, String value) {
        if (value != null && !value.isBlank()) {
            map.put(key, value.trim());
        }
    }

    private String write(Map<String, Object> details) {
        try {
            return json.writeValueAsString(details);
        } catch (JacksonException e) {
            return "{}";
        }
    }
}
