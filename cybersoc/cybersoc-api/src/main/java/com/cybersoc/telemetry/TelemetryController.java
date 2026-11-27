package com.cybersoc.telemetry;

import com.cybersoc.security.Permissions;
import com.cybersoc.telemetry.TelemetryDtos.EventRow;
import com.cybersoc.telemetry.TelemetryDtos.FieldInfo;
import com.cybersoc.telemetry.TelemetryDtos.QueryResult;
import com.cybersoc.telemetry.TelemetryDtos.SearchRequest;
import com.cybersoc.telemetry.TelemetryDtos.ValidateRequest;
import com.cybersoc.telemetry.TelemetryDtos.ValidationResult;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Telemetry query language: field reference, validation, ad-hoc search and single events. All data is SIMULATED. */
@RestController
@RequestMapping("/api/v1/telemetry")
@Tag(name = "Telemetry")
public class TelemetryController {

    static final String READ = "hasAnyAuthority('" + Permissions.HUNTS_READ + "', '" + Permissions.DETECTIONS_READ + "')";
    static final String QUERY = "hasAnyAuthority('" + Permissions.HUNTS_MANAGE + "', '" + Permissions.DETECTIONS_MANAGE + "')";

    private final TelemetryService telemetry;

    public TelemetryController(TelemetryService telemetry) {
        this.telemetry = telemetry;
    }

    @GetMapping("/fields")
    @PreAuthorize(READ)
    @Operation(summary = "Fields of the query language, their types, operators and allowed values")
    public List<FieldInfo> fields() {
        return telemetry.fields();
    }

    @PostMapping("/validate")
    @PreAuthorize(READ)
    @Operation(summary = "Check a query without running it; problems come back with their position")
    public ValidationResult validate(@Valid @RequestBody ValidateRequest request) {
        return telemetry.validate(request.query(), !Boolean.FALSE.equals(request.allowAggregation()));
    }

    @PostMapping("/search")
    @PreAuthorize(QUERY)
    @Operation(summary = "Run an ad-hoc query over synthetic telemetry (default: last 7 days; at most 31 days)")
    public QueryResult search(@Valid @RequestBody SearchRequest request) {
        return telemetry.search(request.query(), request.from(), request.to(), request.limit());
    }

    @GetMapping("/events/{id}")
    @PreAuthorize(READ)
    public EventRow event(@PathVariable UUID id) {
        return telemetry.event(id);
    }
}
