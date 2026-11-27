package com.cybersoc.common.system;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.time.Clock;
import java.time.Instant;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.info.BuildProperties;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Lightweight endpoint the frontend uses to confirm it can reach the API
 * (topbar "systems operational" indicator, environment label).
 * Infrastructure health checks should use /actuator/health instead.
 */
@RestController
@RequestMapping("/api/v1/system")
@Tag(name = "System", description = "API metadata")
public class SystemInfoController {

    /** Response DTO. Records are immutable and serialise cleanly with Jackson. */
    public record SystemInfoResponse(String name, String version, String environment, Instant serverTime) {}

    private final String version;
    private final String environment;
    private final Clock clock;

    public SystemInfoController(
            ObjectProvider<BuildProperties> buildProperties,
            @Value("${spring.profiles.active:${spring.profiles.default:local}}") String environment,
            ObjectProvider<Clock> clock) {
        // BuildProperties exists only when Maven generated build-info (absent in some IDE runs).
        BuildProperties build = buildProperties.getIfAvailable();
        this.version = build != null ? build.getVersion() : "dev";
        this.environment = environment;
        this.clock = clock.getIfAvailable(Clock::systemUTC);
    }

    @GetMapping("/info")
    @Operation(summary = "API name, version and environment")
    public SystemInfoResponse info() {
        return new SystemInfoResponse("CyberSOC Enterprise API", version, environment, Instant.now(clock));
    }
}
