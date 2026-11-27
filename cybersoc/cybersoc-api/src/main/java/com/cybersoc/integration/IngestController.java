package com.cybersoc.integration;

import com.cybersoc.integration.IntegrationDtos.IngestRequest;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Event ingestion for connectors that push. Machine-to-machine: authenticated by the integration's ingest token in
 * {@code X-Ingest-Token} (only its SHA-256 is stored), not by a user JWT. At most 500 records per request.
 */
@RestController
@RequestMapping("/api/v1/ingest")
@Tag(name = "Ingestion")
public class IngestController {

    public static final String TOKEN_HEADER = "X-Ingest-Token";

    private final IngestionService ingestion;

    public IngestController(IngestionService ingestion) {
        this.ingestion = ingestion;
    }

    @PostMapping("/events")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Operation(summary = "Push records in the connector's format; invalid records are rejected one by one with a reason")
    public IngestionService.Result ingest(@RequestHeader(value = TOKEN_HEADER, required = false) String token,
                                          @Valid @RequestBody IngestRequest request) {
        return ingestion.push(token, request.events());
    }
}
