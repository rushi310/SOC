package com.cybersoc.common.exception;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.common.web.CorrelationIdFilter;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Verifies the API error contract that the Angular HttpErrorInterceptor depends on.
 * Uses a throw-away controller so the handler is tested independently of business modules.
 */
@WebMvcTest(controllers = GlobalExceptionHandlerTest.ProbeController.class)
@Import(GlobalExceptionHandlerTest.ProbeController.class) // filters such as CorrelationIdFilter are auto-included
@ActiveProfiles("test") // never read a developer's local .env during tests
class GlobalExceptionHandlerTest {

    @Autowired
    private MockMvc mvc;

    @Test
    void validationErrorsReturn400WithFieldErrors() throws Exception {
        mvc.perform(post("/probe/alerts").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.errors[0].field").value("severity"))
                .andExpect(jsonPath("$.errors[1].field").value("title"));
    }

    @Test
    void malformedJsonReturns400WithoutParserDetails() throws Exception {
        mvc.perform(post("/probe/alerts").contentType(MediaType.APPLICATION_JSON).content("{not json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("MALFORMED_REQUEST"))
                .andExpect(jsonPath("$.detail").value("The request body could not be read."));
    }

    @Test
    void notFoundReturns404WithCode() throws Exception {
        mvc.perform(get("/probe/alerts/ALT-404"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("RESOURCE_NOT_FOUND"))
                .andExpect(jsonPath("$.detail").value("Alert 'ALT-404' was not found."));
    }

    @Test
    void businessExceptionUsesItsOwnStatusAndCode() throws Exception {
        mvc.perform(get("/probe/conflict"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("ALERT_ALREADY_CLOSED"));
    }

    @Test
    void unexpectedExceptionReturnsGeneric500AndNeverLeaksInternals() throws Exception {
        mvc.perform(get("/probe/boom"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(content().string(not(containsString("SECRET_CONNECTION_STRING"))))
                .andExpect(content().string(not(containsString("IllegalStateException"))));
    }

    @Test
    void errorBodyTraceIdMatchesTheResponseHeader() throws Exception {
        mvc.perform(get("/probe/alerts/ALT-404").header(CorrelationIdFilter.HEADER, "trace-abc-123"))
                .andExpect(header().string(CorrelationIdFilter.HEADER, "trace-abc-123"))
                .andExpect(jsonPath("$.traceId").value("trace-abc-123"));
    }

    @Test
    void springMvcErrorsAlsoUseProblemDetailsWithCode() throws Exception {
        mvc.perform(post("/probe/conflict"))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.code").value("HTTP_405"));
    }

    @Test
    void accessDeniedFromMethodSecurityBecomes403NotA500() throws Exception {
        mvc.perform(get("/probe/denied"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    }

    // ---- test fixtures -------------------------------------------------------------

    /** This slice tests the error contract, not authorization, so allow every request through. */
    @TestConfiguration
    static class PermitAllSecurity {
        @Bean
        SecurityFilterChain permitAll(HttpSecurity http) throws Exception {
            return http.csrf(csrf -> csrf.disable()).authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();
        }
    }

    record CreateAlertRequest(@NotBlank String title, @NotNull String severity) {}

    @RestController
    static class ProbeController {

        @PostMapping("/probe/alerts")
        void create(@Valid @RequestBody CreateAlertRequest request) {
            // never reached in these tests
        }

        @GetMapping("/probe/alerts/{id}")
        void get(@PathVariable String id) {
            throw new ResourceNotFoundException("Alert", id);
        }

        @GetMapping("/probe/conflict")
        void conflict() {
            throw new BusinessException(HttpStatus.CONFLICT, "ALERT_ALREADY_CLOSED", "The alert is already closed.");
        }

        @GetMapping("/probe/denied")
        void denied() {
            throw new org.springframework.security.access.AccessDeniedException("no permission");
        }

        @GetMapping("/probe/boom")
        void boom() {
            throw new IllegalStateException("SECRET_CONNECTION_STRING=jdbc:postgresql://db/prod");
        }
    }
}
