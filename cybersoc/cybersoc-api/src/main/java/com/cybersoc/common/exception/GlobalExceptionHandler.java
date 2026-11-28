package com.cybersoc.common.exception;

import jakarta.validation.ConstraintViolationException;
import java.util.Comparator;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.lang.Nullable;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Turns every exception into an RFC 7807 Problem Details response
 * ({@code application/problem+json}) with three extra properties:
 *
 * <ul>
 *   <li>{@code code}: stable machine-readable error code</li>
 *   <li>{@code traceId}: matches the X-Request-Id header and the server log line</li>
 *   <li>{@code errors}: field-level validation messages (validation failures only)</li>
 * </ul>
 *
 * <p>Extending {@link ResponseEntityExceptionHandler} means Spring MVC's own exceptions
 * (404 no handler, 405 method not allowed, 415 unsupported media type ...) get the same format.
 */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /** One invalid field in a request body or parameter. */
    public record FieldViolation(String field, String message) {}

    /** Published when a @PreAuthorize check denies an authenticated user (audited by the audit module). */
    public record AccessDeniedEvent(String path) {}

    private final ApplicationEventPublisher events;

    public GlobalExceptionHandler(ApplicationEventPublisher events) {
        this.events = events;
    }

    @ExceptionHandler(BusinessException.class)
    public ProblemDetail handleBusiness(BusinessException ex) {
        log.debug("Business rule rejected request: {} - {}", ex.getCode(), ex.getMessage());
        return ProblemDetailFactory.create(ex.getStatus(), ex.getCode(), ex.getMessage());
    }

    /**
     * {@code @PreAuthorize} denials are thrown inside the controller call, after the security filter
     * chain, so they arrive here. Without this handler they would fall through to the 500 handler.
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ProblemDetail handleAccessDenied(AccessDeniedException ex, WebRequest request) {
        events.publishEvent(new AccessDeniedEvent(request.getDescription(false).replace("uri=", "")));
        return ProblemDetailFactory.create(HttpStatus.FORBIDDEN, "FORBIDDEN",
                "You do not have permission to perform this action.");
    }

    @ExceptionHandler(AuthenticationException.class)
    public ProblemDetail handleAuthentication(AuthenticationException ex) {
        return ProblemDetailFactory.create(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Authentication is required.");
    }

    @ExceptionHandler(ObjectOptimisticLockingFailureException.class)
    public ProblemDetail handleOptimisticLock(ObjectOptimisticLockingFailureException ex) {
        return ProblemDetailFactory.create(HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                "The resource was changed by someone else. Refresh and try again.");
    }

    /** Violations of @Validated method parameters (e.g. @RequestParam @Min(1) int page). */
    @ExceptionHandler(ConstraintViolationException.class)
    public ProblemDetail handleConstraintViolation(ConstraintViolationException ex) {
        List<FieldViolation> errors = ex.getConstraintViolations().stream()
                .map(v -> new FieldViolation(lastPathSegment(v.getPropertyPath().toString()), v.getMessage()))
                .sorted(Comparator.comparing(FieldViolation::field))
                .toList();
        return validationProblem(errors);
    }

    /** Last line of defence: log everything, reveal nothing. */
    @ExceptionHandler(Exception.class)
    public ProblemDetail handleUnexpected(Exception ex) {
        log.error("Unhandled exception", ex);
        return ProblemDetailFactory.create(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR",
                "An unexpected error occurred. Quote the trace id when contacting support.");
    }

    /** @Valid @RequestBody failures. */
    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        List<FieldViolation> errors = ex.getBindingResult().getFieldErrors().stream()
                .map(fe -> new FieldViolation(fe.getField(), fe.getDefaultMessage()))
                .sorted(Comparator.comparing(FieldViolation::field))
                .toList();
        return ResponseEntity.badRequest().body(validationProblem(errors));
    }

    /** Constraint annotations directly on controller parameters (@RequestParam @Max(100) int size). */
    @Override
    protected ResponseEntity<Object> handleHandlerMethodValidationException(
            HandlerMethodValidationException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        List<FieldViolation> errors = ex.getParameterValidationResults().stream()
                .flatMap(result -> result.getResolvableErrors().stream().map(error -> new FieldViolation(
                        error instanceof FieldError fe ? fe.getField() : result.getMethodParameter().getParameterName(),
                        error.getDefaultMessage())))
                .sorted(Comparator.comparing(FieldViolation::field))
                .toList();
        return ResponseEntity.badRequest().body(validationProblem(errors));
    }

    /** Malformed JSON. The default message would echo parser internals, so replace it. */
    @Override
    protected ResponseEntity<Object> handleHttpMessageNotReadable(
            HttpMessageNotReadableException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        // A chunked body that crossed RequestSizeLimitFilter's limit while Jackson was reading it.
        for (Throwable t = ex; t != null; t = t.getCause()) {
            if (t instanceof com.cybersoc.common.web.RequestSizeLimitFilter.PayloadTooLargeException tooLarge) {
                return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(ProblemDetailFactory.create(
                        HttpStatus.PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE", tooLarge.getMessage()));
            }
        }
        return ResponseEntity.badRequest().body(ProblemDetailFactory.create(
                HttpStatus.BAD_REQUEST, "MALFORMED_REQUEST", "The request body could not be read."));
    }

    /** Every other Spring MVC exception: keep Spring's status/detail, add code + traceId. */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(
            Exception ex, @Nullable Object body, HttpHeaders headers, HttpStatusCode statusCode, WebRequest request) {
        // For Spring's own ErrorResponse exceptions the body arrives as null and is only
        // built inside super, so enrich the response it returns rather than the argument.
        ResponseEntity<Object> response = super.handleExceptionInternal(ex, body, headers, statusCode, request);
        if (response != null && response.getBody() instanceof ProblemDetail problemDetail) {
            ProblemDetailFactory.enrich(problemDetail, "HTTP_" + statusCode.value());
        }
        return response;
    }

    private static ProblemDetail validationProblem(List<FieldViolation> errors) {
        ProblemDetail body = ProblemDetailFactory.create(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED",
                "One or more fields are invalid.");
        body.setProperty("errors", errors);
        return body;
    }

    private static String lastPathSegment(String path) {
        int dot = path.lastIndexOf('.');
        return dot >= 0 ? path.substring(dot + 1) : path;
    }
}
