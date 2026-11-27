/**
 * Contracts shared with the Spring Boot API (cybersoc-api).
 *
 * - Successful responses return the DTO directly (or a PageResponse for lists).
 * - Failed responses use RFC 7807 "Problem Details" (application/problem+json),
 *   extended with a machine-readable `code`, a `traceId` and field-level `errors`.
 */

/** Paginated list response. Mirrors com.cybersoc.common.api.PageResponse. */
export interface PageResponse<T> {
  content: T[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
}

export interface FieldError {
  field: string;
  message: string;
}

/** Problem Details body as produced by GlobalExceptionHandler on the backend. */
export interface ProblemDetail {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  instance?: string;
  code?: string;
  traceId?: string;
  errors?: FieldError[];
}

/** Normalised error every component receives, whatever went wrong. */
export interface ApiError {
  /** HTTP status; 0 means the server could not be reached. */
  status: number;
  code: string;
  message: string;
  fieldErrors: FieldError[];
  traceId?: string;
}
