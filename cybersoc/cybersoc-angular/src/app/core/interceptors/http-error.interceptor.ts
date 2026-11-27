import { HttpErrorResponse, HttpEvent, HttpHandler, HttpInterceptor, HttpRequest } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, catchError, throwError } from 'rxjs';

import { ApiError, ProblemDetail } from '../models/api.model';

/**
 * Converts every failed HTTP call into a typed ApiError so that components and
 * services never have to inspect raw HttpErrorResponse objects.
 *
 * It deliberately does NOT show UI (snackbars, redirects): the caller decides how
 * to present the error. 401 handling (token refresh / redirect to login) is added
 * by the auth interceptor in Phase 2.
 */
@Injectable()
export class HttpErrorInterceptor implements HttpInterceptor {
  intercept(request: HttpRequest<unknown>, next: HttpHandler): Observable<HttpEvent<unknown>> {
    return next.handle(request).pipe(
      catchError((error: unknown) => throwError(() => HttpErrorInterceptor.toApiError(error)))
    );
  }

  static toApiError(error: unknown): ApiError {
    if (!(error instanceof HttpErrorResponse)) {
      return { status: -1, code: 'CLIENT_ERROR', message: 'An unexpected error occurred.', fieldErrors: [] };
    }

    if (error.status === 0) {
      return {
        status: 0,
        code: 'NETWORK_ERROR',
        message: 'Unable to reach the CyberSOC API. Check your connection and try again.',
        fieldErrors: []
      };
    }

    const problem = HttpErrorInterceptor.asProblemDetail(error.error);
    return {
      status: error.status,
      code: problem?.code ?? `HTTP_${error.status}`,
      message: problem?.detail ?? problem?.title ?? HttpErrorInterceptor.defaultMessage(error.status),
      fieldErrors: problem?.errors ?? [],
      traceId: problem?.traceId
    };
  }

  private static asProblemDetail(body: unknown): ProblemDetail | null {
    return body !== null && typeof body === 'object' ? (body as ProblemDetail) : null;
  }

  private static defaultMessage(status: number): string {
    switch (status) {
      case 400: return 'The request was invalid.';
      case 401: return 'Your session has expired. Please sign in again.';
      case 403: return 'You do not have permission to perform this action.';
      case 404: return 'The requested resource was not found.';
      case 409: return 'The resource was changed by someone else. Refresh and try again.';
      case 429: return 'Too many requests. Please wait and try again.';
      default:
        return status >= 500 ? 'The server encountered an error. Please try again later.' : 'The request failed.';
    }
  }
}
