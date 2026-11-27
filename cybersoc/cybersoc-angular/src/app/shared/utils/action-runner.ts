import { ChangeDetectorRef } from '@angular/core';
import { Observable, Subject, finalize, takeUntil } from 'rxjs';

import { ApiError } from '../../core/models/api.model';

/**
 * Busy flag + error message for components that send commands (assign, approve, add task...).
 * Disables buttons while a request runs, shows the API's message on failure, and cancels the
 * request if the component is destroyed. Call `destroy()` from ngOnDestroy.
 */
export class ActionRunner {
  busy = false;
  error: ApiError | null = null;
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly cdr: ChangeDetectorRef) {}

  run<T>(request: Observable<T>, onSuccess: (value: T) => void, onError?: (error: ApiError) => void): void {
    this.busy = true;
    this.error = null;
    request
      .pipe(
        finalize(() => {
          this.busy = false;
          this.cdr.markForCheck();
        }),
        takeUntil(this.destroy$)
      )
      .subscribe({
        next: onSuccess,
        error: (error: ApiError) => {
          this.error = error;
          onError?.(error);
        }
      });
  }

  /** Shows a client-side validation error the same way as an API error. */
  fail(message: string, code = 'INVALID_INPUT'): void {
    this.error = { status: 400, code, message, fieldErrors: [] };
    this.cdr.markForCheck();
  }

  destroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }
}
