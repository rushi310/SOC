import { Observable, catchError, map, of, startWith } from 'rxjs';

import { ApiError } from '../../core/models/api.model';

/**
 * The three states every data-driven widget renders. Using one discriminated union means a
 * template can never show stale data together with an error, or forget the loading state.
 */
export type LoadState<T> =
  | { status: 'loading' }
  | { status: 'ready'; data: T }
  | { status: 'error'; error: ApiError };

/** Wraps a request: emits `loading` immediately, then `ready` or `error`. Never errors itself. */
export function toLoadState<T>(source: Observable<T>): Observable<LoadState<T>> {
  return source.pipe(
    map((data): LoadState<T> => ({ status: 'ready', data })),
    startWith<LoadState<T>>({ status: 'loading' }),
    catchError((error: ApiError) => of<LoadState<T>>({ status: 'error', error }))
  );
}
