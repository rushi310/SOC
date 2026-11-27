import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import {
  BehaviorSubject,
  Observable,
  Subject,
  catchError,
  combineLatest,
  finalize,
  forkJoin,
  map,
  of,
  switchMap,
  takeUntil
} from 'rxjs';

import { AuthService } from '../../../../core/auth/auth.service';
import { ApiError } from '../../../../core/models/api.model';
import { Assignee, AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { Permission } from '../../../../core/auth/auth.models';
import { AlertAction, AlertDetail, AlertDisposition, AlertEvent, AlertIndicator, DISPOSITIONS } from '../../models/alert.models';
import { AlertsApiService } from '../../services/alerts-api.service';

interface DetailData {
  alert: AlertDetail;
  events: AlertEvent[];
}

/**
 * One alert: facts, the actions the caller may take right now (from `allowedActions`, computed by the API from
 * the alert's status and the caller's permissions) and its history. Every change sends the version the analyst
 * last saw; if a colleague changed the alert meanwhile, the API answers 409 and the page reloads.
 */
@Component({
  selector: 'app-alert-detail',
  templateUrl: './alert-detail.component.html',
  styleUrls: ['./alert-detail.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AlertDetailComponent implements OnDestroy {
  readonly dispositions = DISPOSITIONS;

  readonly assignForm = this.fb.nonNullable.group({ assigneeId: '' });
  readonly escalateForm = this.fb.nonNullable.group({ note: ['', [Validators.required, Validators.maxLength(2000)]] });
  readonly closeForm = this.fb.nonNullable.group({
    disposition: ['', Validators.required],
    note: ['', Validators.maxLength(2000)]
  });
  readonly reopenForm = this.fb.nonNullable.group({ reason: ['', [Validators.required, Validators.maxLength(2000)]] });
  readonly commentForm = this.fb.nonNullable.group({ text: ['', [Validators.required, Validators.maxLength(4000)]] });

  busy = false;
  actionError: ApiError | null = null;

  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  private readonly destroy$ = new Subject<void>();

  readonly state$: Observable<LoadState<DetailData>> = combineLatest([
    this.route.paramMap.pipe(map((p) => p.get('id') ?? '')),
    this.refresh$
  ]).pipe(switchMap(([id]) => toLoadState(forkJoin({ alert: this.api.get(id), events: this.api.events(id) }))));

  /** Threat intelligence for this alert; only requested for users who can read intel (null = not shown). */
  readonly intel$: Observable<AlertIndicator[] | null> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => (this.auth.hasPermission(Permission.IntelRead)
      ? this.api.indicators(id).pipe(catchError(() => of([])))
      : of(null)))
  );

  /** Requested only when the template shows the assignment control (caller holds alerts.assign). */
  readonly assignees$: Observable<Assignee[]> = this.directory.assignees('ALERTS').pipe(catchError(() => of([])));

  constructor(
    private readonly api: AlertsApiService,
    private readonly directory: AssigneeDirectoryService,
    private readonly auth: AuthService,
    private readonly route: ActivatedRoute,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  can(alert: AlertDetail, action: AlertAction): boolean {
    return alert.allowedActions.includes(action);
  }

  assign(alert: AlertDetail): void {
    this.run(this.api.assign(alert, this.assignForm.getRawValue().assigneeId || null), () => this.assignForm.reset());
  }

  assignToMe(alert: AlertDetail): void {
    const me = this.auth.currentUser?.id;
    if (me) {
      this.run(this.api.assign(alert, me));
    }
  }

  start(alert: AlertDetail): void {
    this.run(this.api.start(alert));
  }

  escalate(alert: AlertDetail): void {
    if (this.escalateForm.invalid) {
      this.escalateForm.markAllAsTouched();
      return;
    }
    this.run(this.api.escalate(alert, this.escalateForm.getRawValue().note.trim()), () => this.escalateForm.reset());
  }

  close(alert: AlertDetail): void {
    if (this.closeForm.invalid) {
      this.closeForm.markAllAsTouched();
      return;
    }
    const { disposition, note } = this.closeForm.getRawValue();
    this.run(this.api.close(alert, disposition as AlertDisposition, note.trim()), () => this.closeForm.reset());
  }

  reopen(alert: AlertDetail): void {
    if (this.reopenForm.invalid) {
      this.reopenForm.markAllAsTouched();
      return;
    }
    this.run(this.api.reopen(alert, this.reopenForm.getRawValue().reason.trim()), () => this.reopenForm.reset());
  }

  comment(alert: AlertDetail): void {
    if (this.commentForm.invalid) {
      this.commentForm.markAllAsTouched();
      return;
    }
    this.run(this.api.comment(alert.id, this.commentForm.getRawValue().text.trim()), () => this.commentForm.reset());
  }

  reload(): void {
    this.refresh$.next();
  }

  describe(event: AlertEvent): string {
    switch (event.type) {
      case 'STATUS_CHANGED':
        return `Status ${label(event.fromValue)} → ${label(event.toValue)}`;
      case 'ASSIGNED':
        return event.fromValue ? `Reassigned from ${event.fromValue} to ${event.toValue}` : `Assigned to ${event.toValue}`;
      case 'UNASSIGNED':
        return `Unassigned${event.fromValue ? ' from ' + event.fromValue : ''}`;
      case 'COMMENT':
        return 'Comment';
      case 'LINKED_TO_INCIDENT':
        return `Escalated into incident ${event.toValue}`;
      case 'UNLINKED_FROM_INCIDENT':
        return `Removed from incident ${event.fromValue}`;
    }
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }

  /** Runs one action; on success (or a version conflict) reloads alert and history. */
  private run(request: Observable<unknown>, onSuccess?: () => void): void {
    this.busy = true;
    this.actionError = null;
    request
      .pipe(
        finalize(() => {
          this.busy = false;
          this.cdr.markForCheck();
        }),
        takeUntil(this.destroy$)
      )
      .subscribe({
        next: () => {
          onSuccess?.();
          this.reload();
        },
        error: (error: ApiError) => {
          this.actionError = error;
          if (error.code === 'CONCURRENT_MODIFICATION') {
            this.reload();
          }
        }
      });
  }
}

function label(value: string | null): string {
  return value ? value.replace(/_/g, ' ').toLowerCase() : '—';
}
