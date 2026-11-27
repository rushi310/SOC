import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, catchError, of, switchMap } from 'rxjs';

import { Assignee, AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { IncidentDetail, IncidentTask, TASK_STATUSES, TaskStatus } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

/** Response tasks. Open tasks block closing the incident (enforced by the API). */
@Component({
  selector: 'app-incident-tasks',
  template: `
    <div class="tab">
      <form class="inline" *ngIf="editable" [formGroup]="form" (ngSubmit)="add()">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>New task</mat-label>
          <input matInput formControlName="title" maxlength="200" placeholder="e.g. Collect memory image from host">
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Assignee</mat-label>
          <mat-select formControlName="assigneeId">
            <mat-option value="">Unassigned</mat-option>
            <mat-option *ngFor="let u of assignees$ | async" [value]="u.id">{{ u.displayName }}</mat-option>
          </mat-select>
        </mat-form-field>
        <button mat-stroked-button type="submit" [disabled]="runner.busy">Add task</button>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No tasks yet."></app-state-message>
          <ul class="rows">
            <li *ngFor="let t of state.data; trackBy: trackById" [class.done]="t.status === 'DONE' || t.status === 'CANCELLED'">
              <span class="grow">{{ t.title }}<small>{{ t.assigneeName || 'Unassigned' }}</small></span>
              <mat-form-field appearance="outline" class="compact" *ngIf="editable; else readonlyStatus">
                <mat-select [value]="t.status" (selectionChange)="setStatus(t, $event.value)" [disabled]="runner.busy"
                            [attr.aria-label]="'Status of ' + t.title">
                  <mat-option *ngFor="let s of statuses" [value]="s">{{ s | enumLabel }}</mat-option>
                </mat-select>
              </mat-form-field>
              <ng-template #readonlyStatus><span class="cs-badge neutral">{{ t.status | enumLabel }}</span></ng-template>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentTasksComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly statuses = TASK_STATUSES;
  editable = false;
  readonly form = this.fb.nonNullable.group({ title: ['', [Validators.required, Validators.maxLength(200)]], assigneeId: '' });
  readonly runner = new ActionRunner(this.cdr);
  readonly assignees$: Observable<Assignee[]> = this.directory.assignees('INCIDENTS').pipe(catchError(() => of([])));

  private current: IncidentDetail | null = null;
  private readonly incident$ = new ReplaySubject<IncidentDetail>(1);
  readonly state$: Observable<LoadState<IncidentTask[]>> = this.incident$.pipe(
    switchMap((incident, n) => reloadState(this.api.tasks(incident.id), n > 0))
  );

  @Input() set incident(value: IncidentDetail) {
    this.current = value;
    this.editable = value.capabilities.update && value.status !== 'CLOSED';
    this.incident$.next(value);
  }

  constructor(
    private readonly api: IncidentsApiService,
    private readonly directory: AssigneeDirectoryService,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  add(): void {
    if (!this.current || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const { title, assigneeId } = this.form.getRawValue();
    this.runner.run(this.api.createTask(this.current.id, { title: title.trim(), assigneeId: assigneeId || null, dueAt: null }), () => {
      this.form.reset();
      this.changed.emit();
    });
  }

  setStatus(task: IncidentTask, status: TaskStatus): void {
    if (this.current) {
      this.runner.run(this.api.updateTask(this.current.id, task, { status }), () => this.changed.emit());
    }
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
