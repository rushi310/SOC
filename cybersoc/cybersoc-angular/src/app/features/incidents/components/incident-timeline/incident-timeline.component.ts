import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { IncidentDetail, TimelineEntry } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

/** Everything that happened to the incident, newest first, plus free-text notes. */
@Component({
  selector: 'app-incident-timeline',
  template: `
    <div class="tab">
      <form class="inline" *ngIf="canNote" [formGroup]="form" (ngSubmit)="add()">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Add a note</mat-label>
          <input matInput formControlName="text" maxlength="4000">
        </mat-form-field>
        <button mat-stroked-button type="submit" [disabled]="runner.busy">Add note</button>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ol class="cs-timeline" *ngIf="state.status === 'ready'">
          <li *ngFor="let e of state.data; trackBy: trackById">
            <div class="meta">{{ e.createdAt | date: 'medium' }} · {{ e.actorName || 'System' }} · {{ e.type | enumLabel }}</div>
            <div class="text">{{ e.summary }}</div>
          </li>
        </ol>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentTimelineComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  canNote = false;
  readonly form = this.fb.nonNullable.group({ text: ['', [Validators.required, Validators.maxLength(4000)]] });
  readonly runner = new ActionRunner(this.cdr);

  private current: IncidentDetail | null = null;
  private readonly incident$ = new ReplaySubject<IncidentDetail>(1);
  readonly state$: Observable<LoadState<TimelineEntry[]>> = this.incident$.pipe(
    switchMap((incident, n) => reloadState(this.api.timeline(incident.id), n > 0))
  );

  @Input() set incident(value: IncidentDetail) {
    this.current = value;
    this.canNote = value.capabilities.update;
    this.incident$.next(value);
  }

  constructor(private readonly api: IncidentsApiService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  add(): void {
    if (!this.current || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    this.runner.run(this.api.addNote(this.current.id, this.form.getRawValue().text.trim()), () => {
      this.form.reset();
      this.changed.emit();
    });
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
