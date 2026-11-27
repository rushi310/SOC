import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { InvestigationDetail, InvestigationNote, InvestigationTimelineEntry } from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';

/** Working notes, newest first. Append-only: a correction is a new note, so the reasoning stays on record. */
@Component({
  selector: 'app-investigation-notes',
  template: `
    <div class="tab">
      <form class="cs-form" *ngIf="editable" [formGroup]="form" (ngSubmit)="add()">
        <mat-form-field appearance="outline">
          <mat-label>New note</mat-label>
          <textarea matInput formControlName="text" rows="3" maxlength="10000"
                    placeholder="Findings, reasoning, next steps"></textarea>
        </mat-form-field>
        <div class="cs-actions"><button mat-stroked-button type="submit" [disabled]="runner.busy">Add note</button></div>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No notes yet."></app-state-message>
          <ol class="cs-timeline">
            <li *ngFor="let n of state.data; trackBy: trackById">
              <div class="meta">{{ n.createdAt | date: 'medium' }} · {{ n.authorName || '—' }}</div>
              <div class="text note-body">{{ n.body }}</div>
            </li>
          </ol>
        </ng-container>
      </ng-container>
    </div>
  `,
  styles: ['.note-body { white-space: pre-wrap; }'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationNotesComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  editable = false;
  readonly form = this.fb.nonNullable.group({ text: ['', [Validators.required, Validators.maxLength(10_000)]] });
  readonly runner = new ActionRunner(this.cdr);

  private current: InvestigationDetail | null = null;
  private readonly investigation$ = new ReplaySubject<InvestigationDetail>(1);
  readonly state$: Observable<LoadState<InvestigationNote[]>> = this.investigation$.pipe(
    switchMap((inv, n) => reloadState(this.api.notes(inv.id), n > 0))
  );

  @Input() set investigation(value: InvestigationDetail) {
    this.current = value;
    this.editable = value.capabilities.manage && value.status !== 'CONCLUDED';
    this.investigation$.next(value);
  }

  constructor(private readonly api: InvestigationsApiService, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  add(): void {
    const text = this.form.getRawValue().text.trim();
    if (!this.current || this.form.invalid || !text) {
      this.form.markAllAsTouched();
      return;
    }
    this.runner.run(this.api.addNote(this.current.id, text), () => {
      this.form.reset();
      this.changed.emit();
    });
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}

/** Everything that happened to the investigation, newest first (read-only; notes are added on the Notes tab). */
@Component({
  selector: 'app-investigation-timeline',
  template: `
    <div class="tab">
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
export class InvestigationTimelineComponent {
  private readonly investigation$ = new ReplaySubject<InvestigationDetail>(1);
  readonly state$: Observable<LoadState<InvestigationTimelineEntry[]>> = this.investigation$.pipe(
    switchMap((inv, n) => reloadState(this.api.timeline(inv.id), n > 0))
  );

  @Input() set investigation(value: InvestigationDetail) {
    this.investigation$.next(value);
  }

  constructor(private readonly api: InvestigationsApiService) {}

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
