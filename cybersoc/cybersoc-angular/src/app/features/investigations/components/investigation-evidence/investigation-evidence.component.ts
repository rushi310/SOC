import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  INVESTIGATION_EVIDENCE_KINDS,
  InvestigationDetail,
  InvestigationEvidence,
  InvestigationEvidenceKind
} from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';

/**
 * Evidence register with chain of custody (collector, time, optional SHA-256). Items are immutable once recorded;
 * artefacts themselves live in their own stores and are referenced here.
 */
@Component({
  selector: 'app-investigation-evidence',
  template: `
    <div class="tab">
      <form class="inline" *ngIf="editable" [formGroup]="form" (ngSubmit)="add()">
        <mat-form-field appearance="outline">
          <mat-label>Kind</mat-label>
          <mat-select formControlName="kind">
            <mat-option *ngFor="let k of kinds" [value]="k">{{ k | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Label</mat-label>
          <input matInput formControlName="label" maxlength="200">
        </mat-form-field>
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Value</mat-label>
          <input matInput formControlName="value" placeholder="Log line, query result, storage reference...">
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>SHA-256 (optional)</mat-label>
          <input matInput formControlName="sha256" maxlength="64">
          <mat-error>64 hexadecimal characters.</mat-error>
        </mat-form-field>
        <button mat-stroked-button type="submit" [disabled]="runner.busy">Add evidence</button>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No evidence recorded yet."></app-state-message>
          <ul class="rows">
            <li *ngFor="let e of state.data; trackBy: trackById">
              <span class="cs-badge neutral">{{ e.kind | enumLabel }}</span>
              <span class="grow">{{ e.label }}<small class="mono">{{ e.value }}</small>
                <small *ngIf="e.sha256" class="mono">sha256 {{ e.sha256 }}</small></span>
              <small>{{ e.collectedByName }} · {{ e.collectedAt | date: 'dd MMM, HH:mm' }}</small>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationEvidenceComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly kinds = INVESTIGATION_EVIDENCE_KINDS;
  editable = false;
  readonly form = this.fb.nonNullable.group({
    kind: ['LOG_EXCERPT' as InvestigationEvidenceKind, Validators.required],
    label: ['', [Validators.required, Validators.maxLength(200)]],
    value: ['', [Validators.required, Validators.maxLength(10_000)]],
    sha256: ['', Validators.pattern(/^[0-9a-fA-F]{64}$/)]
  });
  readonly runner = new ActionRunner(this.cdr);

  private current: InvestigationDetail | null = null;
  private readonly investigation$ = new ReplaySubject<InvestigationDetail>(1);
  readonly state$: Observable<LoadState<InvestigationEvidence[]>> = this.investigation$.pipe(
    switchMap((inv, n) => reloadState(this.api.evidence(inv.id), n > 0))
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
    if (!this.current || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(
      this.api.addEvidence(this.current.id, { kind: v.kind, label: v.label.trim(), value: v.value.trim(), sha256: v.sha256 || null }),
      () => {
        this.form.reset();
        this.changed.emit();
      }
    );
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
