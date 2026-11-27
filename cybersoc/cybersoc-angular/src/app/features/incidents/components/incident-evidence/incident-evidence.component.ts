import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { EVIDENCE_KINDS, EvidenceItem, EvidenceKind, IncidentDetail } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

/**
 * Evidence register: indicators and artefact references with who collected them and when (chain of custody).
 * Items are immutable once recorded. File uploads arrive with object storage in a later phase.
 */
@Component({
  selector: 'app-incident-evidence',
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
          <input matInput formControlName="value" placeholder="IP, domain, hash, log line, file path...">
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
export class IncidentEvidenceComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly kinds = EVIDENCE_KINDS;
  editable = false;
  readonly form = this.fb.nonNullable.group({
    kind: ['IP_ADDRESS' as EvidenceKind, Validators.required],
    label: ['', [Validators.required, Validators.maxLength(200)]],
    value: ['', [Validators.required, Validators.maxLength(10_000)]],
    sha256: ['', Validators.pattern(/^[0-9a-fA-F]{64}$/)]
  });
  readonly runner = new ActionRunner(this.cdr);

  private current: IncidentDetail | null = null;
  private readonly incident$ = new ReplaySubject<IncidentDetail>(1);
  readonly state$: Observable<LoadState<EvidenceItem[]>> = this.incident$.pipe(
    switchMap((incident, n) => reloadState(this.api.evidence(incident.id), n > 0))
  );

  @Input() set incident(value: IncidentDetail) {
    this.current = value;
    this.editable = value.capabilities.update && value.status !== 'CLOSED';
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
