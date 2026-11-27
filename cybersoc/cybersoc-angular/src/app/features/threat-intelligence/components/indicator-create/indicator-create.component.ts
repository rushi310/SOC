import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { Observable, catchError, of } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import {
  ActorSummary,
  CampaignSummary,
  INDICATOR_TYPES,
  IndicatorType,
  TLPS,
  Tlp,
  splitList
} from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

export const INDICATOR_HINTS: Record<IndicatorType, string> = {
  IP_ADDRESS: '203.0.113.7 or 2001:db8::1',
  DOMAIN: 'login.example.com (defanged [.] is fine)',
  URL: 'hxxps://example[.]com/path',
  FILE_HASH: 'MD5, SHA-1 or SHA-256'
};

/**
 * Creates an indicator. Leave the score empty to let enrichment score it; give one to pin an analyst assessment.
 * If the value already exists the page links to the existing indicator instead.
 */
@Component({
  selector: 'app-indicator-create',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>New indicator</h1>
          <p>The value is validated and normalised by the server (refanged, lower-cased, canonical IPs and URLs).</p>
        </div>
      </header>

      <div class="cs-card narrow">
        <form class="cs-form" [formGroup]="form" (ngSubmit)="submit()" novalidate>
          <mat-form-field appearance="outline">
            <mat-label>Type</mat-label>
            <mat-select formControlName="type">
              <mat-option *ngFor="let t of types" [value]="t">{{ t | enumLabel }}</mat-option>
            </mat-select>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Value</mat-label>
            <input matInput formControlName="value" [placeholder]="hints[form.controls.type.value]" maxlength="2048" required>
            <mat-error>A value is required.</mat-error>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>TLP</mat-label>
            <mat-select formControlName="tlp">
              <mat-option *ngFor="let t of tlps" [value]="t">TLP:{{ t }}</mat-option>
            </mat-select>
            <mat-hint>Who may receive this indicator (Traffic Light Protocol).</mat-hint>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Threat actor</mat-label>
            <mat-select formControlName="actorId">
              <mat-option value="">None</mat-option>
              <mat-option *ngFor="let a of actors$ | async" [value]="a.id">{{ a.name }}</mat-option>
            </mat-select>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Campaign</mat-label>
            <mat-select formControlName="campaignId">
              <mat-option value="">None</mat-option>
              <mat-option *ngFor="let c of campaigns$ | async" [value]="c.id">{{ c.name }}</mat-option>
            </mat-select>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Tags (comma-separated)</mat-label>
            <input matInput formControlName="tags" placeholder="c2, loader">
          </mat-form-field>
          <div class="score-row">
            <mat-form-field appearance="outline">
              <mat-label>Reputation 0–100 (optional)</mat-label>
              <input matInput type="number" min="0" max="100" formControlName="reputation">
            </mat-form-field>
            <mat-form-field appearance="outline">
              <mat-label>Confidence 0–100</mat-label>
              <input matInput type="number" min="0" max="100" formControlName="confidence">
            </mat-form-field>
          </div>
          <mat-form-field appearance="outline">
            <mat-label>Expires on (optional)</mat-label>
            <input matInput type="date" formControlName="expiresOn">
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Description</mat-label>
            <textarea matInput formControlName="description" rows="3"></textarea>
          </mat-form-field>

          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}
            <a *ngIf="existingId" [routerLink]="['..', existingId]">Open the existing indicator</a></p>
          <div class="cs-actions">
            <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Create indicator</button>
            <a mat-button routerLink="..">Cancel</a>
          </div>
        </form>
      </div>
    </section>
  `,
  styles: ['.score-row { display: flex; gap: 12px; flex-wrap: wrap; mat-form-field { flex: 1 1 180px; } }'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IndicatorCreateComponent implements OnDestroy {
  readonly types = INDICATOR_TYPES;
  readonly tlps = TLPS;
  readonly hints = INDICATOR_HINTS;
  existingId: string | null = null;

  readonly form = this.fb.group({
    type: this.fb.nonNullable.control<IndicatorType>('IP_ADDRESS'),
    value: this.fb.nonNullable.control('', [Validators.required, Validators.maxLength(2048)]),
    tlp: this.fb.nonNullable.control<Tlp>('AMBER'),
    actorId: this.fb.nonNullable.control(''),
    campaignId: this.fb.nonNullable.control(''),
    tags: this.fb.nonNullable.control(''),
    reputation: this.fb.control<number | null>(null, [Validators.min(0), Validators.max(100)]),
    confidence: this.fb.control<number | null>(null, [Validators.min(0), Validators.max(100)]),
    expiresOn: this.fb.nonNullable.control(''),
    description: this.fb.nonNullable.control('', Validators.maxLength(10_000))
  });

  readonly actors$: Observable<ActorSummary[]> = this.api.actors().pipe(catchError(() => of([])));
  readonly campaigns$: Observable<CampaignSummary[]> = this.api.campaigns().pipe(catchError(() => of([])));
  readonly runner = new ActionRunner(this.cdr);

  constructor(
    private readonly api: IntelApiService,
    private readonly router: Router,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  submit(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    const hasScore = v.reputation !== null && v.reputation !== undefined && `${v.reputation}` !== '';
    this.existingId = null;
    this.runner.run(
      this.api.createIndicator({
        type: v.type,
        value: v.value.trim(),
        tlp: v.tlp,
        description: v.description.trim() || null,
        tags: splitList(v.tags),
        actorId: v.actorId || null,
        campaignId: v.campaignId || null,
        reputation: hasScore ? Number(v.reputation) : null,
        confidence: hasScore ? Number(v.confidence ?? 50) : null,
        expiresAt: v.expiresOn ? new Date(`${v.expiresOn}T23:59:59Z`).toISOString() : null
      }),
      (indicator) => this.router.navigate(['/threat-intelligence/indicators', indicator.id]),
      (error: ApiError) => {
        if (error.code === 'INDICATOR_EXISTS') {
          this.api.lookup(v.type, v.value).subscribe((found) => {
            this.existingId = found?.id ?? null;
            this.cdr.markForCheck();
          });
        }
      }
    );
  }
}
