import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, map, of, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  ActorSummary,
  CAMPAIGN_STATUSES,
  CampaignDetail,
  CampaignStatus,
  IndicatorSummary
} from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

/** A campaign with its indicators; editable (including attribution) with intel.manage. */
@Component({
  selector: 'app-campaign-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink=".." class="back"><mat-icon>arrow_back</mat-icon> Campaigns</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>

      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as v">
          <header class="cs-page-header">
            <div>
              <h1>{{ v.campaign.name }}</h1>
              <p>{{ v.campaign.objective || 'No objective recorded' }}</p>
              <div class="cs-actions">
                <span class="cs-status" [attr.data-status]="v.campaign.status">{{ v.campaign.status | enumLabel }}</span>
                <a *ngIf="v.campaign.actorId" class="cs-badge neutral" [routerLink]="['../../actors', v.campaign.actorId]">
                  {{ v.campaign.actorName }}</a>
              </div>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

          <div class="cs-grid">
            <div class="cs-card">
              <p class="text" *ngIf="v.campaign.description">{{ v.campaign.description }}</p>
              <h4 class="section-title">Indicators ({{ v.indicators.length }})</h4>
              <ul class="tab rows">
                <li *ngIf="!v.indicators.length" class="muted">No indicators in this campaign.</li>
                <li *ngFor="let i of v.indicators; trackBy: trackById">
                  <span class="cs-badge" [ngClass]="'verdict-' + i.verdict.toLowerCase()">{{ i.verdict | enumLabel }}</span>
                  <a class="mono grow" [routerLink]="['../../indicators', i.id]">{{ i.value }}</a>
                  <small>{{ i.type | enumLabel }}</small>
                </li>
              </ul>
            </div>
            <aside class="side">
              <div class="cs-card" *ngIf="v.campaign.capabilities.manage">
                <div class="cs-card-header"><h3>Edit campaign</h3></div>
                <form class="cs-form" [formGroup]="form" (ngSubmit)="save(v.campaign)">
                  <mat-form-field appearance="outline"><mat-label>Name</mat-label>
                    <input matInput formControlName="name" maxlength="120"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Threat actor</mat-label>
                    <mat-select formControlName="actorId">
                      <mat-option value="">Unattributed</mat-option>
                      <mat-option *ngFor="let a of actors$ | async" [value]="a.id">{{ a.name }}</mat-option>
                    </mat-select></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Status</mat-label>
                    <mat-select formControlName="status">
                      <mat-option *ngFor="let s of statuses" [value]="s">{{ s | enumLabel }}</mat-option>
                    </mat-select></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Objective</mat-label>
                    <input matInput formControlName="objective" maxlength="500"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>First seen</mat-label>
                    <input matInput type="date" formControlName="firstSeen"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Last seen</mat-label>
                    <input matInput type="date" formControlName="lastSeen"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Description</mat-label>
                    <textarea matInput formControlName="description" rows="4"></textarea></mat-form-field>
                  <button mat-stroked-button type="submit" [disabled]="runner.busy">Save campaign</button>
                </form>
              </div>
            </aside>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class CampaignDetailComponent implements OnDestroy {
  readonly statuses = CAMPAIGN_STATUSES;
  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(120)]],
    actorId: '',
    status: ['ACTIVE' as CampaignStatus],
    objective: '',
    firstSeen: '',
    lastSeen: '',
    description: ''
  });
  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly actors$: Observable<ActorSummary[]> = this.api.actors().pipe(catchError(() => of([])));
  readonly state$: Observable<LoadState<{ campaign: CampaignDetail; indicators: IndicatorSummary[] }>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(combineLatest({
      campaign: this.api.campaign(id),
      indicators: this.api.indicatorsFor({ campaignId: id })
    }), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const c = state.data.campaign;
        this.form.reset({ name: c.name, actorId: c.actorId ?? '', status: c.status, objective: c.objective ?? '',
          firstSeen: c.firstSeen ?? '', lastSeen: c.lastSeen ?? '', description: c.description ?? '' });
      }
    })
  );

  constructor(private readonly api: IntelApiService, private readonly route: ActivatedRoute,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  save(campaign: CampaignDetail): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.updateCampaign(campaign, {
      name: v.name.trim(), actorId: v.actorId || null, status: v.status, objective: v.objective.trim() || null,
      description: v.description.trim() || null, firstSeen: v.firstSeen || null, lastSeen: v.lastSeen || null
    }), () => this.reload(), (error: ApiError) => {
      if (error.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
