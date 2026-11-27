import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, FormControl, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, debounceTime, of, startWith, switchMap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { ActorSummary, CAMPAIGN_STATUSES, CampaignStatus, CampaignSummary } from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

/** Campaigns: coordinated activity, optionally attributed to a threat actor. */
@Component({
  selector: 'app-campaign-list',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>Campaigns</h1>
          <p>Coordinated activity grouped by objective and time, with the actor behind it when known.</p>
        </div>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="button" *appHasPermission="permission.IntelManage"
                  (click)="adding = !adding"><mat-icon>add</mat-icon> New campaign</button>
        </div>
      </header>

      <div class="cs-card narrow add-card" *ngIf="adding">
        <form class="cs-form" [formGroup]="form" (ngSubmit)="create()">
          <mat-form-field appearance="outline"><mat-label>Name</mat-label>
            <input matInput formControlName="name" maxlength="120" required></mat-form-field>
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
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <div class="cs-actions">
            <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Create campaign</button>
            <button mat-button type="button" (click)="adding = false">Cancel</button>
          </div>
        </form>
      </div>

      <div class="cs-filters">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Search</mat-label>
          <mat-icon matPrefix>search</mat-icon>
          <input matInput [formControl]="search" placeholder="Name or objective" maxlength="100">
        </mat-form-field>
      </div>

      <div class="cs-card" *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No campaigns yet."></app-state-message>
          <ul class="tab rows card-rows">
            <li *ngFor="let c of state.data; trackBy: trackById">
              <span class="grow"><a [routerLink]="[c.id]"><strong>{{ c.name }}</strong></a>
                <small>{{ c.actorName ? 'Attributed to ' + c.actorName : 'Unattributed' }}</small></span>
              <span class="cs-status" [attr.data-status]="c.status">{{ c.status | enumLabel }}</span>
              <small>{{ c.indicatorCount }} indicator(s)</small>
            </li>
          </ul>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class CampaignListComponent implements OnDestroy {
  readonly permission = Permission;
  readonly statuses = CAMPAIGN_STATUSES;
  adding = false;

  readonly search = new FormControl('', { nonNullable: true });
  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(120)]],
    actorId: '',
    status: ['ACTIVE' as CampaignStatus],
    objective: ['', Validators.maxLength(500)]
  });
  readonly runner = new ActionRunner(this.cdr);
  private readonly reload$ = new BehaviorSubject<void>(undefined);

  readonly actors$: Observable<ActorSummary[]> = this.api.actors().pipe(catchError(() => of([])));
  readonly state$: Observable<LoadState<CampaignSummary[]>> = combineLatest([
    this.search.valueChanges.pipe(debounceTime(300), startWith('')),
    this.reload$
  ]).pipe(switchMap(([q]) => toLoadState(this.api.campaigns({ q }))));

  constructor(private readonly api: IntelApiService, private readonly router: Router, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.reload$.next();
  }

  create(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.createCampaign({
      name: v.name.trim(), actorId: v.actorId || null, status: v.status, objective: v.objective.trim() || null,
      description: null, firstSeen: null, lastSeen: null
    }), (campaign) => this.router.navigate(['/threat-intelligence/campaigns', campaign.id]));
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
