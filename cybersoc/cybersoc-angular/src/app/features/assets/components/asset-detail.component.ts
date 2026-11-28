import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, map, of, shareReplay, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { AuthService } from '../../../core/auth/auth.service';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import {
  AssetDetail,
  AssetEvent,
  AssetRisk,
  LinkTargetType,
  Relations,
  Suggestion,
  riskBand,
  targetRoute
} from '../models/asset.models';
import { AssetsApiService } from '../services/assets-api.service';

interface View {
  asset: AssetDetail;
  relations: Relations;
  history: AssetEvent[];
}

/** One asset: facts, risk and its factors, linked alerts/incidents/investigations with suggestions, and history. */
@Component({
  selector: 'app-asset-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/assets/inventory" class="back"><mat-icon>arrow_back</mat-icon> Inventory</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading asset..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data.asset as a">
          <header class="cs-page-header">
            <div>
              <p class="mono">{{ a.summary.reference }}</p>
              <h1>{{ a.summary.hostname }}</h1>
              <div class="cs-actions">
                <span class="cs-badge" [ngClass]="'sev-' + a.summary.criticality.toLowerCase()">{{ a.summary.criticality | enumLabel }} criticality</span>
                <span class="cs-badge neutral">{{ a.summary.assetType | enumLabel }}</span>
                <span class="cs-badge neutral">{{ a.summary.environment | enumLabel }}</span>
                <span class="cs-badge neutral">{{ a.summary.dataClassification | enumLabel }} data</span>
                <span class="cs-badge pending" *ngIf="a.summary.internetFacing">Internet-facing</span>
                <span class="cs-badge neutral" *ngIf="a.summary.status === 'RETIRED'">Retired</span>
              </div>
            </div>
            <div class="cs-actions lifecycle" *ngIf="a.capabilities.manage">
              <a mat-stroked-button [routerLink]="['edit']"><mat-icon>edit</mat-icon> Edit</a>
              <button mat-stroked-button type="button" [disabled]="runner.busy" (click)="setRetired(a, a.summary.status === 'ACTIVE')">
                {{ a.summary.status === 'ACTIVE' ? 'Retire' : 'Reactivate' }}</button>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

          <div class="cs-grid">
            <div class="side">
              <div class="cs-card">
                <div class="cs-card-header"><h3>Details</h3></div>
                <dl class="cs-facts">
                  <dt>IP address</dt><dd>{{ a.summary.ipAddress || '—' }}</dd>
                  <dt>Operating system</dt><dd>{{ a.summary.operatingSystem || '—' }}</dd>
                  <dt>Owner</dt><dd>{{ a.summary.ownerName || '—' }}</dd>
                  <dt>Owning team</dt><dd>{{ a.summary.ownerTeam || '—' }}</dd>
                  <dt>Business unit</dt><dd>{{ a.businessUnit || '—' }}</dd>
                  <dt>Location</dt><dd>{{ a.location || '—' }}</dd>
                  <dt>Tags</dt><dd>{{ a.summary.tags.join(', ') || '—' }}</dd>
                  <dt>Source</dt><dd>{{ a.source === 'DISCOVERY' ? 'Discovery (simulated)' : 'Added manually' }}</dd>
                  <dt>First seen</dt><dd>{{ a.firstSeenAt ? (a.firstSeenAt | date: 'dd MMM yyyy') : '—' }}</dd>
                  <dt>Last seen</dt><dd>{{ a.summary.lastSeenAt ? (a.summary.lastSeenAt | date: 'dd MMM, HH:mm') : '—' }}</dd>
                </dl>
                <p class="text" *ngIf="a.description">{{ a.description }}</p>
              </div>

              <div class="cs-card">
                <div class="cs-card-header"><h3>Related records</h3></div>
                <form class="tab inline" [formGroup]="linkForm" (ngSubmit)="link(a)" *ngIf="a.capabilities.manage">
                  <mat-form-field appearance="outline"><mat-label>Type</mat-label>
                    <mat-select formControlName="type"><mat-option *ngFor="let t of linkTypes" [value]="t">{{ t | enumLabel }}</mat-option></mat-select></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Reference</mat-label>
                    <input matInput formControlName="reference" placeholder="ALT-000123" maxlength="20"></mat-form-field>
                  <mat-form-field appearance="outline" class="grow"><mat-label>Note</mat-label>
                    <input matInput formControlName="note" maxlength="500"></mat-form-field>
                  <button mat-stroked-button type="submit" [disabled]="runner.busy">Link</button>
                </form>
                <app-state-message *ngIf="!state.data.relations.links.length" type="empty" message="Not linked to any record you can see."></app-state-message>
                <ul class="tab rows">
                  <li *ngFor="let l of state.data.relations.links">
                    <span class="cs-badge neutral">{{ l.type | enumLabel }}</span>
                    <a class="mono" [routerLink]="route(l.type, l.targetId)">{{ l.reference }}</a>
                    <span class="grow">{{ l.title }} <small>{{ l.state | enumLabel }} · {{ l.origin === 'AUTOMATIC' ? 'linked automatically' : 'linked by ' + l.linkedByName }}
                      · {{ l.linkedAt | date: 'dd MMM, HH:mm' }}{{ l.note ? ' · ' + l.note : '' }}</small></span>
                    <button mat-icon-button type="button" *ngIf="a.capabilities.manage" [disabled]="runner.busy"
                            [attr.aria-label]="'Unlink ' + l.reference" (click)="unlink(a, l.id)"><mat-icon>link_off</mat-icon></button>
                  </li>
                </ul>
                <ng-container *ngIf="state.data.relations.suggestions.length">
                  <p class="section-title">Mentioned but not linked</p>
                  <ul class="tab rows">
                    <li *ngFor="let s of state.data.relations.suggestions">
                      <span class="cs-badge neutral">{{ s.type | enumLabel }}</span>
                      <a class="mono" [routerLink]="route(s.type, s.targetId)">{{ s.reference }}</a>
                      <span class="grow">{{ s.title }} <small>{{ s.reason }} · {{ s.at | date: 'dd MMM, HH:mm' }}</small></span>
                      <button mat-stroked-button type="button" *ngIf="a.capabilities.manage" [disabled]="runner.busy" (click)="linkSuggestion(a, s)">Link</button>
                    </li>
                  </ul>
                </ng-container>
              </div>
            </div>

            <aside class="side">
              <div class="cs-card" *ngIf="risk$ | async as risk">
                <div class="cs-card-header"><h3>Risk</h3></div>
                <div class="score"><div><span class="big risk" [attr.data-band]="band(risk.score)">{{ risk.score }}</span><small>of 100</small></div>
                  <div><span class="big">{{ risk.liveExposures.length }}</span><small>live exposures</small></div>
                  <div><span class="big">{{ risk.openAlerts }}</span><small>open alerts (30 d)</small></div></div>
                <ul class="plain-rows">
                  <li *ngFor="let f of risk.factors"><span>{{ f.label }}</span><small>{{ f.effect }}</small></li>
                </ul>
                <p class="section-title" *ngIf="risk.liveExposures.length">Exposures</p>
                <ul class="plain-rows">
                  <li *ngFor="let e of risk.liveExposures">
                    <a [routerLink]="['/exposure/exposures', e.id]"><span class="mono">{{ e.reference }}</span> {{ e.title }}</a>
                    <small>{{ e.severity | enumLabel }} · {{ e.status | enumLabel }} · risk {{ e.riskScore }}{{ e.overdue ? ' · overdue' : '' }}</small>
                  </li>
                </ul>
              </div>
              <div class="cs-card">
                <div class="cs-card-header"><h3>History</h3></div>
                <ol class="cs-timeline">
                  <li *ngFor="let e of state.data.history">
                    <strong>{{ e.type | enumLabel }}</strong>&nbsp;<small>{{ e.createdAt | date: 'dd MMM, HH:mm' }} · {{ e.actorName || 'system' }}</small>
                    <div class="muted small">{{ describe(e) }}</div>
                  </li>
                </ol>
              </div>
            </aside>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AssetDetailComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  readonly linkTypes: LinkTargetType[] = ['ALERT', 'INCIDENT', 'INVESTIGATION'];
  readonly band = riskBand;
  readonly route = targetRoute;
  readonly linkForm = this.fb.nonNullable.group({
    type: 'ALERT' as LinkTargetType, reference: ['', [Validators.required, Validators.maxLength(20)]], note: ''
  });

  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  private readonly id$ = this.activated.paramMap.pipe(map((p) => p.get('id') ?? ''), shareReplay(1));

  readonly state$: Observable<LoadState<View>> = this.id$.pipe(
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(combineLatest({
      asset: this.api.get(id), relations: this.api.relations(id), history: this.api.history(id)
    }), n > 0)))));

  /** Only for users who can read exposures (null = card hidden). */
  readonly risk$: Observable<AssetRisk | null> = combineLatest([this.id$, this.refresh$]).pipe(
    switchMap(([id]) => this.auth.hasPermission(Permission.ExposuresRead)
      ? this.api.risk(id).pipe(catchError(() => of(null))) : of(null)));

  constructor(private readonly api: AssetsApiService, private readonly activated: ActivatedRoute,
              private readonly auth: AuthService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  setRetired(asset: AssetDetail, retired: boolean): void {
    this.runner.run(this.api.setRetired(asset, retired), () => this.reload());
  }

  link(asset: AssetDetail): void {
    if (this.linkForm.invalid) {
      this.linkForm.markAllAsTouched();
      return;
    }
    const v = this.linkForm.getRawValue();
    this.runner.run(this.api.link(asset.summary.id, v.type, v.reference, v.note), () => {
      this.linkForm.reset({ type: v.type, reference: '', note: '' });
      this.reload();
    });
  }

  linkSuggestion(asset: AssetDetail, s: Suggestion): void {
    this.runner.run(this.api.link(asset.summary.id, s.type, s.reference, s.reason), () => this.reload());
  }

  unlink(asset: AssetDetail, linkId: string): void {
    this.runner.run(this.api.unlink(asset.summary.id, linkId), () => this.reload());
  }

  describe(e: AssetEvent): string {
    const d = e.details;
    switch (e.type) {
      case 'UPDATED':
        return 'Changed: ' + Object.keys(d).join(', ');
      case 'LINKED':
      case 'UNLINKED':
        return `${d['reference'] ?? ''}${d['automatic'] ? ' (automatic)' : ''}`;
      case 'SEEN':
      case 'DISCOVERED':
        return `Discovery run ${d['run'] ?? ''} (simulated)`;
      default:
        return '';
    }
  }
}
