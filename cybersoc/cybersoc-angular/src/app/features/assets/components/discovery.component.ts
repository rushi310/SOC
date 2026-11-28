import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { BehaviorSubject, Observable, map, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import {
  CRITICALITIES,
  Criticality,
  DISCOVERY_SOURCES,
  DiscoveryRunDetail,
  DiscoveryRunSummary,
  DiscoverySource
} from '../models/asset.models';
import { AssetsApiService } from '../services/assets-api.service';

/** SIMULATED discovery runs and a form to start one. */
@Component({
  selector: 'app-discovery-list',
  template: `
    <section class="cs-page">
      <header class="cs-page-header"><div><h1>Asset discovery</h1>
        <p>Find hosts the inventory does not know yet. Every source is SIMULATED: nothing is scanned, results are generated
          from the scope.</p></div></header>
      <div class="cs-grid">
        <div class="cs-card cs-table-card" *ngIf="state$ | async as state">
          <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading runs..."></app-state-message>
          <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
          <ng-container *ngIf="state.status === 'ready'">
            <app-state-message *ngIf="!state.data.length" type="empty" message="No discovery runs yet."></app-state-message>
            <div class="cs-table-scroll" *ngIf="state.data.length">
              <table class="cs-simple-table">
                <tr><th>Run</th><th>Source</th><th>Scope</th><th class="num">Found</th><th class="num">Known</th><th class="num">To review</th><th>Started</th></tr>
                <tr *ngFor="let r of state.data">
                  <td><a class="mono" [routerLink]="[r.id]">{{ r.reference }}</a></td>
                  <td>{{ sourceLabel(r.source) }}</td>
                  <td class="mono-cell">{{ r.scope }}</td>
                  <td class="num">{{ r.found }}</td>
                  <td class="num">{{ r.matched }}</td>
                  <td class="num"><span [class.cs-badge]="r.pending > 0" [class.pending]="r.pending > 0">{{ r.pending }}</span></td>
                  <td>{{ r.startedAt | date: 'dd MMM, HH:mm' }} · {{ r.startedByName }}</td>
                </tr>
              </table>
            </div>
          </ng-container>
        </div>
        <aside class="side" *appHasPermission="permission.AssetsManage">
          <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="start()">
            <div class="cs-card-header"><h3>Run discovery</h3></div>
            <mat-form-field appearance="outline"><mat-label>Source</mat-label>
              <mat-select formControlName="source"><mat-option *ngFor="let s of sources" [value]="s.value">{{ s.label }}</mat-option></mat-select>
              <mat-hint>{{ hint() }}</mat-hint></mat-form-field>
            <mat-form-field appearance="outline"><mat-label>Scope</mat-label>
              <input matInput formControlName="scope" maxlength="100" required>
              <mat-error>A scope is required.</mat-error></mat-form-field>
            <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
            <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy"><mat-icon>radar</mat-icon> Run (simulated)</button>
          </form>
        </aside>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DiscoveryListComponent implements OnDestroy {
  readonly permission = Permission;
  readonly sources = DISCOVERY_SOURCES;
  readonly runner = new ActionRunner(this.cdr);
  readonly form = this.fb.nonNullable.group({
    source: 'SIM_NETWORK_SCAN' as DiscoverySource, scope: ['', [Validators.required, Validators.maxLength(100)]]
  });
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<DiscoveryRunSummary[]>> = this.refresh$.pipe(
    switchMap((_, n) => reloadState(this.api.runs(), n > 0)));

  constructor(private readonly api: AssetsApiService, private readonly router: Router, private readonly route: ActivatedRoute,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  hint(): string {
    return this.sources.find((s) => s.value === this.form.controls.source.value)?.hint ?? '';
  }

  sourceLabel(source: DiscoverySource): string {
    return this.sources.find((s) => s.value === source)?.label ?? source;
  }

  start(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.discover(v.source, v.scope), (run) => this.router.navigate([run.summary.id], { relativeTo: this.route }));
  }
}

/** One discovery run: matched hosts (last-seen updated) and new hosts to accept or ignore. */
@Component({
  selector: 'app-discovery-run',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/assets/discovery" class="back"><mat-icon>arrow_back</mat-icon> Discovery</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading run..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as run">
          <header class="cs-page-header"><div>
            <p class="mono">{{ run.summary.reference }}</p>
            <h1>{{ run.summary.scope }}</h1>
            <p>{{ run.summary.found }} host(s) found: {{ run.summary.matched }} already in the inventory, {{ run.summary.newCount }} new.
              <span class="cs-badge neutral">SIMULATED</span></p></div></header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <div class="cs-card cs-table-card">
            <div class="cs-table-scroll">
              <table class="cs-simple-table">
                <tr><th *ngIf="run.canReview"></th><th>Host</th><th>IP</th><th>Type</th><th>Operating system</th><th>Result</th></tr>
                <tr *ngFor="let r of run.results">
                  <td *ngIf="run.canReview"><mat-checkbox *ngIf="r.reviewStatus === 'PENDING'" [checked]="selected.has(r.id)"
                      (change)="toggle(r.id)" [aria-label]="'Select ' + r.hostname"></mat-checkbox></td>
                  <td>{{ r.hostname }}</td>
                  <td class="mono-cell">{{ r.ipAddress || '—' }}</td>
                  <td>{{ r.assetType | enumLabel }}</td>
                  <td>{{ r.operatingSystem || '—' }}</td>
                  <td><ng-container [ngSwitch]="r.reviewStatus">
                    <span *ngSwitchCase="'PENDING'" class="cs-badge pending">New: to review</span>
                    <span *ngSwitchCase="'IGNORED'" class="muted">Ignored</span>
                    <span *ngSwitchDefault>{{ r.reviewStatus === 'UPDATED' ? 'Known: last seen updated' : 'Added' }}
                      <a class="mono" *ngIf="r.assetId" [routerLink]="['/assets/inventory', r.assetId]">{{ r.assetReference }}</a></span>
                  </ng-container></td>
                </tr>
              </table>
            </div>
          </div>
          <div class="cs-actions review-bar" *ngIf="run.canReview && run.summary.pending > 0">
            <mat-form-field appearance="outline"><mat-label>Criticality of new assets</mat-label>
              <mat-select [value]="criticality" (selectionChange)="criticality = $event.value">
                <mat-option *ngFor="let c of criticalities" [value]="c">{{ c | enumLabel }}</mat-option></mat-select></mat-form-field>
            <button mat-flat-button color="primary" type="button" [disabled]="runner.busy || !selected.size" (click)="review(run, 'ACCEPT')">
              Add {{ selected.size }} to inventory</button>
            <button mat-stroked-button type="button" [disabled]="runner.busy || !selected.size" (click)="review(run, 'IGNORE')">Ignore</button>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DiscoveryRunComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  readonly criticalities = CRITICALITIES;
  criticality: Criticality = 'MEDIUM';
  readonly selected = new Set<string>();
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<DiscoveryRunDetail>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.run(id), n > 0)))));

  constructor(private readonly api: AssetsApiService, private readonly route: ActivatedRoute,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  toggle(id: string): void {
    if (this.selected.has(id)) {
      this.selected.delete(id);
    } else {
      this.selected.add(id);
    }
  }

  review(run: DiscoveryRunDetail, decision: 'ACCEPT' | 'IGNORE'): void {
    this.runner.run(this.api.review(run.summary.id, [...this.selected], decision, decision === 'ACCEPT' ? this.criticality : null),
      () => {
        this.selected.clear();
        this.reload();
      });
  }
}
