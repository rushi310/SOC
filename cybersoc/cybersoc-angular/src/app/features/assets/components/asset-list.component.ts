import { ChangeDetectionStrategy, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { ActivatedRoute, Params, Router } from '@angular/router';
import { Observable, Subject, catchError, debounceTime, map, of, startWith, switchMap, takeUntil, tap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { PageResponse } from '../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../shared/utils/load-state';
import {
  ASSET_TYPES,
  AssetQuery,
  AssetSummary,
  CRITICALITIES,
  DEFAULT_ASSET_QUERY,
  ENVIRONMENTS,
  Facets,
  parseAssetQuery,
  riskBand
} from '../models/asset.models';
import { AssetsApiService } from '../services/assets-api.service';

/** Sub-navigation of the Assets section. */
@Component({
  selector: 'app-assets-shell',
  template: `
    <nav class="cs-subnav" aria-label="Asset sections">
      <a routerLink="inventory" routerLinkActive="active">Inventory</a>
      <a routerLink="discovery" routerLinkActive="active">Discovery</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AssetsShellComponent {}

export function toAssetParams(q: AssetQuery): Params {
  return {
    q: q.q.trim() || null,
    type: q.type.join(',') || null,
    criticality: q.criticality.join(',') || null,
    environment: q.environment.join(',') || null,
    status: q.status === 'ACTIVE' ? null : q.status,
    internetFacing: q.internetFacing || null,
    sort: q.sort === DEFAULT_ASSET_QUERY.sort ? null : q.sort,
    page: q.page || null
  };
}

/** The inventory: totals, server-side search and filters (held in the URL), sorted by risk by default. */
@Component({
  selector: 'app-asset-list',
  template: `
    <section class="cs-page" *ngIf="vm$ | async as vm">
      <header class="cs-page-header">
        <div>
          <h1>Asset inventory</h1>
          <p>What the SOC protects: ownership, classification, exposure and risk of every asset.</p>
        </div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.AssetsManage">
            <mat-icon>add</mat-icon> New asset</a>
          <button mat-icon-button type="button" aria-label="Refresh assets" (click)="refresh()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>

      <div class="kpi-row" *ngIf="facets$ | async as f">
        <div class="cs-card kpi"><small>Active assets</small><span class="big">{{ f.active }}</span></div>
        <div class="cs-card kpi"><small>Critical</small><span class="big">{{ f.byCriticality['CRITICAL'] || 0 }}</span></div>
        <div class="cs-card kpi"><small>Internet-facing</small><span class="big">{{ f.internetFacing }}</span></div>
        <div class="cs-card kpi"><small>Without an owner</small><span class="big">{{ f.unowned }}</span></div>
        <div class="cs-card kpi"><small>Retired</small><span class="big">{{ f.retired }}</span></div>
      </div>

      <form class="cs-filters" [formGroup]="filters" role="search">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Search</mat-label>
          <mat-icon matPrefix>search</mat-icon>
          <input matInput formControlName="q" placeholder="Host name, AST-…, IP prefix, tag or team" maxlength="100">
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Type</mat-label>
          <mat-select formControlName="type" multiple>
            <mat-option *ngFor="let t of types" [value]="t">{{ t | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Criticality</mat-label>
          <mat-select formControlName="criticality" multiple>
            <mat-option *ngFor="let c of criticalities" [value]="c">{{ c | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Environment</mat-label>
          <mat-select formControlName="environment" multiple>
            <mat-option *ngFor="let e of environments" [value]="e">{{ e | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Exposure</mat-label>
          <mat-select formControlName="internetFacing">
            <mat-option value="">Any</mat-option>
            <mat-option value="true">Internet-facing</mat-option>
            <mat-option value="false">Internal only</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Status</mat-label>
          <mat-select formControlName="status">
            <mat-option value="ACTIVE">Active</mat-option>
            <mat-option value="RETIRED">Retired</mat-option>
            <mat-option value="ALL">All</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Sort by</mat-label>
          <mat-select formControlName="sort">
            <mat-option value="riskScore">Risk (highest first)</mat-option>
            <mat-option value="criticality">Criticality</mat-option>
            <mat-option value="hostname">Host name</mat-option>
            <mat-option value="lastSeenAt">Last seen</mat-option>
            <mat-option value="reference">Reference</mat-option>
          </mat-select>
        </mat-form-field>
        <button mat-button type="button" (click)="clear()">Reset</button>
      </form>

      <div class="cs-card cs-table-card">
        <app-state-message *ngIf="vm.state.status === 'loading'" type="loading" message="Loading assets..."></app-state-message>
        <app-state-message *ngIf="vm.state.status === 'error'" type="error" [message]="vm.state.error.message" (retry)="refresh()"></app-state-message>
        <ng-container *ngIf="vm.state.status === 'ready'">
          <app-state-message *ngIf="!vm.state.data.content.length" type="empty" message="No assets match these filters."></app-state-message>
          <div class="cs-table-scroll" *ngIf="vm.state.data.content.length">
            <table class="cs-simple-table">
              <tr><th>Asset</th><th>Host</th><th>Type</th><th>Criticality</th><th>Environment</th><th>Data</th><th>Owner</th>
                <th class="num">Risk</th><th>Last seen</th></tr>
              <tr *ngFor="let a of vm.state.data.content; trackBy: trackById">
                <td><a class="mono" [routerLink]="[a.id]">{{ a.reference }}</a></td>
                <td><a [routerLink]="[a.id]">{{ a.hostname }}</a>
                  <small class="muted-inline" *ngIf="a.ipAddress"> {{ a.ipAddress }}</small>
                  <mat-icon class="inline-icon" *ngIf="a.internetFacing" matTooltip="Internet-facing" aria-label="Internet-facing">public</mat-icon>
                  <span class="cs-badge neutral" *ngIf="a.status === 'RETIRED'">Retired</span></td>
                <td>{{ a.assetType | enumLabel }}</td>
                <td><span class="cs-badge" [ngClass]="'sev-' + a.criticality.toLowerCase()">{{ a.criticality | enumLabel }}</span></td>
                <td>{{ a.environment | enumLabel }}</td>
                <td>{{ a.dataClassification | enumLabel }}</td>
                <td>{{ a.ownerName || a.ownerTeam || '—' }}</td>
                <td class="num"><span class="risk" [attr.data-band]="band(a.riskScore)">{{ a.riskScore }}</span></td>
                <td>{{ a.lastSeenAt ? (a.lastSeenAt | date: 'dd MMM, HH:mm') : '—' }}</td>
              </tr>
            </table>
          </div>
          <div class="pager" *ngIf="vm.state.data.totalElements > vm.query.size">
            <span class="muted small">{{ vm.query.page * vm.query.size + 1 }}–{{ vm.query.page * vm.query.size + vm.state.data.content.length }}
              of {{ vm.state.data.totalElements }}</span>
            <button mat-button type="button" [disabled]="vm.query.page === 0" (click)="page(vm.query, -1)">Previous</button>
            <button mat-button type="button" [disabled]="vm.query.page + 1 >= vm.state.data.totalPages" (click)="page(vm.query, 1)">Next</button>
          </div>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AssetListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly types = ASSET_TYPES;
  readonly criticalities = CRITICALITIES;
  readonly environments = ENVIRONMENTS;
  readonly band = riskBand;

  readonly filters = this.fb.nonNullable.group({
    q: '', type: [[] as AssetQuery['type']], criticality: [[] as AssetQuery['criticality']],
    environment: [[] as AssetQuery['environment']], status: 'ACTIVE' as AssetQuery['status'],
    internetFacing: '' as AssetQuery['internetFacing'], sort: 'riskScore' as AssetQuery['sort']
  });

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly facets$: Observable<Facets | null> = this.reload$.pipe(startWith(undefined),
    switchMap(() => this.api.facets().pipe(catchError(() => of(null)))));

  readonly vm$: Observable<{ query: AssetQuery; state: LoadState<PageResponse<AssetSummary>> }> = this.route.queryParamMap.pipe(
    map((p) => parseAssetQuery((k) => p.get(k))),
    tap((q) => this.filters.patchValue({ q: q.q, type: q.type, criticality: q.criticality, environment: q.environment,
      status: q.status, internetFacing: q.internetFacing, sort: q.sort }, { emitEvent: false })),
    switchMap((query) => this.reload$.pipe(startWith(undefined), switchMap(() => toLoadState(this.api.search(query))),
      map((state) => ({ query, state }))))
  );

  constructor(private readonly api: AssetsApiService, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly fb: FormBuilder) {}

  ngOnInit(): void {
    this.filters.valueChanges.pipe(debounceTime(300), takeUntil(this.destroy$))
      .subscribe(() => this.navigate({ ...DEFAULT_ASSET_QUERY, ...this.filters.getRawValue(), page: 0 }));
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  refresh(): void {
    this.reload$.next();
  }

  clear(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  page(query: AssetQuery, delta: number): void {
    this.navigate({ ...query, page: query.page + delta });
  }

  trackById(_: number, a: AssetSummary): string {
    return a.id;
  }

  private navigate(query: AssetQuery): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: toAssetParams(query) });
  }
}
