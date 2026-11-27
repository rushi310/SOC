import { ChangeDetectionStrategy, Component } from '@angular/core';
import { FormControl } from '@angular/forms';
import { PageEvent } from '@angular/material/paginator';
import { BehaviorSubject, Observable, combineLatest, debounceTime, startWith, switchMap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { PageResponse } from '../../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { ReportSummary } from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

/** Intelligence reports. Readers see published reports; writers (intel.manage) also see drafts. */
@Component({
  selector: 'app-report-list',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>Intelligence reports</h1>
          <p>Finished intelligence for the SOC: what is happening, who is behind it and what to do. Published reports are final.</p>
        </div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.IntelManage">
            <mat-icon>add</mat-icon> New report</a>
        </div>
      </header>

      <div class="cs-filters">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Search</mat-label>
          <mat-icon matPrefix>search</mat-icon>
          <input matInput [formControl]="search" placeholder="Reference or title" maxlength="100">
        </mat-form-field>
      </div>

      <div class="cs-card" *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="page$.next(0)"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.content.length" type="empty" message="No reports yet."></app-state-message>
          <ul class="tab rows card-rows">
            <li *ngFor="let r of state.data.content; trackBy: trackById">
              <span class="mono">{{ r.reference }}</span>
              <span class="grow"><a [routerLink]="[r.id]"><strong>{{ r.title }}</strong></a>
                <small>{{ r.authorName || '—' }} · {{ r.actorName || 'no actor' }}{{ r.campaignName ? ' · ' + r.campaignName : '' }}
                  · {{ r.indicatorCount }} indicator(s)</small></span>
              <span class="tlp" [attr.data-tlp]="r.tlp">TLP:{{ r.tlp }}</span>
              <span class="cs-badge" [ngClass]="r.status === 'DRAFT' ? 'neutral' : 'verdict-benign'">{{ r.status | enumLabel }}</span>
              <small>{{ (r.publishedAt || r.updatedAt) | date: 'dd MMM yyyy' }}</small>
            </li>
          </ul>
          <mat-paginator [length]="state.data.totalElements" [pageIndex]="state.data.page" [pageSize]="state.data.size"
                         [hidePageSize]="true" (page)="onPage($event)" aria-label="Report pages"></mat-paginator>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportListComponent {
  readonly permission = Permission;
  readonly search = new FormControl('', { nonNullable: true });
  readonly page$ = new BehaviorSubject<number>(0);

  readonly state$: Observable<LoadState<PageResponse<ReportSummary>>> = combineLatest([
    this.search.valueChanges.pipe(debounceTime(300), startWith('')),
    this.page$
  ]).pipe(switchMap(([q, page]) => toLoadState(this.api.reports(q, page))));

  constructor(private readonly api: IntelApiService) {}

  onPage(event: PageEvent): void {
    this.page$.next(event.pageIndex);
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
