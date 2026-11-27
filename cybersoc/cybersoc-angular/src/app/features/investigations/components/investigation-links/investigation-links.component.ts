import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, combineLatest, of, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  INDICATOR_CAPABLE,
  InvestigationDetail,
  LinkedIndicator,
  LinkedRecord,
  ObservableType
} from '../../models/investigation.models';
import { InvestigationsApiService, LinkKind } from '../../services/investigations-api.service';

const REFERENCE: Record<LinkKind, RegExp> = { alerts: /^ALT-\d+$/i, incidents: /^INC-\d+$/i };

interface Links {
  alerts: LinkedRecord[];
  incidents: LinkedRecord[];
  indicators: LinkedIndicator[];
}

/**
 * Alerts, incidents and threat-intel indicators the investigation draws on. Link alerts/incidents by reference
 * (ALT-000123 / INC-000045) and indicators by value. Linking never changes the linked record itself.
 */
@Component({
  selector: 'app-investigation-links',
  template: `
    <div class="tab">
      <form class="inline" *ngIf="editable" [formGroup]="form" (ngSubmit)="link()">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Link alert or incident by reference</mat-label>
          <input matInput formControlName="reference" placeholder="ALT-000123 or INC-000045" maxlength="20">
          <mat-error>Use a reference such as ALT-000123 or INC-000045.</mat-error>
        </mat-form-field>
        <button mat-stroked-button type="submit" [disabled]="runner.busy">Link</button>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <p class="cs-error" role="alert" *ngIf="notFound">Nothing with reference {{ notFound }} was found.</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <ng-container *ngFor="let group of groups">
            <h4 class="group-title">{{ group.label }} ({{ state.data[group.kind].length }})</h4>
            <app-state-message *ngIf="!state.data[group.kind].length" type="empty"
                               [message]="'No ' + group.label.toLowerCase() + ' linked yet.'"></app-state-message>
            <ul class="rows">
              <li *ngFor="let r of state.data[group.kind]; trackBy: trackById">
                <span class="cs-badge" [ngClass]="'sev-' + r.severity.toLowerCase()">{{ r.severity | enumLabel }}</span>
                <a class="mono" [routerLink]="['/' + group.kind, r.id]">{{ r.reference }}</a>
                <span class="grow">{{ r.title }}<small>linked by {{ r.linkedByName || '—' }} · {{ r.linkedAt | date: 'dd MMM, HH:mm' }}</small></span>
                <span class="cs-status" [attr.data-status]="r.status">{{ r.status | enumLabel }}</span>
                <button mat-icon-button type="button" *ngIf="editable" [disabled]="runner.busy" (click)="unlink(group.kind, r)"
                        [attr.aria-label]="'Remove ' + r.reference"><mat-icon>link_off</mat-icon></button>
              </li>
            </ul>
          </ng-container>
          <h4 class="group-title">Indicators ({{ state.data.indicators.length }})</h4>
          <form class="inline" *ngIf="editable" [formGroup]="indicatorForm" (ngSubmit)="linkIndicator()">
            <mat-form-field appearance="outline">
              <mat-label>Type</mat-label>
              <mat-select formControlName="type">
                <mat-option *ngFor="let t of indicatorTypes" [value]="t">{{ t | enumLabel }}</mat-option>
              </mat-select>
            </mat-form-field>
            <mat-form-field appearance="outline" class="grow">
              <mat-label>Existing indicator value</mat-label>
              <input matInput formControlName="value" maxlength="2048">
            </mat-form-field>
            <button mat-stroked-button type="submit" [disabled]="runner.busy">Link indicator</button>
          </form>
          <p class="cs-error" role="alert" *ngIf="indicatorNotFound">No indicator for {{ indicatorNotFound }}.
            Add it as an observable and promote it, or create it in Threat Intelligence.</p>
          <app-state-message *ngIf="!state.data.indicators.length" type="empty" message="No indicators linked yet."></app-state-message>
          <ul class="rows">
            <li *ngFor="let i of state.data.indicators; trackBy: trackById">
              <span class="cs-badge" [ngClass]="'verdict-' + i.verdict.toLowerCase()">{{ i.verdict | enumLabel }}</span>
              <a class="mono" [routerLink]="['/threat-intelligence/indicators', i.id]">{{ i.value }}</a>
              <span class="grow">{{ i.type | enumLabel }} · reputation {{ i.reputation }} · TLP:{{ i.tlp }}
                <small>linked by {{ i.linkedByName || '—' }} · {{ i.linkedAt | date: 'dd MMM, HH:mm' }}</small></span>
              <button mat-icon-button type="button" *ngIf="editable" [disabled]="runner.busy" (click)="unlinkIndicator(i)"
                      [attr.aria-label]="'Remove ' + i.value"><mat-icon>link_off</mat-icon></button>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  `,
  styles: ['.group-title { margin: 16px 0 4px; font-size: 13px; font-weight: 600; }'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationLinksComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly groups: { kind: LinkKind; label: string }[] = [
    { kind: 'alerts', label: 'Alerts' },
    { kind: 'incidents', label: 'Incidents' }
  ];
  readonly indicatorTypes = INDICATOR_CAPABLE;
  editable = false;
  notFound: string | null = null;
  indicatorNotFound: string | null = null;
  readonly form = this.fb.nonNullable.group({
    reference: ['', [Validators.required, Validators.pattern(/^(ALT|INC)-\d+$/i)]]
  });
  readonly indicatorForm = this.fb.nonNullable.group({
    type: ['IP_ADDRESS' as ObservableType],
    value: ['', [Validators.required, Validators.maxLength(2048)]]
  });
  readonly runner = new ActionRunner(this.cdr);

  private current: InvestigationDetail | null = null;
  private readonly investigation$ = new ReplaySubject<InvestigationDetail>(1);
  readonly state$: Observable<LoadState<Links>> = this.investigation$.pipe(
    switchMap((inv, n) => reloadState(combineLatest({
      alerts: this.api.linked(inv.id, 'alerts'),
      incidents: this.api.linked(inv.id, 'incidents'),
      indicators: this.api.indicators(inv.id)
    }), n > 0))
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

  link(): void {
    const investigation = this.current;
    if (!investigation || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const reference = this.form.getRawValue().reference.trim().toUpperCase();
    const kind: LinkKind = REFERENCE.alerts.test(reference) ? 'alerts' : 'incidents';
    this.notFound = null;
    this.runner.run(
      this.api.findByReference(kind, reference).pipe(
        switchMap((found) => (found ? this.api.link(investigation.id, kind, [found.id]) : of(null)))
      ),
      (result) => {
        if (result === null) {
          this.notFound = reference;
          return;
        }
        this.form.reset();
        this.changed.emit();
      }
    );
  }

  linkIndicator(): void {
    const investigation = this.current;
    if (!investigation || this.indicatorForm.invalid) {
      this.indicatorForm.markAllAsTouched();
      return;
    }
    const v = this.indicatorForm.getRawValue();
    this.indicatorNotFound = null;
    this.runner.run(
      this.api.findIndicator(v.type, v.value).pipe(
        switchMap((found) => (found ? this.api.linkIndicators(investigation.id, [found.id]) : of(null)))
      ),
      (result) => {
        if (result === null) {
          this.indicatorNotFound = v.value.trim();
          return;
        }
        this.indicatorForm.reset({ type: v.type, value: '' });
        this.changed.emit();
      }
    );
  }

  unlinkIndicator(indicator: LinkedIndicator): void {
    if (this.current) {
      this.runner.run(this.api.unlinkIndicator(this.current.id, indicator.id), () => this.changed.emit());
    }
  }

  unlink(kind: LinkKind, record: LinkedRecord): void {
    if (this.current) {
      this.runner.run(this.api.unlink(this.current.id, kind, record.id), () => this.changed.emit());
    }
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
