import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, of, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { IncidentDetail, LinkedAlert } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

/** Alerts linked to the incident: link another by its reference, or send one back to the queue. */
@Component({
  selector: 'app-incident-alerts',
  template: `
    <div class="tab">
      <form class="inline" *ngIf="editable" [formGroup]="form" (ngSubmit)="link()">
        <mat-form-field appearance="outline">
          <mat-label>Link alert by reference</mat-label>
          <input matInput formControlName="reference" placeholder="ALT-000123" maxlength="20">
        </mat-form-field>
        <button mat-stroked-button type="submit" [disabled]="runner.busy">Link</button>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <p class="cs-error" role="alert" *ngIf="notFound">No alert with reference {{ notFound }} was found.</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No alerts linked yet."></app-state-message>
          <ul class="rows">
            <li *ngFor="let a of state.data; trackBy: trackById">
              <span class="cs-badge" [ngClass]="'sev-' + a.severity.toLowerCase()">{{ a.severity | enumLabel }}</span>
              <a class="mono" [routerLink]="['/alerts', a.id]">{{ a.reference }}</a>
              <span class="grow">{{ a.title }}</span>
              <span class="cs-status" [attr.data-status]="a.status">{{ a.status | enumLabel }}</span>
              <button mat-icon-button type="button" *ngIf="editable" [disabled]="runner.busy" (click)="unlink(a)"
                      [attr.aria-label]="'Remove ' + a.reference"><mat-icon>link_off</mat-icon></button>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentAlertsComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  editable = false;
  notFound: string | null = null;
  readonly form = this.fb.nonNullable.group({ reference: ['', [Validators.required, Validators.pattern(/^ALT-\d+$/i)]] });
  readonly runner = new ActionRunner(this.cdr);

  private current: IncidentDetail | null = null;
  private readonly incident$ = new ReplaySubject<IncidentDetail>(1);
  readonly state$: Observable<LoadState<LinkedAlert[]>> = this.incident$.pipe(
    switchMap((incident, n) => reloadState(this.api.alerts(incident.id), n > 0))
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

  link(): void {
    const incident = this.current;
    if (!incident || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const reference = this.form.getRawValue().reference.trim().toUpperCase();
    this.notFound = null;
    this.runner.run(
      this.api.findAlertByReference(reference).pipe(
        switchMap((alert) => (alert ? this.api.linkAlerts(incident.id, [alert.id]) : of(null)))
      ),
      (linked) => {
        if (linked === null) {
          this.notFound = reference;
          return;
        }
        this.form.reset();
        this.changed.emit();
      }
    );
  }

  unlink(alert: LinkedAlert): void {
    if (this.current) {
      this.runner.run(this.api.unlinkAlert(this.current.id, alert.id), () => this.changed.emit());
    }
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
