import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, switchMap } from 'rxjs';

import { AuthService } from '../../../../core/auth/auth.service';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { CONTAINMENT_TYPES, ContainmentAction, ContainmentType, IncidentDetail } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

/**
 * Approval-controlled containment. Responders request; someone else with containment.approve decides;
 * approved actions are executed. Execution is SIMULATED until real connectors exist (Phase 11).
 * The buttons shown here are a convenience: the API enforces every rule, including four-eyes.
 */
@Component({
  selector: 'app-incident-containment',
  template: `
    <div class="tab">
      <p class="simulated-note"><span class="cs-badge simulated">SIMULATED</span>
        Execution is recorded but no external system is changed until integrations are connected.</p>

      <form class="inline" *ngIf="canRequest" [formGroup]="form" (ngSubmit)="request()">
        <mat-form-field appearance="outline">
          <mat-label>Action</mat-label>
          <mat-select formControlName="actionType">
            <mat-option *ngFor="let t of types" [value]="t">{{ t | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Target</mat-label>
          <input matInput formControlName="target" maxlength="255" placeholder="Host, account, IP or domain">
        </mat-form-field>
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Reason</mat-label>
          <input matInput formControlName="reason" maxlength="2000">
        </mat-form-field>
        <button mat-stroked-button type="submit" [disabled]="runner.busy">Request approval</button>
      </form>

      <form class="inline" [formGroup]="decisionForm" *ngIf="canApprove">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Decision note (required to reject)</mat-label>
          <input matInput formControlName="note" maxlength="2000">
        </mat-form-field>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No containment requested."></app-state-message>
          <ul class="rows">
            <li *ngFor="let a of state.data; trackBy: trackById">
              <span class="cs-badge" [ngClass]="a.status === 'PENDING_APPROVAL' ? 'sev-high' : 'neutral'">{{ a.status | enumLabel }}</span>
              <span class="grow"><strong>{{ a.actionType | enumLabel }}</strong> {{ a.target }}
                <small>{{ a.reason }} · requested by {{ a.requestedByName }}</small>
                <small *ngIf="a.decidedByName">{{ a.status === 'REJECTED' ? 'Rejected' : 'Approved' }} by {{ a.decidedByName }}{{ a.decisionNote ? ': ' + a.decisionNote : '' }}</small>
                <small *ngIf="a.executionResult">{{ a.executionResult }}</small></span>
              <span class="cs-actions">
                <ng-container *ngIf="a.status === 'PENDING_APPROVAL' && canApprove">
                  <button mat-flat-button color="primary" type="button" [disabled]="runner.busy || isMine(a)"
                          [matTooltip]="isMine(a) ? 'You requested this: someone else must approve it' : ''"
                          (click)="decide(a, 'approve')">Approve</button>
                  <button mat-stroked-button type="button" [disabled]="runner.busy || isMine(a)" (click)="decide(a, 'reject')">Reject</button>
                </ng-container>
                <button mat-flat-button color="primary" type="button" *ngIf="a.status === 'APPROVED' && canRequest"
                        [disabled]="runner.busy" (click)="execute(a)">Execute</button>
                <button mat-button type="button" *ngIf="(a.status === 'PENDING_APPROVAL' || a.status === 'APPROVED') && canRequest"
                        [disabled]="runner.busy" (click)="cancel(a)">Cancel</button>
              </span>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentContainmentComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly types = CONTAINMENT_TYPES;
  canRequest = false;
  canApprove = false;
  readonly form = this.fb.nonNullable.group({
    actionType: ['ISOLATE_HOST' as ContainmentType, Validators.required],
    target: ['', [Validators.required, Validators.maxLength(255)]],
    reason: ['', [Validators.required, Validators.maxLength(2000)]]
  });
  readonly decisionForm = this.fb.nonNullable.group({ note: ['', Validators.maxLength(2000)] });
  readonly runner = new ActionRunner(this.cdr);

  private current: IncidentDetail | null = null;
  private readonly incident$ = new ReplaySubject<IncidentDetail>(1);
  readonly state$: Observable<LoadState<ContainmentAction[]>> = this.incident$.pipe(
    switchMap((incident, n) => reloadState(this.api.containment(incident.id), n > 0))
  );

  @Input() set incident(value: IncidentDetail) {
    this.current = value;
    const open = value.status !== 'CLOSED';
    this.canRequest = value.capabilities.contain && open;
    this.canApprove = value.capabilities.approveContainment;
    this.incident$.next(value);
  }

  constructor(
    private readonly api: IncidentsApiService,
    private readonly auth: AuthService,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  isMine(action: ContainmentAction): boolean {
    return action.requestedById === this.auth.currentUser?.id;
  }

  request(): void {
    if (!this.current || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(
      this.api.requestContainment(this.current.id, { actionType: v.actionType, target: v.target.trim(), reason: v.reason.trim() }),
      () => {
        this.form.reset();
        this.changed.emit();
      }
    );
  }

  decide(action: ContainmentAction, decision: 'approve' | 'reject'): void {
    const note = this.decisionForm.getRawValue().note.trim();
    if (decision === 'reject' && !note) {
      this.runner.fail('Enter a decision note to reject.', 'NOTE_REQUIRED');
      return;
    }
    if (this.current) {
      this.runner.run(this.api.decideContainment(this.current.id, action.id, decision, note), () => {
        this.decisionForm.reset();
        this.changed.emit();
      });
    }
  }

  execute(action: ContainmentAction): void {
    if (this.current) {
      this.runner.run(this.api.executeContainment(this.current.id, action.id), () => this.changed.emit());
    }
  }

  cancel(action: ContainmentAction): void {
    if (this.current) {
      this.runner.run(this.api.cancelContainment(this.current.id, action.id), () => this.changed.emit());
    }
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
