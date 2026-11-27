import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, combineLatest, switchMap } from 'rxjs';

import { groupLabel } from '../../../../shared/telemetry/telemetry.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { RuleDetail, TestCase, TestRun, parseEventLines } from '../../models/detection.models';
import { DetectionApiService } from '../../services/detection-api.service';

/**
 * Test cases (synthetic events and the expected outcome; they apply to every version) and test runs. A run checks
 * every case against the version's filter and backtests the version over the synthetic telemetry; it passes when
 * there is at least one case and all of them pass. Deploying needs a passing run of the latest version.
 */
@Component({
  selector: 'app-rule-tests',
  template: `
    <div class="tab" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

        <form class="inline" *ngIf="current?.capabilities?.manage" [formGroup]="runForm" (ngSubmit)="run()">
          <mat-form-field appearance="outline">
            <mat-label>Version</mat-label>
            <mat-select formControlName="versionNo">
              <mat-option *ngFor="let v of versions()" [value]="v">v{{ v }}{{ v === current?.latestVersion ? ' (latest)' : '' }}</mat-option>
            </mat-select>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Backtest</mat-label>
            <mat-select formControlName="backtestDays">
              <mat-option [value]="1">Last day</mat-option>
              <mat-option [value]="7">Last 7 days</mat-option>
              <mat-option [value]="30">Last 30 days</mat-option>
            </mat-select>
          </mat-form-field>
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">
            <mat-icon>play_arrow</mat-icon> Run test</button>
        </form>

        <div class="cs-card test-result-card" *ngIf="state.data.runs[0] as last" [attr.data-passed]="last.passed">
          <strong>{{ last.passed ? 'Passed' : 'Failed' }}</strong> · version {{ last.versionNo }} ·
          {{ last.casesPassed }}/{{ last.casesTotal }} test case(s) · {{ last.createdAt | date: 'dd MMM, HH:mm' }}
          by {{ last.runByName || '—' }}
          <small>Backtest {{ last.backtestFrom | date: 'dd MMM' }} – {{ last.backtestTo | date: 'dd MMM' }}:
            {{ last.backtestMatches }} matching event(s), would have raised {{ last.backtestAlerts }} alert(s).
            <ng-container *ngIf="!last.casesTotal">A run needs at least one test case to pass.</ng-container></small>
          <ul class="rows" *ngIf="last.cases.length">
            <li *ngFor="let c of last.cases">
              <mat-icon [class.ok]="c.passed" [class.bad]="!c.passed">{{ c.passed ? 'check_circle' : 'cancel' }}</mat-icon>
              <span class="grow">{{ c.name }}<small>expected {{ c.expectMatch ? 'a match' : 'no match' }}, got {{ c.matched ? 'a match' : 'no match' }}</small></span>
            </li>
          </ul>
          <ng-container *ngIf="last.samples.length">
            <h4 class="section-title">Backtest: groups that would have alerted (first {{ last.samples.length }})</h4>
            <ul class="rows">
              <li *ngFor="let s of last.samples">
                <span class="grow mono-cell">{{ label(s.keys) }}<small>{{ s.count }} event(s) in the window from {{ s.windowStart | date: 'dd MMM, HH:mm' }}</small></span>
              </li>
            </ul>
          </ng-container>
        </div>

        <h4 class="section-title">Test cases ({{ state.data.cases.length }})</h4>
        <app-state-message *ngIf="!state.data.cases.length" type="empty"
                           message="No test cases yet. Add an event the rule must match and one it must not."></app-state-message>
        <ul class="rows">
          <li *ngFor="let c of state.data.cases; trackBy: trackById">
            <span class="cs-badge" [ngClass]="c.expectMatch ? 'sev-high' : 'neutral'">{{ c.expectMatch ? 'Should match' : 'Should not match' }}</span>
            <span class="grow">{{ c.name }}<small class="mono-cell">{{ eventText(c) }}</small></span>
            <button mat-icon-button type="button" *ngIf="current?.capabilities?.manage" [disabled]="runner.busy"
                    (click)="remove(c)" [attr.aria-label]="'Remove test case ' + c.name"><mat-icon>delete</mat-icon></button>
          </li>
        </ul>

        <form class="cs-form add-case" *ngIf="current?.capabilities?.manage" [formGroup]="caseForm" (ngSubmit)="addCase()">
          <h4 class="section-title">Add a test case</h4>
          <mat-form-field appearance="outline">
            <mat-label>Name</mat-label>
            <input matInput formControlName="name" maxlength="150" placeholder="Office launches hidden PowerShell">
            <mat-error>A name is required.</mat-error>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Event, one "field = value" per line</mat-label>
            <textarea matInput formControlName="event" rows="4" class="query-input"
                      placeholder="event.type = process&#10;process.name = powershell.exe&#10;process.command_line = powershell -enc AAAA"></textarea>
            <mat-error>Describe the event.</mat-error>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Expected outcome</mat-label>
            <mat-select formControlName="expectMatch">
              <mat-option [value]="true">The rule should match</mat-option>
              <mat-option [value]="false">The rule should not match</mat-option>
            </mat-select>
          </mat-form-field>
          <p class="cs-error" role="alert" *ngIf="parseError">{{ parseError }}</p>
          <div class="cs-actions"><button mat-stroked-button type="submit" [disabled]="runner.busy">Add test case</button></div>
        </form>

        <ng-container *ngIf="state.data.runs.length > 1">
          <h4 class="section-title">Earlier runs</h4>
          <ul class="rows">
            <li *ngFor="let r of state.data.runs.slice(1); trackBy: trackById">
              <span class="test-result" [attr.data-passed]="r.passed">{{ r.passed ? 'Passed' : 'Failed' }}</span>
              <span class="grow">Version {{ r.versionNo }} · {{ r.casesPassed }}/{{ r.casesTotal }} case(s) ·
                backtest {{ r.backtestAlerts }} alert(s)<small>{{ r.createdAt | date: 'dd MMM, HH:mm' }} by {{ r.runByName || '—' }}</small></span>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleTestsComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  current: RuleDetail | null = null;
  parseError: string | null = null;
  readonly label = groupLabel;
  readonly runForm = this.fb.nonNullable.group({ versionNo: 1, backtestDays: 7 });
  readonly caseForm = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(150)]],
    event: ['', Validators.required],
    expectMatch: true
  });
  readonly runner = new ActionRunner(this.cdr);

  private readonly rule$ = new ReplaySubject<RuleDetail>(1);
  // The parent reloads the rule after every change, which re-emits here and reloads quietly.
  readonly state$: Observable<LoadState<{ cases: TestCase[]; runs: TestRun[] }>> = this.rule$.pipe(
    switchMap((rule, n) => reloadState(combineLatest({ cases: this.api.testCases(rule.id), runs: this.api.testRuns(rule.id) }), n > 0))
  );

  @Input() set rule(value: RuleDetail) {
    if (this.current?.latestVersion !== value.latestVersion) {
      this.runForm.patchValue({ versionNo: value.latestVersion });
    }
    this.current = value;
    this.rule$.next(value);
  }

  constructor(private readonly api: DetectionApiService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  versions(): number[] {
    const latest = this.current?.latestVersion ?? 1;
    return Array.from({ length: latest }, (_, i) => latest - i);
  }

  run(): void {
    if (!this.current) {
      return;
    }
    const v = this.runForm.getRawValue();
    this.runner.run(this.api.runTest(this.current.id, v.versionNo, v.backtestDays), () => this.done());
  }

  addCase(): void {
    this.parseError = null;
    if (!this.current || this.caseForm.invalid) {
      this.caseForm.markAllAsTouched();
      return;
    }
    const v = this.caseForm.getRawValue();
    const parsed = parseEventLines(v.event);
    if ('error' in parsed) {
      this.parseError = parsed.error;
      return;
    }
    this.runner.run(this.api.addTestCase(this.current.id, v.name.trim(), parsed.event, v.expectMatch), () => {
      this.caseForm.reset({ name: '', event: '', expectMatch: true });
      this.done();
    });
  }

  remove(testCase: TestCase): void {
    if (this.current) {
      this.runner.run(this.api.removeTestCase(this.current.id, testCase.id), () => this.done());
    }
  }

  eventText(c: TestCase): string {
    return Object.entries(c.event).map(([k, v]) => `${k} = ${v}`).join(' · ');
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }

  private done(): void {
    this.changed.emit();
  }
}
