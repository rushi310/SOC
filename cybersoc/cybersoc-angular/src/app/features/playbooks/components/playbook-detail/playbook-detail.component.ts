import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormControl, FormRecord } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { BehaviorSubject, Observable, combineLatest, map, of, shareReplay, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { PlaybookDetail, RunSummary, inputNames } from '../../models/playbook.models';
import { PlaybooksApiService } from '../../services/playbooks-api.service';

interface View {
  playbook: PlaybookDetail;
  runs: RunSummary[];
}

/** One playbook: its steps, lifecycle (activate/disable/edit), a form to run it now, and its recent runs. */
@Component({
  selector: 'app-playbook-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/playbooks/playbooks" class="back"><mat-icon>arrow_back</mat-icon> Playbooks</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading playbook..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data.playbook as p">
          <header class="cs-page-header">
            <div>
              <p class="mono">{{ p.summary.reference }}</p>
              <h1>{{ p.summary.name }}</h1>
              <div class="cs-actions">
                <span class="cs-status" [attr.data-status]="'PB_' + p.summary.status">{{ p.summary.status | enumLabel }}</span>
                <span class="cs-badge neutral">{{ p.summary.triggerType === 'ALERT' ? 'Runs for matching alerts' : 'Manual' }}</span>
              </div>
            </div>
            <div class="cs-actions lifecycle" *ngIf="p.capabilities.manage">
              <a mat-stroked-button *ngIf="p.summary.status !== 'ACTIVE'" [routerLink]="['edit']"><mat-icon>edit</mat-icon> Edit</a>
              <button mat-flat-button color="primary" type="button" *ngIf="p.summary.status !== 'ACTIVE'" [disabled]="runner.busy"
                      (click)="setActive(p, true)">Activate</button>
              <button mat-stroked-button type="button" *ngIf="p.summary.status === 'ACTIVE'" [disabled]="runner.busy"
                      (click)="setActive(p, false)">Disable</button>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

          <div class="cs-grid">
            <div class="cs-card">
              <div class="cs-card-header"><h3>Steps</h3></div>
              <p class="text" *ngIf="p.description">{{ p.description }}</p>
              <p class="muted small" *ngIf="p.summary.triggerType === 'ALERT' && p.conditions">
                Starts for new alerts{{ p.conditions.minSeverity ? ' of severity ' + (p.conditions.minSeverity | lowercase) + ' or higher' : '' }}{{
                p.conditions.sources.length ? ' from ' + p.conditions.sources.join(', ') : '' }}{{
                p.conditions.titleContains ? ' whose title contains "' + p.conditions.titleContains + '"' : '' }}; at most
                {{ p.maxRunsPerHour }} per hour.</p>
              <ol class="step-list">
                <li *ngFor="let s of p.steps">
                  <span class="cs-badge neutral">{{ s.step.type | enumLabel }}</span>
                  <span class="grow"><strong>{{ s.step.name }}</strong>
                    <small *ngIf="s.step.type === 'ACTION'">{{ s.integrationName }} · {{ s.step.action }}
                      {{ paramText(s.step.params) }} · up to {{ s.step.maxAttempts }} attempt(s) ·
                      {{ s.step.onFailure === 'CONTINUE' ? 'continues on failure' : 'stops on failure' }}</small>
                    <small *ngIf="s.step.type === 'APPROVAL'">{{ s.step.instructions || 'Four-eyes approval' }}</small>
                    <small *ngIf="s.step.type === 'NOTIFY'">{{ s.step.channel | enumLabel }}: {{ s.step.message }}</small></span>
                </li>
              </ol>
            </div>

            <aside class="side">
              <div class="cs-card" *ngIf="p.capabilities.run && p.summary.status === 'ACTIVE'">
                <div class="cs-card-header"><h3>Run now</h3></div>
                <form class="cs-form" [formGroup]="inputs" (ngSubmit)="start(p)">
                  <mat-form-field appearance="outline">
                    <mat-label>For alert (optional)</mat-label>
                    <input matInput [formControl]="alertReference" placeholder="ALT-000123" maxlength="20">
                  </mat-form-field>
                  <mat-form-field appearance="outline" *ngFor="let name of inputKeys">
                    <mat-label>input.{{ name }}</mat-label>
                    <input matInput [formControlName]="name" [name]="name" maxlength="500">
                  </mat-form-field>
                  <p class="cs-error" role="alert" *ngIf="notFound">No alert with reference {{ notFound }}.</p>
                  <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy"><mat-icon>play_arrow</mat-icon> Start run</button>
                </form>
              </div>
              <div class="cs-card">
                <div class="cs-card-header"><h3>Recent runs</h3></div>
                <app-state-message *ngIf="!state.data.runs.length" type="empty" message="Not run yet."></app-state-message>
                <ul class="plain-rows">
                  <li *ngFor="let r of state.data.runs">
                    <a [routerLink]="['/playbooks/runs', r.id]"><span class="mono">{{ r.reference }}</span>
                      <span class="run-status" [attr.data-status]="r.status">{{ r.status | enumLabel }}</span></a>
                    <small>{{ r.startedAt | date: 'dd MMM, HH:mm' }} · {{ r.startedByName || 'automatic' }}{{ r.alertReference ? ' · ' + r.alertReference : '' }}</small>
                  </li>
                </ul>
              </div>
            </aside>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class PlaybookDetailComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  readonly alertReference = new FormControl('', { nonNullable: true });
  inputs = new FormRecord<FormControl<string>>({});
  inputKeys: string[] = [];
  notFound: string | null = null;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  private readonly id$ = this.route.paramMap.pipe(map((p) => p.get('id') ?? ''), shareReplay(1));

  readonly state$: Observable<LoadState<View>> = this.id$.pipe(
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(combineLatest({
      playbook: this.api.get(id).pipe(tap((p) => this.prepareInputs(p))),
      runs: this.api.runs({ playbookId: id })
    }), n > 0))))
  );

  constructor(private readonly api: PlaybooksApiService, private readonly route: ActivatedRoute,
              private readonly router: Router, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  setActive(p: PlaybookDetail, active: boolean): void {
    this.runner.run(this.api.setActive(p, active), () => this.reload(), (e: ApiError) => {
      if (e.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }

  start(p: PlaybookDetail): void {
    const reference = this.alertReference.value.trim();
    this.notFound = null;
    const alert$ = reference ? this.api.findAlert(reference) : of(null);
    this.runner.run(alert$.pipe(switchMap((alert) => {
      if (reference && !alert) {
        this.notFound = reference.toUpperCase();
        return of(null);
      }
      return this.api.start(p.summary.id, alert?.id ?? null, this.inputs.getRawValue());
    })), (run) => {
      if (run) {
        this.router.navigate(['/playbooks/runs', run.summary.id]);
      }
    });
  }

  paramText(params: Record<string, string> | null): string {
    const entries = Object.entries(params ?? {});
    return entries.length ? '(' + entries.map(([k, v]) => `${k}: ${v}`).join(', ') + ')' : '';
  }

  private prepareInputs(p: PlaybookDetail): void {
    const names = inputNames(p.steps.map((s) => s.step));
    if (names.join() === this.inputKeys.join()) {
      return;
    }
    this.inputKeys = names;
    this.inputs = new FormRecord<FormControl<string>>({});
    names.forEach((n) => this.inputs.addControl(n, new FormControl('', { nonNullable: true })));
  }
}
