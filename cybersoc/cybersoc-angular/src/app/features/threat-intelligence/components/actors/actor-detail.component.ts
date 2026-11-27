import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, combineLatest, map, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  ActorDetail,
  CampaignSummary,
  IndicatorSummary,
  MOTIVATIONS,
  Motivation,
  SOPHISTICATIONS,
  Sophistication,
  splitList
} from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

interface ActorView {
  actor: ActorDetail;
  campaigns: CampaignSummary[];
  indicators: IndicatorSummary[];
}

/** A threat actor profile with its campaigns and attributed indicators; editable with intel.manage. */
@Component({
  selector: 'app-actor-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink=".." class="back"><mat-icon>arrow_back</mat-icon> Threat actors</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>

      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as v">
          <header class="cs-page-header">
            <div>
              <h1>{{ v.actor.name }}</h1>
              <p>{{ v.actor.aliases.length ? 'Also known as ' + v.actor.aliases.join(', ') : 'No known aliases' }}</p>
              <div class="cs-actions">
                <span class="cs-badge neutral">{{ v.actor.motivation | enumLabel }}</span>
                <span class="cs-badge neutral">{{ v.actor.sophistication | enumLabel }} sophistication</span>
              </div>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

          <div class="cs-grid">
            <div class="cs-card">
              <p class="text" *ngIf="v.actor.description">{{ v.actor.description }}</p>
              <h4 class="section-title">Campaigns ({{ v.campaigns.length }})</h4>
              <ul class="tab rows">
                <li *ngIf="!v.campaigns.length" class="muted">No campaigns attributed.</li>
                <li *ngFor="let c of v.campaigns; trackBy: trackById">
                  <a class="grow" [routerLink]="['../../campaigns', c.id]">{{ c.name }}</a>
                  <span class="cs-status" [attr.data-status]="c.status">{{ c.status | enumLabel }}</span>
                </li>
              </ul>
              <h4 class="section-title">Indicators ({{ v.indicators.length }})</h4>
              <ul class="tab rows">
                <li *ngIf="!v.indicators.length" class="muted">No indicators attributed.</li>
                <li *ngFor="let i of v.indicators; trackBy: trackById">
                  <span class="cs-badge" [ngClass]="'verdict-' + i.verdict.toLowerCase()">{{ i.verdict | enumLabel }}</span>
                  <a class="mono grow" [routerLink]="['../../indicators', i.id]">{{ i.value }}</a>
                  <small>{{ i.type | enumLabel }}</small>
                </li>
              </ul>
            </div>

            <aside class="side">
              <div class="cs-card">
                <dl class="cs-facts">
                  <div><dt>First seen</dt><dd>{{ (v.actor.firstSeen | date: 'dd MMM yyyy') || '—' }}</dd></div>
                  <div><dt>Last seen</dt><dd>{{ (v.actor.lastSeen | date: 'dd MMM yyyy') || '—' }}</dd></div>
                  <div><dt>Profile by</dt><dd>{{ v.actor.createdByName || '—' }}</dd></div>
                </dl>
              </div>
              <div class="cs-card" *ngIf="v.actor.capabilities.manage">
                <div class="cs-card-header"><h3>Edit profile</h3></div>
                <form class="cs-form" [formGroup]="form" (ngSubmit)="save(v.actor)">
                  <mat-form-field appearance="outline"><mat-label>Name</mat-label>
                    <input matInput formControlName="name" maxlength="120"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Aliases (comma-separated)</mat-label>
                    <input matInput formControlName="aliases"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Motivation</mat-label>
                    <mat-select formControlName="motivation">
                      <mat-option *ngFor="let m of motivations" [value]="m">{{ m | enumLabel }}</mat-option>
                    </mat-select></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Sophistication</mat-label>
                    <mat-select formControlName="sophistication">
                      <mat-option *ngFor="let s of sophistications" [value]="s">{{ s | enumLabel }}</mat-option>
                    </mat-select></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>First seen</mat-label>
                    <input matInput type="date" formControlName="firstSeen"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Last seen</mat-label>
                    <input matInput type="date" formControlName="lastSeen"></mat-form-field>
                  <mat-form-field appearance="outline"><mat-label>Description</mat-label>
                    <textarea matInput formControlName="description" rows="4"></textarea></mat-form-field>
                  <button mat-stroked-button type="submit" [disabled]="runner.busy">Save profile</button>
                </form>
              </div>
            </aside>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ActorDetailComponent implements OnDestroy {
  readonly motivations = MOTIVATIONS;
  readonly sophistications = SOPHISTICATIONS;
  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(120)]],
    aliases: '',
    motivation: ['UNKNOWN' as Motivation],
    sophistication: ['UNKNOWN' as Sophistication],
    firstSeen: '',
    lastSeen: '',
    description: ''
  });
  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<ActorView>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(combineLatest({
      actor: this.api.actor(id),
      campaigns: this.api.campaigns({ actorId: id }),
      indicators: this.api.indicatorsFor({ actorId: id })
    }), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const a = state.data.actor;
        this.form.reset({ name: a.name, aliases: a.aliases.join(', '), motivation: a.motivation,
          sophistication: a.sophistication, firstSeen: a.firstSeen ?? '', lastSeen: a.lastSeen ?? '',
          description: a.description ?? '' });
      }
    })
  );

  constructor(private readonly api: IntelApiService, private readonly route: ActivatedRoute,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  save(actor: ActorDetail): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.updateActor(actor, {
      name: v.name.trim(), aliases: splitList(v.aliases), motivation: v.motivation, sophistication: v.sophistication,
      description: v.description.trim() || null, firstSeen: v.firstSeen || null, lastSeen: v.lastSeen || null
    }), () => this.reload(), (error: ApiError) => {
      if (error.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
