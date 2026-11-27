import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, FormControl, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { BehaviorSubject, Observable, combineLatest, debounceTime, startWith, switchMap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { ActorSummary, MOTIVATIONS, Motivation, SOPHISTICATIONS, Sophistication, splitList } from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

/** Threat actor profiles: search by name or alias, and (with intel.manage) add a new one. */
@Component({
  selector: 'app-actor-list',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>Threat actors</h1>
          <p>Who is behind the activity: aliases, motivation, capability and the campaigns attributed to them.</p>
        </div>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="button" *appHasPermission="permission.IntelManage"
                  (click)="adding = !adding"><mat-icon>add</mat-icon> New actor</button>
        </div>
      </header>

      <div class="cs-card narrow add-card" *ngIf="adding">
        <form class="cs-form" [formGroup]="form" (ngSubmit)="create()">
          <mat-form-field appearance="outline">
            <mat-label>Name</mat-label>
            <input matInput formControlName="name" maxlength="120" required>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Aliases (comma-separated)</mat-label>
            <input matInput formControlName="aliases">
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Motivation</mat-label>
            <mat-select formControlName="motivation">
              <mat-option *ngFor="let m of motivations" [value]="m">{{ m | enumLabel }}</mat-option>
            </mat-select>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Sophistication</mat-label>
            <mat-select formControlName="sophistication">
              <mat-option *ngFor="let s of sophistications" [value]="s">{{ s | enumLabel }}</mat-option>
            </mat-select>
          </mat-form-field>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <div class="cs-actions">
            <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Create actor</button>
            <button mat-button type="button" (click)="adding = false">Cancel</button>
          </div>
        </form>
      </div>

      <div class="cs-filters">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Search</mat-label>
          <mat-icon matPrefix>search</mat-icon>
          <input matInput [formControl]="search" placeholder="Name or alias" maxlength="100">
        </mat-form-field>
      </div>

      <div class="cs-card" *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No threat actors yet."></app-state-message>
          <ul class="tab rows card-rows">
            <li *ngFor="let a of state.data; trackBy: trackById">
              <span class="grow"><a [routerLink]="[a.id]"><strong>{{ a.name }}</strong></a>
                <small>{{ a.aliases.length ? 'aka ' + a.aliases.join(', ') : 'No known aliases' }}</small></span>
              <span class="cs-badge neutral">{{ a.motivation | enumLabel }}</span>
              <span class="cs-badge neutral">{{ a.sophistication | enumLabel }} sophistication</span>
              <small>{{ a.campaignCount }} campaign(s) · {{ a.indicatorCount }} indicator(s)</small>
            </li>
          </ul>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ActorListComponent implements OnDestroy {
  readonly permission = Permission;
  readonly motivations = MOTIVATIONS;
  readonly sophistications = SOPHISTICATIONS;
  adding = false;

  readonly search = new FormControl('', { nonNullable: true });
  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(120)]],
    aliases: '',
    motivation: ['UNKNOWN' as Motivation],
    sophistication: ['UNKNOWN' as Sophistication]
  });
  readonly runner = new ActionRunner(this.cdr);
  private readonly reload$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<ActorSummary[]>> = combineLatest([
    this.search.valueChanges.pipe(debounceTime(300), startWith('')),
    this.reload$
  ]).pipe(switchMap(([q]) => toLoadState(this.api.actors(q))));

  constructor(private readonly api: IntelApiService, private readonly router: Router, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.reload$.next();
  }

  create(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.createActor({
      name: v.name.trim(), aliases: splitList(v.aliases), motivation: v.motivation, sophistication: v.sophistication,
      description: null, firstSeen: null, lastSeen: null
    }), (actor) => this.router.navigate(['/threat-intelligence/actors', actor.id]));
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}
