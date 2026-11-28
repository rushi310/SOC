import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Observable, catchError, of } from 'rxjs';

import { ActionRunner } from '../../../shared/utils/action-runner';
import {
  ASSET_TYPES,
  AssetDetail,
  AssetRequest,
  CLASSIFICATIONS,
  CRITICALITIES,
  ENVIRONMENTS,
  parseTags
} from '../models/asset.models';
import { AssetsApiService } from '../services/assets-api.service';

/** Create an asset, or edit one (the full attributes are sent with the version that was loaded). */
@Component({
  selector: 'app-asset-form',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button [routerLink]="asset ? ['/assets/inventory', asset.summary.id] : ['/assets/inventory']" class="back"><mat-icon>arrow_back</mat-icon> {{ asset ? asset.summary.hostname : 'Inventory' }}</a>
      <header class="cs-page-header"><div><h1>{{ asset ? 'Edit ' + asset.summary.reference : 'New asset' }}</h1>
        <p>Ownership and classification drive the risk score of the asset's exposures.</p></div></header>
      <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="save()">
        <div class="definition-grid">
          <mat-form-field appearance="outline"><mat-label>Host name</mat-label>
            <input matInput formControlName="hostname" maxlength="253" required>
            <mat-error>A host name is required.</mat-error></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>IP address</mat-label>
            <input matInput formControlName="ipAddress" maxlength="45" placeholder="10.20.1.42"></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Type</mat-label>
            <mat-select formControlName="assetType"><mat-option *ngFor="let t of types" [value]="t">{{ t | enumLabel }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Criticality</mat-label>
            <mat-select formControlName="criticality"><mat-option *ngFor="let c of criticalities" [value]="c">{{ c | enumLabel }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Environment</mat-label>
            <mat-select formControlName="environment"><mat-option *ngFor="let e of environments" [value]="e">{{ e | enumLabel }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Data classification</mat-label>
            <mat-select formControlName="dataClassification"><mat-option *ngFor="let c of classifications" [value]="c">{{ c | enumLabel }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Owner</mat-label>
            <mat-select formControlName="ownerId"><mat-option value="">No individual owner</mat-option>
              <mat-option *ngFor="let o of owners$ | async" [value]="o.id">{{ o.displayName }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Owning team</mat-label>
            <input matInput formControlName="ownerTeam" maxlength="100"></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Operating system</mat-label>
            <input matInput formControlName="operatingSystem" maxlength="100"></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Business unit</mat-label>
            <input matInput formControlName="businessUnit" maxlength="100"></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Location</mat-label>
            <input matInput formControlName="location" maxlength="100"></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Tags</mat-label>
            <input matInput formControlName="tags" placeholder="pci, dmz" maxlength="400"></mat-form-field>
          <mat-form-field appearance="outline" class="wide"><mat-label>Description</mat-label>
            <textarea matInput formControlName="description" rows="3" maxlength="4000"></textarea></mat-form-field>
        </div>
        <mat-checkbox formControlName="internetFacing">Reachable from the internet</mat-checkbox>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">{{ asset ? 'Save changes' : 'Create asset' }}</button>
        </div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AssetFormComponent implements OnInit, OnDestroy {
  readonly types = ASSET_TYPES;
  readonly criticalities = CRITICALITIES;
  readonly environments = ENVIRONMENTS;
  readonly classifications = CLASSIFICATIONS;
  readonly runner = new ActionRunner(this.cdr);
  asset: AssetDetail | null = null;

  readonly form = this.fb.nonNullable.group({
    hostname: ['', [Validators.required, Validators.maxLength(253)]],
    ipAddress: '',
    assetType: 'SERVER' as AssetRequest['assetType'],
    criticality: 'MEDIUM' as AssetRequest['criticality'],
    environment: 'PRODUCTION' as AssetRequest['environment'],
    dataClassification: 'INTERNAL' as AssetRequest['dataClassification'],
    ownerId: '',
    ownerTeam: '',
    operatingSystem: '',
    businessUnit: '',
    location: '',
    tags: '',
    description: '',
    internetFacing: false
  });

  readonly owners$: Observable<{ id: string; displayName: string }[]> = this.api.owners().pipe(catchError(() => of([])));

  constructor(private readonly api: AssetsApiService, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    const id = this.route.snapshot.paramMap.get('id');
    if (id) {
      this.runner.run(this.api.get(id), (asset) => {
        this.asset = asset;
        const s = asset.summary;
        this.form.setValue({
          hostname: s.hostname, ipAddress: s.ipAddress ?? '', assetType: s.assetType, criticality: s.criticality,
          environment: s.environment, dataClassification: s.dataClassification, ownerId: s.ownerId ?? '',
          ownerTeam: s.ownerTeam ?? '', operatingSystem: s.operatingSystem ?? '', businessUnit: asset.businessUnit ?? '',
          location: asset.location ?? '', tags: s.tags.join(', '), description: asset.description ?? '',
          internetFacing: s.internetFacing
        });
      });
    }
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  request(): AssetRequest {
    const v = this.form.getRawValue();
    const text = (value: string) => value.trim() || null;
    return {
      hostname: v.hostname.trim(), ipAddress: text(v.ipAddress), assetType: v.assetType, criticality: v.criticality,
      environment: v.environment, dataClassification: v.dataClassification, ownerId: v.ownerId || null,
      ownerTeam: text(v.ownerTeam), operatingSystem: text(v.operatingSystem), businessUnit: text(v.businessUnit),
      location: text(v.location), tags: parseTags(v.tags), description: text(v.description), internetFacing: v.internetFacing
    };
  }

  save(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const request = this.asset ? this.api.update(this.asset, this.request()) : this.api.create(this.request());
    this.runner.run(request, (saved) => this.router.navigate(['/assets/inventory', saved.summary.id]));
  }
}
