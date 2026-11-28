import { HttpClient } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, Input, NgModule, OnChanges } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';
import { Observable, catchError, of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { Permission } from '../../core/auth/auth.models';
import { AuthService } from '../../core/auth/auth.service';
import { SharedModule } from '../shared.module';

/** An asset related to an alert, incident or investigation (GET /assets/related). */
export interface RelatedAsset {
  asset: { id: string; reference: string; hostname: string; criticality: string; ipAddress: string | null;
    internetFacing: boolean; riskScore: number; ownerName: string | null; ownerTeam: string | null };
  relation: 'LINKED' | 'LINKED_AUTOMATICALLY' | 'MATCHES_SOURCE_IP' | 'MATCHES_DESTINATION_IP' | 'MATCHES_OBSERVABLE' | 'VIA_ALERT';
  linkId: string | null;
}

export const RELATION_LABELS: Record<RelatedAsset['relation'], string> = {
  LINKED: 'Linked',
  LINKED_AUTOMATICALLY: 'Linked automatically',
  MATCHES_SOURCE_IP: 'Source IP matches',
  MATCHES_DESTINATION_IP: 'Destination IP matches',
  MATCHES_OBSERVABLE: 'Observed in this investigation',
  VIA_ALERT: 'Through a linked alert'
};

/**
 * "Affected assets" card for alert, incident and investigation pages. Shown only to users with assets.read (the
 * feature modules never import each other, so this lives in shared and calls the asset API itself).
 */
@Component({
  selector: 'app-related-assets',
  template: `
    <ng-container *ngIf="assets$ | async as assets">
      <div class="cs-card related-assets">
        <div class="cs-card-header"><h3>Affected assets</h3></div>
        <p class="muted" *ngIf="!assets.length">No inventory asset is linked to this {{ label }} or named by it.</p>
        <ul class="tab rows">
          <li *ngFor="let r of assets">
            <span class="cs-badge" [ngClass]="'sev-' + r.asset.criticality.toLowerCase()">{{ r.asset.criticality | enumLabel }}</span>
            <a class="grow" [routerLink]="['/assets/inventory', r.asset.id]">{{ r.asset.hostname }}
              <small class="muted-inline">{{ r.asset.reference }}{{ r.asset.ipAddress ? ' · ' + r.asset.ipAddress : '' }}</small></a>
            <small>{{ labels[r.relation] }} · risk {{ r.asset.riskScore }}{{ r.asset.internetFacing ? ' · internet-facing' : '' }}</small>
          </li>
        </ul>
      </div>
    </ng-container>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RelatedAssetsComponent implements OnChanges {
  @Input() alertId: string | null = null;
  @Input() incidentId: string | null = null;
  @Input() investigationId: string | null = null;

  readonly labels = RELATION_LABELS;
  assets$: Observable<RelatedAsset[] | null> = of(null);
  label = 'record';

  constructor(private readonly http: HttpClient, private readonly auth: AuthService) {}

  ngOnChanges(): void {
    const [key, id, label] = this.alertId ? ['alertId', this.alertId, 'alert']
      : this.incidentId ? ['incidentId', this.incidentId, 'incident'] : ['investigationId', this.investigationId, 'investigation'];
    this.label = label as string;
    this.assets$ = id && this.auth.hasPermission(Permission.AssetsRead)
      ? this.http.get<RelatedAsset[]>(`${environment.apiBaseUrl}/assets/related`, { params: { [key as string]: id } })
        .pipe(catchError(() => of(null)))
      : of(null);
  }
}

@NgModule({
  declarations: [RelatedAssetsComponent],
  imports: [CommonModule, RouterModule, SharedModule],
  exports: [RelatedAssetsComponent]
})
export class RelatedAssetsModule {}
