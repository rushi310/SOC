import { ChangeDetectionStrategy, Component } from '@angular/core';
import { Observable, switchMap } from 'rxjs';

import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { IntegrationHealth, IntegrationStatus } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

/**
 * Connector status from /dashboard/integration-health.
 * Every connector is SIMULATED in this release and is labelled as such in the UI.
 */
@Component({
  selector: 'app-integration-health',
  templateUrl: './integration-health.component.html',
  styleUrls: ['./integration-health.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IntegrationHealthComponent {
  readonly state$: Observable<LoadState<IntegrationHealth[]>> = this.dashboard.refresh$.pipe(
    switchMap(() => toLoadState(this.dashboard.integrationHealth()))
  );

  constructor(private readonly dashboard: DashboardService) {}

  retry(): void {
    this.dashboard.refresh();
  }

  statusClass(status: IntegrationStatus): string {
    return `status-${status.toLowerCase()}`;
  }

  healthyCount(rows: IntegrationHealth[]): number {
    return rows.filter((r) => r.status === 'HEALTHY').length;
  }

  trackById(_index: number, row: IntegrationHealth): string {
    return row.id;
  }
}
