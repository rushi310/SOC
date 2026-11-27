import { ChangeDetectionStrategy, Component } from '@angular/core';
import { Observable, switchMap } from 'rxjs';

import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { DashboardSummary, Kpi } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

/** KPI cards (alerts, incidents, assets) and response metrics (MTTD, MTTR, SLA) from /dashboard/summary. */
@Component({
  selector: 'app-security-overview',
  templateUrl: './security-overview.component.html',
  styleUrls: ['./security-overview.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class SecurityOverviewComponent {
  readonly state$: Observable<LoadState<DashboardSummary>> = this.dashboard.refresh$.pipe(
    switchMap(() => toLoadState(this.dashboard.summary()))
  );

  constructor(private readonly dashboard: DashboardService) {}

  retry(): void {
    this.dashboard.refresh();
  }

  /** "+12.5%" / "-8.2%" / "new" when there is nothing to compare with. */
  changeLabel(kpi: Kpi): string {
    if (kpi.changePercent === null) {
      return kpi.value > 0 ? 'new' : '0%';
    }
    return `${kpi.changePercent > 0 ? '+' : ''}${kpi.changePercent}%`;
  }

  /** For alerts, more is worse: an increase is shown as a warning (amber), a decrease as good (green). */
  trend(kpi: Kpi): 'up' | 'down' {
    return (kpi.changePercent ?? 0) > 0 ? 'up' : 'down';
  }
}
