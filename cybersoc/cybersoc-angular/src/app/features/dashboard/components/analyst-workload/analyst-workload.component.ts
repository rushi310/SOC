import { ChangeDetectionStrategy, Component } from '@angular/core';
import { Observable, map, switchMap } from 'rxjs';

import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { AnalystWorkload } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

interface WorkloadRow extends AnalystWorkload {
  total: number;
  /** Bar width relative to the busiest analyst (0-100). */
  percent: number;
}

/** Open alerts + incidents per analyst, from /dashboard/analyst-workload. */
@Component({
  selector: 'app-analyst-workload',
  templateUrl: './analyst-workload.component.html',
  styleUrls: ['./analyst-workload.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AnalystWorkloadComponent {
  readonly state$: Observable<LoadState<WorkloadRow[]>> = this.dashboard.refresh$.pipe(
    switchMap(() => toLoadState(this.dashboard.analystWorkload().pipe(map(AnalystWorkloadComponent.toRows))))
  );

  constructor(private readonly dashboard: DashboardService) {}

  retry(): void {
    this.dashboard.refresh();
  }

  trackByUser(_index: number, row: WorkloadRow): string {
    return row.userId;
  }

  static toRows(rows: AnalystWorkload[]): WorkloadRow[] {
    const max = Math.max(1, ...rows.map((r) => r.openAlerts + r.openIncidents));
    return rows.map((r) => {
      const total = r.openAlerts + r.openIncidents;
      return { ...r, total, percent: Math.round((total / max) * 100) };
    });
  }
}
