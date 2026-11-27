import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ChartConfiguration, ChartOptions } from 'chart.js';
import { Observable, map, switchMap } from 'rxjs';

import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { SEVERITY_COLORS, SEVERITY_LABELS, SeverityCount } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

interface SeverityView {
  chart: ChartConfiguration<'doughnut'>['data'];
  total: number;
}

/** Alerts per severity over the last 24 hours, from /dashboard/severity-distribution. */
@Component({
  selector: 'app-severity-distribution',
  templateUrl: './severity-distribution.component.html',
  styleUrls: ['./severity-distribution.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class SeverityDistributionComponent {
  readonly state$: Observable<LoadState<SeverityView>> = this.dashboard.refresh$.pipe(
    switchMap(() => toLoadState(this.dashboard.severityDistribution(24).pipe(map(SeverityDistributionComponent.toView))))
  );

  readonly doughnutChartOptions: ChartOptions<'doughnut'> = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: '70%',
    plugins: {
      legend: { position: 'bottom', labels: { color: '#a7b3c8', padding: 18, usePointStyle: true } }
    }
  };

  constructor(private readonly dashboard: DashboardService) {}

  retry(): void {
    this.dashboard.refresh();
  }

  static toView(rows: SeverityCount[]): SeverityView {
    return {
      total: rows.reduce((sum, r) => sum + r.count, 0),
      chart: {
        labels: rows.map((r) => SEVERITY_LABELS[r.severity]),
        datasets: [
          {
            data: rows.map((r) => r.count),
            backgroundColor: rows.map((r) => SEVERITY_COLORS[r.severity]),
            borderWidth: 0,
            hoverOffset: 8
          }
        ]
      }
    };
  }
}
