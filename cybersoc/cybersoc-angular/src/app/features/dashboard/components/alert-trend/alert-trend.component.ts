import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ChartConfiguration, ChartOptions } from 'chart.js';
import { Observable, map, switchMap } from 'rxjs';

import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { TrendPoint } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

type LineData = ChartConfiguration<'line'>['data'];

/** Alerts per day (total vs critical) for the last 7 UTC days, from /dashboard/alert-trend. */
@Component({
  selector: 'app-alert-trend',
  templateUrl: './alert-trend.component.html',
  styleUrls: ['./alert-trend.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AlertTrendComponent {
  static readonly DAYS = 7;

  readonly state$: Observable<LoadState<LineData>> = this.dashboard.refresh$.pipe(
    switchMap(() => toLoadState(this.dashboard.alertTrend(AlertTrendComponent.DAYS).pipe(map(AlertTrendComponent.toChart))))
  );

  readonly lineChartOptions: ChartOptions<'line'> = {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    plugins: { legend: { labels: { color: '#a7b4c8' } } },
    scales: {
      x: { ticks: { color: '#8493a9' }, grid: { color: '#25344a' } },
      y: { beginAtZero: true, ticks: { color: '#8493a9', precision: 0 }, grid: { color: '#25344a' } }
    }
  };

  constructor(private readonly dashboard: DashboardService) {}

  retry(): void {
    this.dashboard.refresh();
  }

  static toChart(points: TrendPoint[]): LineData {
    return {
      // "2026-11-26" -> "Thu 26": parsed as UTC so the label matches the server's UTC day.
      labels: points.map((p) =>
        new Date(`${p.date}T00:00:00Z`).toLocaleDateString('en-GB', { weekday: 'short', day: '2-digit', timeZone: 'UTC' })
      ),
      datasets: [
        {
          data: points.map((p) => p.total),
          label: 'Total Alerts',
          borderColor: '#36c5f0',
          backgroundColor: 'rgba(54, 197, 240, 0.12)',
          fill: true,
          tension: 0.4,
          pointRadius: 3,
          pointBackgroundColor: '#36c5f0'
        },
        {
          data: points.map((p) => p.critical),
          label: 'Critical Alerts',
          borderColor: '#fb7185',
          backgroundColor: 'rgba(251, 113, 133, 0.08)',
          fill: false,
          tension: 0.4,
          pointRadius: 3
        }
      ]
    };
  }
}
