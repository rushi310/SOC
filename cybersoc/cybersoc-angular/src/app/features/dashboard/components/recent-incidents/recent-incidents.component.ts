import { ChangeDetectionStrategy, Component } from '@angular/core';
import { Observable, switchMap } from 'rxjs';

import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { RecentIncident, SEVERITY_LABELS, Severity } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

/** Five most recent incidents, from /dashboard/recent-incidents. */
@Component({
  selector: 'app-recent-incidents',
  templateUrl: './recent-incidents.component.html',
  styleUrls: ['./recent-incidents.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RecentIncidentsComponent {
  readonly state$: Observable<LoadState<RecentIncident[]>> = this.dashboard.refresh$.pipe(
    switchMap(() => toLoadState(this.dashboard.recentIncidents(5)))
  );

  constructor(private readonly dashboard: DashboardService) {}

  retry(): void {
    this.dashboard.refresh();
  }

  severityClass(severity: Severity): string {
    return `sev-${severity.toLowerCase()}`;
  }

  severityLabel(severity: Severity): string {
    return SEVERITY_LABELS[severity];
  }

  /** IN_REVIEW -> "In review" */
  statusLabel(status: string): string {
    const text = status.replace(/_/g, ' ').toLowerCase();
    return text.charAt(0).toUpperCase() + text.slice(1);
  }

  trackById(_index: number, row: RecentIncident): string {
    return row.id;
  }
}
