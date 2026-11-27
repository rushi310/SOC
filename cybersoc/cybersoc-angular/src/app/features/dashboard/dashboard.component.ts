import { ChangeDetectionStrategy, Component } from '@angular/core';

import { DashboardService } from './services/dashboard.service';

/**
 * Security Command Center. Provides one DashboardService instance to all its widgets so the
 * Refresh button reloads every widget together; each widget owns its loading/error state.
 */
@Component({
  selector: 'app-dashboard',
  templateUrl: './dashboard.component.html',
  styleUrls: ['./dashboard.component.scss'],
  providers: [DashboardService],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DashboardComponent {
  constructor(private readonly dashboard: DashboardService) {}

  refresh(): void {
    this.dashboard.refresh();
  }
}
