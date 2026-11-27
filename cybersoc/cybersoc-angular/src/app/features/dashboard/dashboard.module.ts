import { NgModule } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatCardModule } from '@angular/material/card';
import { MatIconModule } from '@angular/material/icon';
import { NgChartsModule } from 'ng2-charts';

import { SharedModule } from '../../shared/shared.module';
import { AlertTrendComponent } from './components/alert-trend/alert-trend.component';
import { AnalystWorkloadComponent } from './components/analyst-workload/analyst-workload.component';
import { IntegrationHealthComponent } from './components/integration-health/integration-health.component';
import { LiveAlertMonitoringComponent } from './components/live-alert-monitoring/live-alert-monitoring.component';
import { RecentIncidentsComponent } from './components/recent-incidents/recent-incidents.component';
import { SecurityOverviewComponent } from './components/security-overview/security-overview.component';
import { SeverityDistributionComponent } from './components/severity-distribution/severity-distribution.component';
import { DashboardRoutingModule } from './dashboard-routing.module';
import { DashboardComponent } from './dashboard.component';

@NgModule({
  declarations: [
    DashboardComponent,
    SecurityOverviewComponent,
    AlertTrendComponent,
    SeverityDistributionComponent,
    AnalystWorkloadComponent,
    RecentIncidentsComponent,
    IntegrationHealthComponent,
    LiveAlertMonitoringComponent
  ],
  imports: [SharedModule, DashboardRoutingModule, MatCardModule, MatIconModule, MatButtonModule, NgChartsModule]
})
export class DashboardModule {}
