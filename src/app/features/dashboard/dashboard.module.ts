
import { NgModule } from '@angular/core';
import { CommonModule } from '@angular/common';
import { BaseChartDirective } from "ng2-charts";
import { NgChartsModule } from "ng2-charts";

import { DashboardRoutingModule } from './dashboard-routing.module';
import { DashboardComponent } from './dashboard.component';
import { SecurityOverviewComponent } from './components/security-overview/security-overview.component';
import { AlertTrendComponent } from './components/alert-trend/alert-trend.component';
import { SeverityDistributionComponent } from './components/severity-distribution/severity-distribution.component';
import { AnalystWorkloadComponent } from './components/analyst-workload/analyst-workload.component';
import { RecentIncidentsComponent } from './components/recent-incidents/recent-incidents.component';
import { IntegrationHealthComponent } from './components/integration-health/integration-health.component';

import { MatCardModule } from '@angular/material/card';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatButtonModule } from '@angular/material/button';
import { LiveAlertMonitoringComponent } from './components/live-alert-monitoring/live-alert-monitoring.component';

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
  imports: [
    CommonModule,
    DashboardRoutingModule,
    MatCardModule,
    MatIconModule,
    MatProgressBarModule,
    MatButtonModule,
    NgChartsModule
  ]
})
export class DashboardModule {}
