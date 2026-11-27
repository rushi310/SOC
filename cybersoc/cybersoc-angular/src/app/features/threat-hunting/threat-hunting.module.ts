import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatPaginatorModule } from '@angular/material/paginator';
import { MatSelectModule } from '@angular/material/select';
import { MatSortModule } from '@angular/material/sort';
import { MatTableModule } from '@angular/material/table';
import { MatTabsModule } from '@angular/material/tabs';

import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { SharedModule } from '../../shared/shared.module';
import { TelemetrySharedModule } from '../../shared/telemetry/telemetry-shared.module';
import { HuntConsoleComponent } from './components/hunt-console/hunt-console.component';
import { HuntCreateComponent } from './components/hunt-create/hunt-create.component';
import { HuntDetailComponent } from './components/hunt-detail/hunt-detail.component';
import { HuntListComponent } from './components/hunt-list/hunt-list.component';
import { HuntFindingsComponent, HuntResultsComponent, HuntTimelineComponent } from './components/hunt-tabs/hunt-tabs.component';
import { HuntingDashboardComponent } from './components/hunting-dashboard/hunting-dashboard.component';
import { HuntingShellComponent } from './components/hunting-shell/hunting-shell.component';
import { HuntingApiService } from './services/hunting-api.service';
import { ThreatHuntingRoutingModule } from './threat-hunting-routing.module';

/** Phase 8: Threat Hunting (lazy-loaded at /threat-hunting). */
@NgModule({
  declarations: [
    HuntingShellComponent,
    HuntingDashboardComponent,
    HuntListComponent,
    HuntCreateComponent,
    HuntDetailComponent,
    HuntResultsComponent,
    HuntFindingsComponent,
    HuntTimelineComponent,
    HuntConsoleComponent
  ],
  imports: [
    SharedModule,
    TelemetrySharedModule,
    ThreatHuntingRoutingModule,
    ReactiveFormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatIconModule,
    MatInputModule,
    MatPaginatorModule,
    MatSelectModule,
    MatSortModule,
    MatTableModule,
    MatTabsModule
  ],
  providers: [HuntingApiService, TOUCHED_ERROR_STATE]
})
export class ThreatHuntingModule {}
