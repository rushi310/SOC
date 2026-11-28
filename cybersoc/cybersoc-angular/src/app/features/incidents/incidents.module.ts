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
import { MatTooltipModule } from '@angular/material/tooltip';

import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { RelatedAssetsModule } from '../../shared/assets/related-assets.component';
import { SharedModule } from '../../shared/shared.module';
import { IncidentAlertsComponent } from './components/incident-alerts/incident-alerts.component';
import { IncidentContainmentComponent } from './components/incident-containment/incident-containment.component';
import { IncidentCreateComponent } from './components/incident-create/incident-create.component';
import { IncidentDetailComponent } from './components/incident-detail/incident-detail.component';
import { IncidentEvidenceComponent } from './components/incident-evidence/incident-evidence.component';
import { IncidentListComponent } from './components/incident-list/incident-list.component';
import { IncidentTasksComponent } from './components/incident-tasks/incident-tasks.component';
import { IncidentTimelineComponent } from './components/incident-timeline/incident-timeline.component';
import { IncidentsRoutingModule } from './incidents-routing.module';
import { IncidentsApiService } from './services/incidents-api.service';

/** Phase 5: Incident Management (lazy-loaded at /incidents). */
@NgModule({
  declarations: [
    IncidentListComponent,
    IncidentCreateComponent,
    IncidentDetailComponent,
    IncidentAlertsComponent,
    IncidentTasksComponent,
    IncidentEvidenceComponent,
    IncidentContainmentComponent,
    IncidentTimelineComponent
  ],
  imports: [
    SharedModule,
    RelatedAssetsModule,
    IncidentsRoutingModule,
    ReactiveFormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatIconModule,
    MatInputModule,
    MatPaginatorModule,
    MatSelectModule,
    MatSortModule,
    MatTableModule,
    MatTabsModule,
    MatTooltipModule
  ],
  providers: [IncidentsApiService, TOUCHED_ERROR_STATE]
})
export class IncidentsModule {}
