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
import { CoverageComponent } from './components/coverage/coverage.component';
import { DetectionShellComponent } from './components/detection-shell/detection-shell.component';
import { RuleAlertsComponent, RuleTimelineComponent, RuleVersionsComponent } from './components/rule-activity/rule-activity.component';
import { RuleCreateComponent } from './components/rule-create/rule-create.component';
import { RuleDefinitionFieldsComponent } from './components/rule-definition-fields/rule-definition-fields.component';
import { RuleDetailComponent } from './components/rule-detail/rule-detail.component';
import { RuleListComponent } from './components/rule-list/rule-list.component';
import { RuleTestsComponent } from './components/rule-tests/rule-tests.component';
import { DetectionEngineeringRoutingModule } from './detection-engineering-routing.module';
import { DetectionApiService } from './services/detection-api.service';

/** Phase 9: Detection Engineering (lazy-loaded at /detection-engineering). */
@NgModule({
  declarations: [
    DetectionShellComponent,
    RuleListComponent,
    RuleCreateComponent,
    RuleDetailComponent,
    RuleDefinitionFieldsComponent,
    RuleTestsComponent,
    RuleVersionsComponent,
    RuleAlertsComponent,
    RuleTimelineComponent,
    CoverageComponent
  ],
  imports: [
    SharedModule,
    TelemetrySharedModule,
    DetectionEngineeringRoutingModule,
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
  providers: [DetectionApiService, TOUCHED_ERROR_STATE]
})
export class DetectionEngineeringModule {}
