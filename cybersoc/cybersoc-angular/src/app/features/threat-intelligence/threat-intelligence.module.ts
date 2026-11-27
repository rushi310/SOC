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
import { ActorDetailComponent } from './components/actors/actor-detail.component';
import { ActorListComponent } from './components/actors/actor-list.component';
import { CampaignDetailComponent } from './components/campaigns/campaign-detail.component';
import { CampaignListComponent } from './components/campaigns/campaign-list.component';
import { IndicatorCreateComponent } from './components/indicator-create/indicator-create.component';
import { IndicatorDetailComponent } from './components/indicator-detail/indicator-detail.component';
import { IndicatorListComponent } from './components/indicator-list/indicator-list.component';
import { IntelShellComponent } from './components/intel-shell/intel-shell.component';
import { ReportDetailComponent } from './components/reports/report-detail.component';
import { ReportListComponent } from './components/reports/report-list.component';
import { IntelApiService } from './services/intel-api.service';
import { ThreatIntelligenceRoutingModule } from './threat-intelligence-routing.module';

/** Phase 7: Threat Intelligence (lazy-loaded at /threat-intelligence). */
@NgModule({
  declarations: [
    IntelShellComponent,
    IndicatorListComponent,
    IndicatorCreateComponent,
    IndicatorDetailComponent,
    ActorListComponent,
    ActorDetailComponent,
    CampaignListComponent,
    CampaignDetailComponent,
    ReportListComponent,
    ReportDetailComponent
  ],
  imports: [
    SharedModule,
    ThreatIntelligenceRoutingModule,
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
  providers: [IntelApiService, TOUCHED_ERROR_STATE]
})
export class ThreatIntelligenceModule {}
