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
import { InvestigationCreateComponent } from './components/investigation-create/investigation-create.component';
import { InvestigationDetailComponent } from './components/investigation-detail/investigation-detail.component';
import { InvestigationEvidenceComponent } from './components/investigation-evidence/investigation-evidence.component';
import { InvestigationLinksComponent } from './components/investigation-links/investigation-links.component';
import { InvestigationListComponent } from './components/investigation-list/investigation-list.component';
import {
  InvestigationNotesComponent,
  InvestigationTimelineComponent
} from './components/investigation-notes/investigation-notes.component';
import { InvestigationObservablesComponent } from './components/investigation-observables/investigation-observables.component';
import { InvestigationsRoutingModule } from './investigations-routing.module';
import { InvestigationsApiService } from './services/investigations-api.service';

/** Phase 6: Investigation Workspace (lazy-loaded at /investigations). */
@NgModule({
  declarations: [
    InvestigationListComponent,
    InvestigationCreateComponent,
    InvestigationDetailComponent,
    InvestigationLinksComponent,
    InvestigationObservablesComponent,
    InvestigationEvidenceComponent,
    InvestigationNotesComponent,
    InvestigationTimelineComponent
  ],
  imports: [
    SharedModule,
    RelatedAssetsModule,
    InvestigationsRoutingModule,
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
  providers: [InvestigationsApiService, TOUCHED_ERROR_STATE]
})
export class InvestigationsModule {}
