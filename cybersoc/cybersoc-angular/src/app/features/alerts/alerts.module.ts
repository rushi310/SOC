import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatPaginatorModule } from '@angular/material/paginator';
import { MatSelectModule } from '@angular/material/select';
import { MatSortModule } from '@angular/material/sort';
import { MatTableModule } from '@angular/material/table';

import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { RelatedAssetsModule } from '../../shared/assets/related-assets.component';
import { SharedModule } from '../../shared/shared.module';
import { AlertsRoutingModule } from './alerts-routing.module';
import { AlertDetailComponent } from './components/alert-detail/alert-detail.component';
import { AlertListComponent } from './components/alert-list/alert-list.component';
import { AlertsApiService } from './services/alerts-api.service';

/** Phase 4: Alert Operations (lazy-loaded at /alerts). */
@NgModule({
  declarations: [AlertListComponent, AlertDetailComponent],
  imports: [
    SharedModule,
    RelatedAssetsModule,
    AlertsRoutingModule,
    ReactiveFormsModule,
    MatButtonModule,
    MatCheckboxModule,
    MatFormFieldModule,
    MatIconModule,
    MatInputModule,
    MatPaginatorModule,
    MatSelectModule,
    MatSortModule,
    MatTableModule
  ],
  providers: [AlertsApiService, TOUCHED_ERROR_STATE]
})
export class AlertsModule {}
