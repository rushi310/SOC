import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { RouterModule, Routes } from '@angular/router';

import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { SharedModule } from '../../shared/shared.module';
import { ExposureDetailComponent } from './components/exposure-detail.component';
import { ExposureListComponent } from './components/exposure-list.component';
import { ExposureOverviewComponent, ExposureShellComponent } from './components/exposure-overview.component';
import { VulnerabilityListComponent } from './components/vulnerability-list.component';
import { ExposureApiService } from './services/exposure-api.service';

const routes: Routes = [
  {
    path: '',
    component: ExposureShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'overview' },
      { path: 'overview', component: ExposureOverviewComponent, data: { breadcrumb: 'Overview' } },
      { path: 'exposures', component: ExposureListComponent, data: { breadcrumb: 'Exposures' } },
      { path: 'exposures/:id', component: ExposureDetailComponent, data: { breadcrumb: 'Exposure' }, title: 'Exposure · CyberSOC' },
      { path: 'vulnerabilities', component: VulnerabilityListComponent, data: { breadcrumb: 'Vulnerabilities' } }
    ]
  }
];

/** Phase 12: Vulnerability and exposure management (lazy-loaded at /exposure). */
@NgModule({
  declarations: [ExposureShellComponent, ExposureOverviewComponent, ExposureListComponent, ExposureDetailComponent,
    VulnerabilityListComponent],
  imports: [SharedModule, RouterModule.forChild(routes), ReactiveFormsModule, MatButtonModule, MatCheckboxModule,
    MatFormFieldModule, MatIconModule, MatInputModule, MatSelectModule],
  providers: [ExposureApiService, TOUCHED_ERROR_STATE]
})
export class ExposureModule {}
