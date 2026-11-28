import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { SharedModule } from '../../shared/shared.module';
import {
  DashboardEditorComponent,
  DashboardListComponent,
  DashboardViewComponent
} from './components/dashboards.component';
import { ReportResultComponent } from './components/report-result.component';
import {
  ReportDetailComponent,
  ReportEditorComponent,
  ReportListComponent,
  ReportsShellComponent,
  RunViewerComponent
} from './components/reports.component';
import { ReportsApiService } from './services/reports-api.service';

const MANAGE = { permissions: [Permission.ReportsManage] };

const routes: Routes = [
  {
    path: '',
    component: ReportsShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'reports' },
      { path: 'reports', component: ReportListComponent, data: { breadcrumb: 'Reports' } },
      { path: 'reports/new', component: ReportEditorComponent, canActivate: [PermissionGuard], data: { breadcrumb: 'New report', ...MANAGE } },
      { path: 'reports/:id', component: ReportDetailComponent, data: { breadcrumb: 'Report' }, title: 'Report · CyberSOC' },
      { path: 'reports/:id/edit', component: ReportEditorComponent, canActivate: [PermissionGuard], data: { breadcrumb: 'Edit report', ...MANAGE } },
      { path: 'runs/:id', component: RunViewerComponent, data: { breadcrumb: 'Report run' }, title: 'Report run · CyberSOC' },
      { path: 'dashboards', component: DashboardListComponent, data: { breadcrumb: 'Dashboards' } },
      { path: 'dashboards/new', component: DashboardEditorComponent, canActivate: [PermissionGuard], data: { breadcrumb: 'New dashboard', ...MANAGE } },
      { path: 'dashboards/:id', component: DashboardViewComponent, data: { breadcrumb: 'Dashboard' }, title: 'Dashboard · CyberSOC' },
      { path: 'dashboards/:id/edit', component: DashboardEditorComponent, canActivate: [PermissionGuard], data: { breadcrumb: 'Edit dashboard', ...MANAGE } }
    ]
  }
];

/** Phase 13: Reports, scheduled generation, exports and custom dashboards (lazy-loaded at /reports). */
@NgModule({
  declarations: [ReportsShellComponent, ReportListComponent, ReportEditorComponent, ReportDetailComponent, RunViewerComponent,
    ReportResultComponent, DashboardListComponent, DashboardViewComponent, DashboardEditorComponent],
  imports: [SharedModule, RouterModule.forChild(routes), ReactiveFormsModule, MatButtonModule, MatCheckboxModule, MatFormFieldModule,
    MatIconModule, MatInputModule, MatSelectModule],
  providers: [ReportsApiService, TOUCHED_ERROR_STATE]
})
export class ReportsModule {}
