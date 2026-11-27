import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTabsModule } from '@angular/material/tabs';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { SharedModule } from '../../shared/shared.module';
import { ConnectorFieldsComponent } from './components/connector-fields/connector-fields.component';
import { IntegrationCreateComponent } from './components/integration-create/integration-create.component';
import { IntegrationDetailComponent } from './components/integration-detail/integration-detail.component';
import { IntegrationListComponent } from './components/integration-list/integration-list.component';
import { IntegrationsApiService } from './services/integrations-api.service';

const routes: Routes = [
  { path: '', component: IntegrationListComponent },
  {
    path: 'new', component: IntegrationCreateComponent, canActivate: [PermissionGuard],
    data: { breadcrumb: 'Add integration', permissions: [Permission.IntegrationsManage] }, title: 'Add integration · CyberSOC'
  },
  { path: ':id', component: IntegrationDetailComponent, data: { breadcrumb: 'Integration' }, title: 'Integration · CyberSOC' }
];

/** Phase 11: Integrations (lazy-loaded at /integrations). Every connector is SIMULATED. */
@NgModule({
  declarations: [IntegrationListComponent, IntegrationCreateComponent, IntegrationDetailComponent, ConnectorFieldsComponent],
  imports: [
    SharedModule,
    RouterModule.forChild(routes),
    ReactiveFormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatIconModule,
    MatInputModule,
    MatSelectModule,
    MatTabsModule
  ],
  providers: [IntegrationsApiService, TOUCHED_ERROR_STATE]
})
export class IntegrationsModule {}
