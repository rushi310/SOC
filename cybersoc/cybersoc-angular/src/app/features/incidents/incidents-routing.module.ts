import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { IncidentCreateComponent } from './components/incident-create/incident-create.component';
import { IncidentDetailComponent } from './components/incident-detail/incident-detail.component';
import { IncidentListComponent } from './components/incident-list/incident-list.component';

const routes: Routes = [
  { path: '', component: IncidentListComponent },
  {
    path: 'new',
    component: IncidentCreateComponent,
    canActivate: [PermissionGuard],
    data: { breadcrumb: 'New incident', permissions: [Permission.IncidentsUpdate] },
    title: 'New incident · CyberSOC'
  },
  { path: ':id', component: IncidentDetailComponent, data: { breadcrumb: 'Incident' }, title: 'Incident · CyberSOC' }
];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class IncidentsRoutingModule {}
