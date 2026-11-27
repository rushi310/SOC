import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { InvestigationCreateComponent } from './components/investigation-create/investigation-create.component';
import { InvestigationDetailComponent } from './components/investigation-detail/investigation-detail.component';
import { InvestigationListComponent } from './components/investigation-list/investigation-list.component';

const routes: Routes = [
  { path: '', component: InvestigationListComponent },
  {
    path: 'new',
    component: InvestigationCreateComponent,
    canActivate: [PermissionGuard],
    data: { breadcrumb: 'New investigation', permissions: [Permission.InvestigationsManage] },
    title: 'New investigation · CyberSOC'
  },
  {
    path: ':id',
    component: InvestigationDetailComponent,
    data: { breadcrumb: 'Investigation' },
    title: 'Investigation · CyberSOC'
  }
];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class InvestigationsRoutingModule {}
