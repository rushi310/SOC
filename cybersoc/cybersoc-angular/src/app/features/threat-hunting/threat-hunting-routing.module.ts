import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { HuntConsoleComponent } from './components/hunt-console/hunt-console.component';
import { HuntCreateComponent } from './components/hunt-create/hunt-create.component';
import { HuntDetailComponent } from './components/hunt-detail/hunt-detail.component';
import { HuntListComponent } from './components/hunt-list/hunt-list.component';
import { HuntingDashboardComponent } from './components/hunting-dashboard/hunting-dashboard.component';
import { HuntingShellComponent } from './components/hunting-shell/hunting-shell.component';

const MANAGE = { permissions: [Permission.HuntsManage] };

const routes: Routes = [
  {
    path: '',
    component: HuntingShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'dashboard' },
      { path: 'dashboard', component: HuntingDashboardComponent, data: { breadcrumb: 'Dashboard' } },
      { path: 'hunts', component: HuntListComponent, data: { breadcrumb: 'Hunts' } },
      {
        path: 'hunts/new', component: HuntCreateComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'New hunt', ...MANAGE }, title: 'New hunt · CyberSOC'
      },
      { path: 'hunts/:id', component: HuntDetailComponent, data: { breadcrumb: 'Hunt' }, title: 'Hunt · CyberSOC' },
      {
        path: 'console', component: HuntConsoleComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'Query console', ...MANAGE }, title: 'Query console · CyberSOC'
      }
    ]
  }
];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class ThreatHuntingRoutingModule {}
