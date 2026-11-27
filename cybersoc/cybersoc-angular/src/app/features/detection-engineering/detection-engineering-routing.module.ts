import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { CoverageComponent } from './components/coverage/coverage.component';
import { DetectionShellComponent } from './components/detection-shell/detection-shell.component';
import { RuleCreateComponent } from './components/rule-create/rule-create.component';
import { RuleDetailComponent } from './components/rule-detail/rule-detail.component';
import { RuleListComponent } from './components/rule-list/rule-list.component';

const routes: Routes = [
  {
    path: '',
    component: DetectionShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'rules' },
      { path: 'rules', component: RuleListComponent, data: { breadcrumb: 'Rules' } },
      {
        path: 'rules/new', component: RuleCreateComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'New rule', permissions: [Permission.DetectionsManage] }, title: 'New rule · CyberSOC'
      },
      { path: 'rules/:id', component: RuleDetailComponent, data: { breadcrumb: 'Rule' }, title: 'Detection rule · CyberSOC' },
      { path: 'coverage', component: CoverageComponent, data: { breadcrumb: 'ATT&CK coverage' }, title: 'ATT&CK coverage · CyberSOC' }
    ]
  }
];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class DetectionEngineeringRoutingModule {}
