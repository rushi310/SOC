import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { PermissionGuard } from '../../core/guards/permission.guard';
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

const MANAGE = { permissions: [Permission.IntelManage] };

const routes: Routes = [
  {
    path: '',
    component: IntelShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'indicators' },
      { path: 'indicators', component: IndicatorListComponent, data: { breadcrumb: 'Indicators' } },
      {
        path: 'indicators/new', component: IndicatorCreateComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'New indicator', ...MANAGE }, title: 'New indicator · CyberSOC'
      },
      { path: 'indicators/:id', component: IndicatorDetailComponent, data: { breadcrumb: 'Indicator' }, title: 'Indicator · CyberSOC' },
      { path: 'actors', component: ActorListComponent, data: { breadcrumb: 'Threat actors' } },
      { path: 'actors/:id', component: ActorDetailComponent, data: { breadcrumb: 'Threat actor' } },
      { path: 'campaigns', component: CampaignListComponent, data: { breadcrumb: 'Campaigns' } },
      { path: 'campaigns/:id', component: CampaignDetailComponent, data: { breadcrumb: 'Campaign' } },
      { path: 'reports', component: ReportListComponent, data: { breadcrumb: 'Reports' } },
      {
        path: 'reports/new', component: ReportDetailComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'New report', ...MANAGE }
      },
      { path: 'reports/:id', component: ReportDetailComponent, data: { breadcrumb: 'Report' }, title: 'Report · CyberSOC' }
    ]
  }
];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class ThreatIntelligenceRoutingModule {}
