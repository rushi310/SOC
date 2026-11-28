import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';

import { ADMIN_PERMISSIONS, Permission } from './core/auth/auth.models';
import { AuthGuard } from './core/guards/auth.guard';
import { PermissionGuard } from './core/guards/permission.guard';
import { MainLayoutComponent } from './layout/main-layout/main-layout.component';
import { ForbiddenComponent } from './shared/components/forbidden/forbidden.component';

/**
 * `data.breadcrumb` feeds the topbar breadcrumb; `data.permissions` feeds PermissionGuard
 * (the user needs ANY of them). Guards are UX: the API enforces the same permissions.
 */
const routes: Routes = [
  {
    path: 'login',
    loadChildren: () => import('./features/auth/auth.module').then((m) => m.AuthModule)
  },
  {
    path: 'reset-password',
    loadChildren: () => import('./features/auth/reset-password/reset-password.component').then((m) => m.ResetPasswordModule)
  },
  {
    path: '',
    component: MainLayoutComponent,
    canActivate: [AuthGuard],
    canActivateChild: [AuthGuard],
    children: [
      { path: '', redirectTo: 'dashboard', pathMatch: 'full' },
      {
        path: 'dashboard',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Command Center', permissions: [Permission.DashboardRead] },
        title: 'Command Center · CyberSOC',
        loadChildren: () => import('./features/dashboard/dashboard.module').then((m) => m.DashboardModule)
      },
      {
        path: 'alerts',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Alert Operations', permissions: [Permission.AlertsRead] },
        title: 'Alert Operations · CyberSOC',
        loadChildren: () => import('./features/alerts/alerts.module').then((m) => m.AlertsModule)
      },
      {
        path: 'incidents',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Incident Response', permissions: [Permission.IncidentsRead] },
        title: 'Incident Response · CyberSOC',
        loadChildren: () => import('./features/incidents/incidents.module').then((m) => m.IncidentsModule)
      },
      {
        path: 'investigations',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Investigations', permissions: [Permission.InvestigationsRead] },
        title: 'Investigations · CyberSOC',
        loadChildren: () => import('./features/investigations/investigations.module').then((m) => m.InvestigationsModule)
      },
      {
        path: 'threat-intelligence',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Threat Intelligence', permissions: [Permission.IntelRead] },
        title: 'Threat Intelligence · CyberSOC',
        loadChildren: () =>
          import('./features/threat-intelligence/threat-intelligence.module').then((m) => m.ThreatIntelligenceModule)
      },
      {
        path: 'threat-hunting',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Threat Hunting', permissions: [Permission.HuntsRead] },
        title: 'Threat Hunting · CyberSOC',
        loadChildren: () => import('./features/threat-hunting/threat-hunting.module').then((m) => m.ThreatHuntingModule)
      },
      {
        path: 'detection-engineering',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Detection Engineering', permissions: [Permission.DetectionsRead] },
        title: 'Detection Engineering · CyberSOC',
        loadChildren: () =>
          import('./features/detection-engineering/detection-engineering.module').then((m) => m.DetectionEngineeringModule)
      },
      {
        path: 'playbooks',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Automation', permissions: [Permission.PlaybooksRead] },
        title: 'Automation · CyberSOC',
        loadChildren: () => import('./features/playbooks/playbooks.module').then((m) => m.PlaybooksModule)
      },
      {
        path: 'integrations',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Integrations', permissions: [Permission.IntegrationsRead] },
        title: 'Integrations · CyberSOC',
        loadChildren: () => import('./features/integrations/integrations.module').then((m) => m.IntegrationsModule)
      },
      {
        path: 'assets',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Assets', permissions: [Permission.AssetsRead] },
        title: 'Assets · CyberSOC',
        loadChildren: () => import('./features/assets/assets.module').then((m) => m.AssetsModule)
      },
      {
        path: 'exposure',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Exposure', permissions: [Permission.ExposuresRead] },
        title: 'Exposure · CyberSOC',
        loadChildren: () => import('./features/exposure/exposure.module').then((m) => m.ExposureModule)
      },
      {
        path: 'reports',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Reports', permissions: [Permission.ReportsRead] },
        title: 'Reports · CyberSOC',
        loadChildren: () => import('./features/reports/reports.module').then((m) => m.ReportsModule)
      },
      {
        path: 'administration',
        canActivate: [PermissionGuard],
        data: { breadcrumb: 'Administration', permissions: ADMIN_PERMISSIONS },
        title: 'Administration · CyberSOC',
        loadChildren: () => import('./features/administration/administration.module').then((m) => m.AdministrationModule)
      },
      {
        path: 'account',
        data: { breadcrumb: 'Your account' },
        title: 'Your account · CyberSOC',
        loadChildren: () => import('./features/account/account.module').then((m) => m.AccountModule)
      },
      {
        path: 'forbidden',
        component: ForbiddenComponent,
        data: { breadcrumb: 'Access denied' },
        title: 'Access denied · CyberSOC'
      }
    ]
  },
  { path: '**', redirectTo: 'dashboard' }
];

@NgModule({
  imports: [RouterModule.forRoot(routes)],
  exports: [RouterModule]
})
export class AppRoutingModule {}
