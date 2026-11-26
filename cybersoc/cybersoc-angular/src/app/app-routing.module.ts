import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';
import { MainLayoutComponent } from './layout/main-layout/main-layout.component';

const routes: Routes = [
  {
    path: '',
    component: MainLayoutComponent,
    children: [
      {
        path:'',
        redirectTo:'dashboard',
        pathMatch:'full'
      },
      {
        path: 'dashboard',
        loadChildren: () =>
          import('./features/dashboard/dashboard.module').then(
            (m) => m.DashboardModule,
          ),
      },
      {
        path: 'alerts',
        loadChildren: () =>
          import('./features/alerts/alerts.module').then((m) => m.AlertsModule),
      },
      {
        path: 'incidents',
        loadChildren: () =>
          import('./features/incidents/incidents.module').then(
            (m) => m.IncidentsModule,
          ),
      },
      {
        path: 'investigations',
        loadChildren: () =>
          import('./features/investigations/investigations.module').then(
            (m) => m.InvestigationsModule,
          ),
      },
      {
        path: 'threat-intelligence',
        loadChildren: () =>
          import('./features/threat-intelligence/threat-intelligence.module').then(
            (m) => m.ThreatIntelligenceModule),
      },
    ]
  },
  {
    path: '**',
    redirectTo: 'dashboard',
  },
];

@NgModule({
  imports: [RouterModule.forRoot(routes)],
  exports: [RouterModule],
})
export class AppRoutingModule { }
