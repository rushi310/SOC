import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';
import { AlertsComponent } from './alerts.component';
import { AlertDetailComponent } from './components/alert-detail/alert-detail.component';
import { AlertListComponent } from './components/alert-list/alert-list.component';

const routes: Routes = [
  { 
    path: '', 
    component: AlertListComponent 
  },
  {
    path: ':id',
    component: AlertDetailComponent
  }
  ];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class AlertsRoutingModule { }
