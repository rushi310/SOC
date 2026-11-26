import { NgModule } from '@angular/core';
import { CommonModule } from '@angular/common';

import { AlertsRoutingModule } from './alerts-routing.module';
import { AlertsComponent } from './alerts.component';
import { AlertListComponent } from './components/alert-list/alert-list.component';
import { AlertDetailComponent } from './components/alert-detail/alert-detail.component';


@NgModule({
  declarations: [
    AlertsComponent,
    AlertListComponent,
    AlertDetailComponent
  ],
  imports: [
    CommonModule,
    AlertsRoutingModule
  ]
})
export class AlertsModule { }
