import { NgModule } from '@angular/core';
import { RouterModule, Routes } from '@angular/router';
import { ThreatIntelligenceComponent } from './threat-intelligence.component';

const routes: Routes = [{ path: '', component: ThreatIntelligenceComponent }];

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule]
})
export class ThreatIntelligenceRoutingModule { }
