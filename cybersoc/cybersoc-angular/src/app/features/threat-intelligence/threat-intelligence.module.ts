import { NgModule } from '@angular/core';
import { CommonModule } from '@angular/common';

import { ThreatIntelligenceRoutingModule } from './threat-intelligence-routing.module';
import { ThreatIntelligenceComponent } from './threat-intelligence.component';


@NgModule({
  declarations: [
    ThreatIntelligenceComponent
  ],
  imports: [
    CommonModule,
    ThreatIntelligenceRoutingModule
  ]
})
export class ThreatIntelligenceModule { }
