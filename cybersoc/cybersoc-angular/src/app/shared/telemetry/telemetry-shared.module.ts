import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';

import { SharedModule } from '../shared.module';
import { QueryEditorComponent } from './query-editor.component';
import { TechniquePickerComponent } from './technique-picker.component';
import { TelemetryResultsComponent } from './telemetry-results.component';

/** Telemetry query UI shared by Threat Hunting and Detection Engineering (both lazy-loaded). */
@NgModule({
  declarations: [QueryEditorComponent, TelemetryResultsComponent, TechniquePickerComponent],
  imports: [SharedModule, ReactiveFormsModule, MatButtonModule, MatFormFieldModule, MatIconModule, MatInputModule,
    MatSelectModule],
  exports: [QueryEditorComponent, TelemetryResultsComponent, TechniquePickerComponent]
})
export class TelemetrySharedModule {}
