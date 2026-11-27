import { CommonModule } from '@angular/common';
import { NgModule } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressSpinnerModule } from '@angular/material/progress-spinner';
import { RouterModule } from '@angular/router';

import { ForbiddenComponent } from './components/forbidden/forbidden.component';
import { StateMessageComponent } from './components/state-message/state-message.component';
import { HasPermissionDirective } from './directives/has-permission.directive';
import { EnumLabelPipe } from './pipes/enum-label.pipe';
import { MinutesDurationPipe } from './pipes/minutes-duration.pipe';

/** Stateless, reusable UI. Imported by feature modules and the layout. */
@NgModule({
  declarations: [HasPermissionDirective, StateMessageComponent, ForbiddenComponent, MinutesDurationPipe, EnumLabelPipe],
  imports: [CommonModule, RouterModule, MatIconModule, MatButtonModule, MatProgressSpinnerModule],
  exports: [
    CommonModule,
    HasPermissionDirective,
    StateMessageComponent,
    ForbiddenComponent,
    MinutesDurationPipe,
    EnumLabelPipe
  ]
})
export class SharedModule {}
