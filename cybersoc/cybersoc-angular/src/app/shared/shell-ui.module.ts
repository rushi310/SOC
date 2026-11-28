import { CommonModule } from '@angular/common';
import { NgModule } from '@angular/core';

import { HasPermissionDirective } from './directives/has-permission.directive';
import { EnumLabelPipe } from './pipes/enum-label.pipe';
import { MinutesDurationPipe } from './pipes/minutes-duration.pipe';

/**
 * Material-free building blocks used by the application shell (sidebar, top bar, access-denied page).
 * Kept separate from SharedModule so the initial bundle carries no Angular Material code: every Material
 * module is loaded with the lazy feature that uses it. SharedModule re-exports this module.
 */
@NgModule({
  declarations: [HasPermissionDirective, EnumLabelPipe, MinutesDurationPipe],
  imports: [CommonModule],
  exports: [CommonModule, HasPermissionDirective, EnumLabelPipe, MinutesDurationPipe]
})
export class ShellUiModule {}
