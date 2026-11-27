import { CommonModule } from '@angular/common';
import { NgModule } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { RouterModule } from '@angular/router';

import { ForbiddenComponent } from './components/forbidden/forbidden.component';
import { HasPermissionDirective } from './directives/has-permission.directive';

/** Stateless, reusable UI. Imported by feature modules and the layout. */
@NgModule({
  declarations: [HasPermissionDirective, ForbiddenComponent],
  imports: [CommonModule, RouterModule, MatIconModule, MatButtonModule],
  exports: [CommonModule, HasPermissionDirective, ForbiddenComponent]
})
export class SharedModule {}
