import { NgModule } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';

import { ForbiddenComponent } from '../shared/components/forbidden/forbidden.component';
import { ShellUiModule } from '../shared/shell-ui.module';
import { MainLayoutComponent } from './main-layout/main-layout.component';
import { SidebarComponent } from './sidebar/sidebar.component';
import { TopbarComponent } from './topbar/topbar.component';

/**
 * The application shell. It is in the initial bundle, so it deliberately uses no Angular Material module:
 * icons are the Material Icons font (`.cs-icon`) and buttons are plain elements. Material loads with the lazy
 * features. Keep it that way, or the initial-bundle budget in angular.json fails the build.
 */
@NgModule({
  declarations: [SidebarComponent, TopbarComponent, MainLayoutComponent, ForbiddenComponent],
  imports: [CommonModule, RouterModule, ShellUiModule],
  exports: [MainLayoutComponent]
})
export class LayoutModule {}
