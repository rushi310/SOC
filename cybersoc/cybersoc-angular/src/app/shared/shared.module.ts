import { CommonModule } from '@angular/common';
import { NgModule } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressSpinnerModule } from '@angular/material/progress-spinner';
import { RouterModule } from '@angular/router';

import { StateMessageComponent } from './components/state-message/state-message.component';
import { ShellUiModule } from './shell-ui.module';

/** Stateless, reusable UI for feature modules (lazy). The shell uses the Material-free ShellUiModule instead. */
@NgModule({
  declarations: [StateMessageComponent],
  imports: [CommonModule, RouterModule, MatIconModule, MatButtonModule, MatProgressSpinnerModule, ShellUiModule],
  exports: [CommonModule, ShellUiModule, StateMessageComponent]
})
export class SharedModule {}
