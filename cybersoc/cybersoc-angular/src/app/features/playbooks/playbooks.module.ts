import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { SharedModule } from '../../shared/shared.module';
import { PlaybookDetailComponent } from './components/playbook-detail/playbook-detail.component';
import { PlaybookEditorComponent } from './components/playbook-editor/playbook-editor.component';
import { PlaybookListComponent, PlaybooksShellComponent } from './components/playbook-list/playbook-list.component';
import { RunDetailComponent, RunListComponent } from './components/runs/runs.component';
import { PlaybooksApiService } from './services/playbooks-api.service';

const MANAGE = { permissions: [Permission.PlaybooksManage] };

const routes: Routes = [
  {
    path: '',
    component: PlaybooksShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'playbooks' },
      { path: 'playbooks', component: PlaybookListComponent, data: { breadcrumb: 'Playbooks' } },
      {
        path: 'playbooks/new', component: PlaybookEditorComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'New playbook', ...MANAGE }, title: 'New playbook · CyberSOC'
      },
      { path: 'playbooks/:id', component: PlaybookDetailComponent, data: { breadcrumb: 'Playbook' }, title: 'Playbook · CyberSOC' },
      {
        path: 'playbooks/:id/edit', component: PlaybookEditorComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'Edit playbook', ...MANAGE }, title: 'Edit playbook · CyberSOC'
      },
      { path: 'runs', component: RunListComponent, data: { breadcrumb: 'Runs' } },
      { path: 'runs/:id', component: RunDetailComponent, data: { breadcrumb: 'Run' }, title: 'Playbook run · CyberSOC' }
    ]
  }
];

/** Phase 10: Automation and playbooks (lazy-loaded at /playbooks). */
@NgModule({
  declarations: [PlaybooksShellComponent, PlaybookListComponent, PlaybookEditorComponent, PlaybookDetailComponent,
    RunListComponent, RunDetailComponent],
  imports: [
    SharedModule,
    RouterModule.forChild(routes),
    ReactiveFormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatIconModule,
    MatInputModule,
    MatSelectModule
  ],
  providers: [PlaybooksApiService, TOUCHED_ERROR_STATE]
})
export class PlaybooksModule {}
