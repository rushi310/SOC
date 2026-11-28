import { NgModule } from '@angular/core';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTooltipModule } from '@angular/material/tooltip';
import { RouterModule, Routes } from '@angular/router';

import { Permission } from '../../core/auth/auth.models';
import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { PermissionGuard } from '../../core/guards/permission.guard';
import { SharedModule } from '../../shared/shared.module';
import { AuditLogComponent } from './components/audit-log.component';
import { OrganisationComponent, SystemStatusComponent } from './components/organisation.component';
import { RoleEditorComponent, RoleListComponent } from './components/roles.component';
import { AdminLandingComponent, AdminShellComponent, PasswordLinkComponent, UserDetailComponent, UserListComponent } from './components/users.component';
import { AdminApiService } from './services/admin-api.service';

const guard = (permissions: string[]) => ({ canActivate: [PermissionGuard], data: { permissions } });

const routes: Routes = [
  {
    path: '',
    component: AdminShellComponent,
    children: [
      { path: '', pathMatch: 'full', component: AdminLandingComponent },
      { path: 'users', component: UserListComponent, ...guard([Permission.UsersManage]) },
      { path: 'users/:id', component: UserDetailComponent, ...guard([Permission.UsersManage]), title: 'User · CyberSOC' },
      { path: 'roles', component: RoleListComponent, ...guard([Permission.RolesManage, Permission.UsersManage]) },
      { path: 'roles/new', component: RoleEditorComponent, ...guard([Permission.RolesManage]) },
      { path: 'roles/:id', component: RoleEditorComponent, ...guard([Permission.RolesManage, Permission.UsersManage]) },
      { path: 'organisation', component: OrganisationComponent, ...guard([Permission.TenantManage, Permission.TenantsManage]) },
      { path: 'system', component: SystemStatusComponent, ...guard([Permission.SystemRead]) },
      { path: 'audit', component: AuditLogComponent, ...guard([Permission.AuditRead]) }
    ]
  }
];

/** Phase 13: users, roles, organisation, platform tenants, system status and the audit log (lazy at /administration). */
@NgModule({
  declarations: [AdminLandingComponent, AdminShellComponent, PasswordLinkComponent, UserListComponent, UserDetailComponent, RoleListComponent,
    RoleEditorComponent, OrganisationComponent, SystemStatusComponent, AuditLogComponent],
  imports: [SharedModule, RouterModule.forChild(routes), ReactiveFormsModule, MatButtonModule, MatCheckboxModule, MatFormFieldModule,
    MatIconModule, MatInputModule, MatSelectModule, MatTooltipModule],
  providers: [AdminApiService, TOUCHED_ERROR_STATE]
})
export class AdministrationModule {}
