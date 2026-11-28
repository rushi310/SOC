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
import { AssetDetailComponent } from './components/asset-detail.component';
import { AssetFormComponent } from './components/asset-form.component';
import { AssetListComponent, AssetsShellComponent } from './components/asset-list.component';
import { DiscoveryListComponent, DiscoveryRunComponent } from './components/discovery.component';
import { AssetsApiService } from './services/assets-api.service';

const MANAGE = { permissions: [Permission.AssetsManage] };

const routes: Routes = [
  {
    path: '',
    component: AssetsShellComponent,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'inventory' },
      { path: 'inventory', component: AssetListComponent, data: { breadcrumb: 'Inventory' } },
      { path: 'inventory/new', component: AssetFormComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'New asset', ...MANAGE }, title: 'New asset · CyberSOC' },
      { path: 'inventory/:id', component: AssetDetailComponent, data: { breadcrumb: 'Asset' }, title: 'Asset · CyberSOC' },
      { path: 'inventory/:id/edit', component: AssetFormComponent, canActivate: [PermissionGuard],
        data: { breadcrumb: 'Edit asset', ...MANAGE }, title: 'Edit asset · CyberSOC' },
      { path: 'discovery', component: DiscoveryListComponent, data: { breadcrumb: 'Discovery' } },
      { path: 'discovery/:id', component: DiscoveryRunComponent, data: { breadcrumb: 'Discovery run' }, title: 'Discovery run · CyberSOC' }
    ]
  }
];

/** Phase 12: Asset inventory and simulated discovery (lazy-loaded at /assets). */
@NgModule({
  declarations: [AssetsShellComponent, AssetListComponent, AssetFormComponent, AssetDetailComponent, DiscoveryListComponent,
    DiscoveryRunComponent],
  imports: [SharedModule, RouterModule.forChild(routes), ReactiveFormsModule, MatButtonModule, MatCheckboxModule,
    MatFormFieldModule, MatIconModule, MatInputModule, MatSelectModule, MatTooltipModule],
  providers: [AssetsApiService, TOUCHED_ERROR_STATE]
})
export class AssetsModule {}
