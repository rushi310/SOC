import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Observable, combineLatest } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { AuthService } from '../../../core/auth/auth.service';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import { PermissionView, RoleView, groupPermissions } from '../models/admin.models';
import { AdminApiService } from '../services/admin-api.service';

/** System roles (read-only) and the organisation's custom roles. */
@Component({
  selector: 'app-role-list',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header"><div><h1>Roles and permissions</h1>
        <p>Users get permissions only through roles. System roles are fixed; custom roles combine permissions you hold.</p></div>
        <div class="cs-actions"><a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.RolesManage"><mat-icon>add</mat-icon> New custom role</a></div></header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading roles..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
      <div class="cs-card cs-table-card" *ngIf="state.status === 'ready'">
        <div class="cs-table-scroll">
          <table class="cs-simple-table">
            <tr><th>Role</th><th>Type</th><th class="num">Permissions</th><th class="num">Users</th><th>Description</th></tr>
            <tr *ngFor="let r of state.data">
              <td><a [routerLink]="[r.id]">{{ r.name }}</a> <small class="muted-inline mono">{{ r.code }}</small></td>
              <td>{{ r.system ? 'System' : 'Custom' }}</td>
              <td class="num">{{ r.permissions.length }}</td>
              <td class="num">{{ r.users }}</td>
              <td class="small">{{ r.description }}</td>
            </tr>
          </table>
        </div>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RoleListComponent {
  readonly permission = Permission;
  readonly state$: Observable<LoadState<RoleView[]>> = reloadState(this.api.roles(), false);

  constructor(private readonly api: AdminApiService) {}
}

/** View a role; create or edit a custom role with permission checkboxes (only permissions you hold). */
@Component({
  selector: 'app-role-editor',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button routerLink="/administration/roles" class="back"><mat-icon>arrow_back</mat-icon> Roles</a>
      <header class="cs-page-header"><div><h1>{{ role ? role.name : 'New custom role' }}</h1>
        <p *ngIf="role" class="mono">{{ role.code }} · {{ role.system ? 'system role (read-only)' : 'custom role' }} · {{ role.users }} user(s)</p></div></header>
      <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="save()">
        <div class="definition-grid">
          <mat-form-field appearance="outline"><mat-label>Name</mat-label><input matInput formControlName="name" maxlength="100" required></mat-form-field>
          <mat-form-field appearance="outline" class="wide"><mat-label>Description</mat-label><input matInput formControlName="description" maxlength="500"></mat-form-field>
        </div>
        <div class="permission-groups">
          <fieldset *ngFor="let g of groups">
            <legend>{{ g.group }}</legend>
            <mat-checkbox *ngFor="let p of g.permissions" [checked]="chosen.has(p.code)" [disabled]="readOnly || !held(p.code)"
                          (change)="toggle(p.code)" [matTooltip]="p.description">{{ p.code }}</mat-checkbox>
          </fieldset>
        </div>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions" *ngIf="!readOnly">
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy || !chosen.size">{{ role ? 'Save role' : 'Create role' }}</button>
          <button mat-stroked-button type="button" *ngIf="role" [disabled]="runner.busy || role.users > 0" (click)="remove()">Delete</button>
        </div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RoleEditorComponent implements OnInit, OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  role: RoleView | null = null;
  groups: { group: string; permissions: PermissionView[] }[] = [];
  readonly chosen = new Set<string>();
  readOnly = false;
  readonly form = this.fb.nonNullable.group({ name: ['', Validators.required], description: '' });

  constructor(private readonly api: AdminApiService, private readonly auth: AuthService, private readonly route: ActivatedRoute,
              private readonly router: Router, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    const id = this.route.snapshot.paramMap.get('id');
    this.runner.run(combineLatest({ permissions: this.api.permissions(), role: id ? this.api.role(id) : this.empty() }), (v) => {
      this.groups = groupPermissions(v.permissions);
      this.role = v.role;
      if (v.role) {
        this.form.setValue({ name: v.role.name, description: v.role.description });
        v.role.permissions.forEach((p) => this.chosen.add(p));
      }
      this.readOnly = !!v.role?.system || !this.auth.hasPermission(Permission.RolesManage);
      if (this.readOnly) {
        this.form.disable();
      }
    });
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  held(code: string): boolean {
    return this.auth.hasPermission(code);
  }

  toggle(code: string): void {
    if (this.chosen.has(code)) {
      this.chosen.delete(code);
    } else {
      this.chosen.add(code);
    }
  }

  save(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.saveRole(this.role, v.name, v.description, [...this.chosen].sort()),
      (saved) => this.router.navigate(['/administration/roles', saved.id]));
  }

  remove(): void {
    if (this.role) {
      this.runner.run(this.api.deleteRole(this.role), () => this.router.navigate(['/administration/roles']));
    }
  }

  private empty(): Observable<RoleView | null> {
    return new Observable<RoleView | null>((s) => {
      s.next(null);
      s.complete();
    });
  }
}
