import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormControl, FormRecord, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, map, of, shareReplay, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  CatalogEntry,
  ConfigField,
  HealthCheck,
  IngestBatch,
  IntegrationDetail,
  TokenResponse,
  categoryIcon,
  curlExample,
  splitValues
} from '../../models/integration.models';
import { IntegrationsApiService } from '../../services/integrations-api.service';
import { connectorForm } from '../connector-fields/connector-fields.component';

interface Workspace {
  health: HealthCheck[];
  batches: IngestBatch[];
}

/**
 * One integration: status and health (test the connection now), settings and write-only secrets, health history,
 * ingestion batches with the reasons records were rejected, the ingest token (shown once) and the actions it offers
 * to playbooks. Everything is SIMULATED.
 */
@Component({
  selector: 'app-integration-detail',
  templateUrl: './integration-detail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IntegrationDetailComponent implements OnDestroy {
  readonly icon = categoryIcon;
  readonly curl = curlExample(window.location.origin);
  readonly name = new FormControl('', { nonNullable: true, validators: [Validators.required, Validators.maxLength(100)] });
  settings: FormRecord<FormControl<string>> = new FormRecord<FormControl<string>>({});
  fields: ConfigField[] = [];
  token: TokenResponse | null = null;
  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  private readonly id$ = this.route.paramMap.pipe(map((p) => p.get('id') ?? ''), shareReplay(1));
  private readonly catalog$ = this.api.catalog().pipe(catchError(() => of([] as CatalogEntry[])), shareReplay(1));

  readonly state$: Observable<LoadState<IntegrationDetail>> = this.id$.pipe(
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(
      combineLatest([this.api.get(id), this.catalog$]).pipe(
        tap(([detail, catalog]) => {
          this.fields = catalog.find((c) => c.type === detail.summary.connectorType)?.fields ?? [];
          this.settings = connectorForm(this.fields, detail.config, true);
          this.name.reset(detail.summary.name);
        }),
        map(([detail]) => detail)), n > 0))))
  );

  readonly workspace$: Observable<LoadState<Workspace>> = this.id$.pipe(
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(combineLatest({
      health: this.api.health(id), batches: this.api.batches(id)
    }), n > 0))))
  );

  constructor(private readonly api: IntegrationsApiService, private readonly route: ActivatedRoute,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  test(integration: IntegrationDetail): void {
    this.execute(this.api.checkHealth(integration.summary.id));
  }

  toggle(integration: IntegrationDetail): void {
    this.execute(this.api.setEnabled(integration, !integration.summary.enabled));
  }

  save(integration: IntegrationDetail): void {
    if (this.name.invalid || this.settings.invalid) {
      this.name.markAsTouched();
      this.settings.markAllAsTouched();
      return;
    }
    const { config, secrets } = splitValues(this.fields, this.settings.getRawValue(), false);
    this.execute(this.api.update(integration, {
      name: this.name.value.trim() === integration.summary.name ? undefined : this.name.value.trim(),
      config, secrets: Object.keys(secrets).length ? secrets : undefined
    }));
  }

  clearSecret(integration: IntegrationDetail, key: string): void {
    this.execute(this.api.update(integration, { secrets: { [key]: '' } }));
  }

  rotate(integration: IntegrationDetail): void {
    this.runner.run(this.api.rotateToken(integration), (token) => {
      this.token = token;
      this.reload();
    });
  }

  paramText(action: { params: { label: string; required: boolean }[] }): string {
    return action.params.map((p) => p.label + (p.required ? '' : ' (optional)')).join(', ') || 'none';
  }

  secretFields(): ConfigField[] {
    return this.fields.filter((f) => f.secret);
  }

  private execute(request: Observable<unknown>): void {
    this.runner.run(request, () => this.reload(), (error: ApiError) => {
      if (error.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }
}
