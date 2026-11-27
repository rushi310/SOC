import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { NO_ERRORS_SCHEMA } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTabsModule } from '@angular/material/tabs';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { SharedModule } from '../../shared/shared.module';
import { makeCatalogEntry, makeIntegration } from '../../testing/integration-testing';
import { ConnectorFieldsComponent, connectorForm } from './components/connector-fields/connector-fields.component';
import { IntegrationCreateComponent } from './components/integration-create/integration-create.component';
import { IntegrationDetailComponent } from './components/integration-detail/integration-detail.component';
import { IntegrationDetail, curlExample, splitValues } from './models/integration.models';
import { IntegrationsApiService } from './services/integrations-api.service';

const MATERIAL = [MatButtonModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule, MatTabsModule];

describe('Integrations', () => {
  it('keeps secrets apart from settings and only accepts reserved test hosts', () => {
    const fields = makeCatalogEntry().fields;
    expect(splitValues(fields, { baseUrl: ' https://edr.example ', apiKey: 'k', failureMode: 'NONE' }, false))
      .toEqual({ config: { baseUrl: 'https://edr.example', failureMode: 'NONE' }, secrets: { apiKey: 'k' } });
    expect(splitValues(fields, { apiKey: '' }, false).secrets).toEqual({});
    expect(splitValues(fields, { apiKey: '' }, true).secrets).toEqual({ apiKey: '' });

    const form = connectorForm(fields, { baseUrl: 'https://api.vendor.com' });
    expect(form.controls['baseUrl'].valid).toBeFalse();
    form.controls['baseUrl'].setValue('https://edr.lab.test');
    expect(form.controls['baseUrl'].valid).toBeTrue();
    expect(form.controls['apiKey'].value).toBe(''); // secrets never prefilled
    expect(connectorForm(fields, {}, true).controls['apiKey'].hasError('required')).toBeFalse();
    expect(curlExample('http://localhost:4200')).toContain('X-Ingest-Token: csi_…');
  });

  it('sends the version it last saw and never reads secrets back', () => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [IntegrationsApiService] });
    const api = TestBed.inject(IntegrationsApiService);
    const http = TestBed.inject(HttpTestingController);

    api.update(makeIntegration({ version: 7 }), { secrets: { apiKey: '' } }).subscribe();
    const req = http.expectOne(`${environment.apiBaseUrl}/integrations/int-1`);
    expect(req.request.method).toBe('PATCH');
    expect(req.request.body).toEqual({ secrets: { apiKey: '' }, version: 7 });
    api.rotateToken(makeIntegration()).subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/integrations/int-1/ingest-token`).request.body).toEqual({ version: 2 });
    http.verify();
  });

  describe('IntegrationCreateComponent', () => {
    it('builds the form from the catalog and sends settings and secrets separately', async () => {
      const api = jasmine.createSpyObj<IntegrationsApiService>('api', ['catalog', 'create']);
      api.catalog.and.returnValue(of([makeCatalogEntry()]));
      api.create.and.returnValue(of(makeIntegration()));
      await TestBed.configureTestingModule({
        declarations: [IntegrationCreateComponent, ConnectorFieldsComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: IntegrationsApiService, useValue: api }]
      }).compileComponents();
      const fixture = TestBed.createComponent(IntegrationCreateComponent);
      const navigate = spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
      fixture.detectChanges();
      (fixture.nativeElement.querySelector('.catalog-card') as HTMLButtonElement).click();
      fixture.detectChanges();

      expect(fixture.componentInstance.name.value).toBe('Endpoint detection and response');
      fixture.componentInstance.settings.patchValue({ apiKey: 'sk-1' });
      (fixture.nativeElement.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'));

      expect(api.create).toHaveBeenCalledWith('SIM_EDR', 'Endpoint detection and response',
        { baseUrl: 'https://edr.example', failureMode: 'NONE' }, { apiKey: 'sk-1' });
      expect(navigate).toHaveBeenCalledWith(['/integrations', 'int-1']);
    });
  });

  describe('IntegrationDetailComponent', () => {
    let fixture: ComponentFixture<IntegrationDetailComponent>;
    let api: jasmine.SpyObj<IntegrationsApiService>;

    async function setup(integration: IntegrationDetail): Promise<void> {
      api = jasmine.createSpyObj<IntegrationsApiService>('api', ['get', 'catalog', 'health', 'batches', 'rotateToken', 'checkHealth', 'setEnabled', 'update']);
      api.get.and.returnValue(of(integration));
      api.catalog.and.returnValue(of([makeCatalogEntry()]));
      api.health.and.returnValue(of([{ id: 'h', status: 'HEALTHY', latencyMs: 90, message: 'SIMULATED: ok', simulated: true,
        checkedByName: null, checkedAt: '2026-11-27T10:00:00Z' }]));
      api.batches.and.returnValue(of([{ id: 'b', channel: 'PUSH', received: 3, eventsStored: 1, alertsRaised: 1, rejected: 1,
        errors: [{ index: 1, message: "'x' is not a valid IP address" }], receivedAt: '2026-11-27T10:00:00Z' }]));
      api.rotateToken.and.returnValue(of({ token: 'csi_secret-token', hint: 'csi_secr' }));
      await TestBed.configureTestingModule({
        declarations: [IntegrationDetailComponent, ConnectorFieldsComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [
          { provide: IntegrationsApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: 'int-1' })) } }
        ],
        schemas: [NO_ERRORS_SCHEMA]
      }).compileComponents();
      fixture = TestBed.createComponent(IntegrationDetailComponent);
      fixture.detectChanges();
    }

    const el = () => fixture.nativeElement as HTMLElement;

    it('shows health and simulated status, and the ingest token only once', async () => {
      await setup(makeIntegration());
      expect(el().textContent).toContain('SIMULATED');
      expect(el().textContent).toContain('Test connection');
      expect(fixture.componentInstance.settings.controls['apiKey'].value).toBe('');

      fixture.componentInstance.rotate(makeIntegration());
      fixture.detectChanges();
      expect(fixture.componentInstance.token?.token).toBe('csi_secret-token');
    });

    it('is read-only without the manage permission and never shows secret values', async () => {
      await setup(makeIntegration({ capabilities: { manage: false } }));
      expect(el().textContent).not.toContain('Test connection');
      expect(el().textContent).not.toContain('Save settings');
      expect(el().textContent).toContain('•••• (stored)');
    });
  });
});
