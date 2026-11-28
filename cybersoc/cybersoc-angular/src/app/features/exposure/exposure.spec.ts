import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../../core/auth/auth.service';
import { FakeAuthService } from '../../testing/auth-testing';
import { SharedModule } from '../../shared/shared.module';
import { makeExposure } from '../../testing/asset-testing';
import { ExposureDetailComponent } from './components/exposure-detail.component';
import { toExposureParams } from './components/exposure-list.component';
import { VulnerabilityListComponent } from './components/vulnerability-list.component';
import { DEFAULT_EXPOSURE_QUERY, maxAcceptanceDate, parseExposureQuery } from './models/exposure.models';
import { ExposureApiService } from './services/exposure-api.service';

const MATERIAL = [MatButtonModule, MatCheckboxModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule];

describe('Exposure', () => {
  it('defaults the queue to open work and keeps the default out of the URL', () => {
    const parsed = parseExposureQuery(() => null);
    expect(parsed.status).toEqual(['OPEN', 'IN_REMEDIATION']);
    expect(toExposureParams(parsed)['status']).toBeNull();
    const params: Record<string, string> = { status: 'RISK_ACCEPTED,BOGUS', overdue: 'true', assignee: 'me', kind: 'X' };
    const custom = parseExposureQuery((k) => params[k] ?? null);
    expect(custom.status).toEqual(['RISK_ACCEPTED']);
    expect(custom.overdue).toBeTrue();
    expect(custom.assignee).toBe('me');
    expect(custom.kind).toBe('');
    expect(toExposureParams(custom)).toEqual(jasmine.objectContaining({ status: 'RISK_ACCEPTED', overdue: 'true', assignee: 'me' }));
  });

  it('limits risk acceptance to 90 days for critical exposures and a year otherwise', () => {
    const now = new Date('2026-01-01T12:00:00Z');
    expect(maxAcceptanceDate('CRITICAL', now)).toBe('2026-04-01');
    expect(maxAcceptanceDate('HIGH', now)).toBe('2027-01-01');
  });

  it('sends the version with every workflow change', () => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [ExposureApiService] });
    const api = TestBed.inject(ExposureApiService);
    const http = TestBed.inject(HttpTestingController);
    api.acceptRisk(makeExposure(), ' Compensating control ', '2026-12-31').subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/exposures/ex-1/accept-risk`).request.body)
      .toEqual({ version: 2, reason: 'Compensating control', until: '2026-12-31T23:59:00Z' });
    api.close(makeExposure(), 'false-positive', 'Scanner misread').subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/exposures/ex-1/false-positive`).request.body)
      .toEqual({ version: 2, note: 'Scanner misread' });
    api.search({ ...DEFAULT_EXPOSURE_QUERY, overdue: true, sort: 'dueAt' }).subscribe();
    const search = http.expectOne((r) => r.url === `${environment.apiBaseUrl}/exposures`);
    expect(search.request.params.get('overdue')).toBe('true');
    expect(search.request.params.get('sort')).toBe('dueAt,asc');
    expect(search.request.params.get('status')).toBe('OPEN,IN_REMEDIATION');
    http.verify();
  });

  describe('ExposureDetailComponent', () => {
    async function setup(detail = makeExposure()) {
      const api = jasmine.createSpyObj<ExposureApiService>('api',
        ['get', 'history', 'assignees', 'startRemediation', 'close', 'acceptRisk', 'assign', 'comment']);
      api.get.and.returnValue(of(detail));
      api.history.and.returnValue(of([{ id: 'h-1', type: 'STATUS_CHANGED', actorName: 'Sam', fromValue: 'OPEN',
        toValue: 'IN_REMEDIATION', note: null, createdAt: '2026-11-27T10:00:00Z' }]));
      api.assignees.and.returnValue(of([]));
      api.acceptRisk.and.returnValue(of(detail));
      api.close.and.returnValue(of(detail));
      await TestBed.configureTestingModule({
        declarations: [ExposureDetailComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: ExposureApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: 'ex-1' })) } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(ExposureDetailComponent);
      fixture.detectChanges();
      const buttons = () => Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('.lifecycle button'))
        .map((b) => b.textContent?.trim());
      return { fixture, api, buttons };
    }

    it('offers exactly the actions the API allows', async () => {
      const { buttons } = await setup();
      expect(buttons()).toEqual(['Start remediation', 'Mark remediated', 'Accept risk', 'False positive']);
      const closed = await setupClosed();
      expect(closed).toEqual(['Reopen']);
    });

    async function setupClosed(): Promise<(string | undefined)[]> {
      TestBed.resetTestingModule();
      const { buttons } = await setup(makeExposure({ allowedActions: ['REOPEN', 'COMMENT'] }));
      return buttons();
    }

    it('needs a date and a justification to accept a risk', async () => {
      const { fixture, api } = await setup();
      const c = fixture.componentInstance;
      c.open('accept');
      c.noteForm.patchValue({ note: 'Compensating control' });
      c.submit(makeExposure());
      expect(api.acceptRisk).not.toHaveBeenCalled();
      expect(c.runner.error?.message).toContain('date');
      c.noteForm.patchValue({ until: '2026-12-15' });
      c.submit(makeExposure());
      expect(api.acceptRisk).toHaveBeenCalledWith(jasmine.anything(), 'Compensating control', '2026-12-15');
      expect(c.panel).toBeNull();
    });

    it('marks remediated with the note', async () => {
      const { fixture, api } = await setup();
      fixture.componentInstance.open('remediate');
      fixture.componentInstance.noteForm.patchValue({ note: 'Patched' });
      fixture.componentInstance.submit(makeExposure());
      expect(api.close).toHaveBeenCalledWith(jasmine.anything(), 'remediate', 'Patched');
    });
  });

  it('builds catalogue requests with the CVSS number and upper-case identifiers', async () => {
    const api = jasmine.createSpyObj<ExposureApiService>('api', ['vulnerabilities', 'createVulnerability']);
    api.vulnerabilities.and.returnValue(of([]));
    await TestBed.configureTestingModule({
      declarations: [VulnerabilityListComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
      providers: [{ provide: ExposureApiService, useValue: api }, { provide: AuthService, useValue: new FakeAuthService() }]
    }).compileComponents();
    const c = TestBed.createComponent(VulnerabilityListComponent).componentInstance;
    c.form.patchValue({ externalId: 'syn-2026-0100', title: ' RCE ', cvssScore: 9.1, affectedTypes: ['SERVER'] });
    expect(c.request()).toEqual(jasmine.objectContaining({ externalId: 'SYN-2026-0100', title: 'RCE', cvssScore: 9.1, severity: null,
      affectedTypes: ['SERVER'] }));
    c.form.patchValue({ externalId: 'BAD' });
    c.save();
    expect(api.createVulnerability).not.toHaveBeenCalled();
  });
});
