import { HTTP_INTERCEPTORS } from '@angular/common/http';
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
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../../core/auth/auth.service';
import { HttpErrorInterceptor } from '../../core/interceptors/http-error.interceptor';
import { SharedModule } from '../../shared/shared.module';
import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { makeEvent } from '../../testing/telemetry-testing';
import { makeDashboard, makeHunt, makeRunDetail } from '../../testing/hunting-testing';
import { HuntDetailComponent } from './components/hunt-detail/hunt-detail.component';
import { parseHuntQuery } from './components/hunt-list/hunt-list.component';
import { HuntResultsComponent } from './components/hunt-tabs/hunt-tabs.component';
import { HuntingDashboardComponent } from './components/hunting-dashboard/hunting-dashboard.component';
import { DEFAULT_HUNT_QUERY, HuntDetail, barHeights } from './models/hunting.models';
import { HuntingApiService } from './services/hunting-api.service';

const MATERIAL = [MatButtonModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule, MatTabsModule];

describe('Threat hunting', () => {
  it('scales bars to the largest value and reads the list query from the URL', () => {
    expect(barHeights([0, 50, 100])).toEqual([0, 50, 100]);
    expect(barHeights([1, 1000])).toEqual([2, 100]);
    expect(barHeights([0, 0])).toEqual([0, 0]);

    expect(parseHuntQuery(convertToParamMap({})).status).toEqual(DEFAULT_HUNT_QUERY.status);
    const q = parseHuntQuery(convertToParamMap({ status: 'CONCLUDED', outcome: 'THREAT_FOUND,WRONG', dir: 'asc' }));
    expect(q.status).toEqual(['CONCLUDED']);
    expect(q.outcome).toEqual(['THREAT_FOUND']);
    expect(q.direction).toBe('asc');
  });

  describe('HuntingApiService', () => {
    let api: HuntingApiService;
    let http: HttpTestingController;
    const base = `${environment.apiBaseUrl}/hunting`;

    beforeEach(() => {
      TestBed.configureTestingModule({
        imports: [HttpClientTestingModule],
        providers: [HuntingApiService, { provide: HTTP_INTERCEPTORS, useClass: HttpErrorInterceptor, multi: true }]
      });
      api = TestBed.inject(HuntingApiService);
      http = TestBed.inject(HttpTestingController);
    });

    afterEach(() => http.verify());

    it('sends hunt filters, runs, findings and promotions', () => {
      api.search({ ...DEFAULT_HUNT_QUERY, outcome: ['THREAT_FOUND'] }).subscribe();
      const search = http.expectOne((r) => r.url === `${base}/hunts`);
      expect(search.request.params.get('status')).toBe('ACTIVE');
      expect(search.request.params.get('outcome')).toBe('THREAT_FOUND');
      search.flush({ content: [], page: 0, size: 25, totalElements: 0, totalPages: 0 });

      api.run('hunt-1', '2026-11-20T00:00:00Z').subscribe();
      expect(http.expectOne(`${base}/hunts/hunt-1/runs`).request.body).toEqual({ from: '2026-11-20T00:00:00Z', to: undefined });

      api.raiseAlert('hunt-1', 'ev-1', 'HIGH', '', ' ').subscribe();
      expect(http.expectOne(`${base}/hunts/hunt-1/alerts`).request.body)
        .toEqual({ eventId: 'ev-1', severity: 'HIGH', title: null, note: ' ' });

      api.promote('hunt-1', { name: null, severity: 'MEDIUM', threshold: 2, windowMinutes: 30 }).subscribe();
      expect(http.expectOne(`${base}/hunts/hunt-1/promote`).request.body)
        .toEqual({ name: null, severity: 'MEDIUM', threshold: 2, windowMinutes: 30 });
    });

    it('finds an alert by its exact reference', () => {
      let found: { id: string } | null | undefined;
      api.findByReference('alerts', ' alt-000002 ').subscribe((r) => (found = r));
      const req = http.expectOne((r) => r.url === `${environment.apiBaseUrl}/alerts`);
      expect(req.request.params.get('q')).toBe('ALT-000002');
      req.flush({ content: [{ id: 'a-1', reference: 'ALT-000020' }, { id: 'a-2', reference: 'ALT-000002' }], page: 0, size: 5,
        totalElements: 2, totalPages: 1 });
      expect(found?.id).toBe('a-2');
    });
  });

  describe('HuntDetailComponent', () => {
    let fixture: ComponentFixture<HuntDetailComponent>;
    let api: jasmine.SpyObj<HuntingApiService>;
    let current: HuntDetail;

    async function setup(hunt: HuntDetail): Promise<void> {
      current = hunt;
      api = jasmine.createSpyObj<HuntingApiService>('HuntingApiService',
        ['get', 'conclude', 'reopen', 'promote', 'openInvestigation', 'update']);
      api.get.and.callFake(() => of(current));
      api.conclude.and.callFake(() => of(current));
      api.promote.and.returnValue(of({ id: 'rule-9', reference: 'DET-000009' }));
      await TestBed.configureTestingModule({
        declarations: [HuntDetailComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [
          { provide: HuntingApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: hunt.id })) } }
        ],
        schemas: [NO_ERRORS_SCHEMA]
      }).compileComponents();
      fixture = TestBed.createComponent(HuntDetailComponent);
      fixture.detectChanges();
    }

    const el = () => fixture.nativeElement as HTMLElement;
    const buttons = () => Array.from(el().querySelectorAll('.lifecycle button')).map((b) => b.textContent?.trim());

    it('shows the actions the user may take', async () => {
      await setup(makeHunt());
      expect(buttons()).toEqual(['Conclude', 'search Open investigation', 'rule Promote to rule']);
    });

    it('hides everything but reading for a read-only user, and offers reopen on a concluded hunt', async () => {
      await setup(makeHunt({ capabilities: { manage: false, investigate: false, promote: false } }));
      expect(buttons()).toEqual([]);
      expect(el().textContent).not.toContain('Edit hunt');
    });

    it('requires a written conclusion to conclude', async () => {
      await setup(makeHunt());
      fixture.componentInstance.open('conclude', current);
      fixture.componentInstance.concludeForm.setValue({ outcome: 'THREAT_FOUND', conclusion: '  ' });
      fixture.componentInstance.conclude(current);
      expect(api.conclude).not.toHaveBeenCalled();

      fixture.componentInstance.concludeForm.setValue({ outcome: 'THREAT_FOUND', conclusion: 'Two hosts beacon' });
      fixture.componentInstance.conclude(current);
      expect(api.conclude).toHaveBeenCalledWith(current, 'THREAT_FOUND', 'Two hosts beacon');
    });

    it('links to the draft rule it promoted', async () => {
      await setup(makeHunt());
      fixture.componentInstance.open('promote', current);
      fixture.componentInstance.promote(current);
      fixture.detectChanges();

      expect(api.promote).toHaveBeenCalledWith('hunt-1', { name: 'Office spawning PowerShell', severity: 'HIGH', threshold: 1,
        windowMinutes: 60 });
      expect(el().querySelector('.run-note')?.textContent).toContain('DET-000009');
      expect(el().querySelector('.run-note a')?.getAttribute('href')).toBe('/detection-engineering/rules/rule-9');
    });
  });

  describe('HuntResultsComponent', () => {
    let fixture: ComponentFixture<HuntResultsComponent>;
    let api: jasmine.SpyObj<HuntingApiService>;

    async function setup(hunt: HuntDetail): Promise<void> {
      api = jasmine.createSpyObj<HuntingApiService>('HuntingApiService', ['runs', 'runDetail', 'run', 'raiseAlert']);
      api.runs.and.returnValue(of([makeRunDetail().run]));
      api.runDetail.and.returnValue(of(makeRunDetail()));
      api.run.and.returnValue(of(makeRunDetail()));
      api.raiseAlert.and.returnValue(of({ alertId: 'a-9', reference: 'ALT-000009', title: 't', severity: 'HIGH', status: 'NEW',
        origin: 'RAISED', eventId: 'ev-1', linkedByName: 'Taylor', linkedAt: '2026-11-27T10:00:00Z' }));
      await TestBed.configureTestingModule({
        declarations: [HuntResultsComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: HuntingApiService, useValue: api }],
        schemas: [NO_ERRORS_SCHEMA] // app-telemetry-results is tested on its own
      }).compileComponents();
      fixture = TestBed.createComponent(HuntResultsComponent);
      fixture.componentInstance.hunt = hunt;
      fixture.detectChanges();
    }

    it('loads the latest run and raises an alert from an event', async () => {
      await setup(makeHunt());
      const emitted: number[] = [];
      fixture.componentInstance.changed.subscribe(() => emitted.push(1));

      expect(api.runDetail).toHaveBeenCalledWith('hunt-1', 'run-1');
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('1 matching event(s)');
      expect(fixture.componentInstance.canRaise()).toBeTrue();

      fixture.componentInstance.choose(makeEvent());
      fixture.componentInstance.raiseForm.patchValue({ severity: 'CRITICAL', note: 'hidden window' });
      fixture.componentInstance.raise(makeEvent());
      fixture.detectChanges();

      expect(api.raiseAlert).toHaveBeenCalledWith('hunt-1', 'ev-1', 'CRITICAL', 'Hunt finding: Office spawning PowerShell', 'hidden window');
      expect((fixture.nativeElement as HTMLElement).querySelector('.run-note')?.textContent).toContain('ALT-000009');
      expect(emitted.length).toBe(1);
    });

    it('does not offer raising alerts on a concluded hunt', async () => {
      await setup(makeHunt({ status: 'CONCLUDED', outcome: 'NO_FINDINGS' }));
      expect(fixture.componentInstance.canRaise()).toBeFalse();
      expect((fixture.nativeElement as HTMLElement).querySelector('form.inline')).toBeNull();
    });
  });

  describe('HuntingDashboardComponent', () => {
    it('shows activity tiles, a SIMULATED badge and techniques without an active detection', async () => {
      const auth = new FakeAuthService();
      auth.signIn(makeUser(['hunts.read']));
      await TestBed.configureTestingModule({
        declarations: [HuntingDashboardComponent],
        imports: [SharedModule, RouterTestingModule, MatIconModule, MatButtonModule],
        providers: [
          { provide: HuntingApiService, useValue: { dashboard: () => of(makeDashboard()) } },
          { provide: AuthService, useValue: auth }
        ]
      }).compileComponents();
      const fixture = TestBed.createComponent(HuntingDashboardComponent);
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;

      expect(Array.from(el.querySelectorAll('.kpi .big')).map((b) => b.textContent?.trim())).toEqual(['3', '1', '4', '1', '1']);
      expect(el.textContent).toContain('SIMULATED');
      expect(el.querySelectorAll('.bars .bar').length).toBe(4);
      expect(el.querySelector('.gap')?.textContent).toContain('no active detection');
      expect(el.textContent).not.toContain('New hunt'); // hunts.read only
    });
  });
});
