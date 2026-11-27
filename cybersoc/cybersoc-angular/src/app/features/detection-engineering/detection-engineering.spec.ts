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
import { HttpErrorInterceptor } from '../../core/interceptors/http-error.interceptor';
import { SharedModule } from '../../shared/shared.module';
import { makeRule, makeTestRun } from '../../testing/detection-testing';
import { CoverageComponent } from './components/coverage/coverage.component';
import { RuleDetailComponent } from './components/rule-detail/rule-detail.component';
import { parseRuleQuery } from './components/rule-list/rule-list.component';
import { RuleTestsComponent } from './components/rule-tests/rule-tests.component';
import { Coverage, DEFAULT_RULE_QUERY, RuleDetail, actionLabel, coverageLevel, parseEventLines } from './models/detection.models';
import { DetectionApiService } from './services/detection-api.service';

const MATERIAL = [MatButtonModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule, MatTabsModule];

describe('Detection engineering', () => {
  it('parses test-case lines into an event', () => {
    expect(parseEventLines('event.type = process\n# comment\n\nprocess.command_line = "powershell -enc AA="')).toEqual({
      event: { 'event.type': 'process', 'process.command_line': 'powershell -enc AA=' }
    });
    expect(parseEventLines('event.type process')).toEqual({ error: 'Line 1: write "field = value".' });
    expect(parseEventLines('host.name =')).toEqual({ error: 'Line 1: host.name has no value.' });
    expect(parseEventLines('  ')).toEqual({ error: 'Add at least one "field = value" line.' });
  });

  it('labels actions and coverage levels', () => {
    expect(actionLabel('DEPLOY', { latestVersion: 3 })).toBe('Deploy version 3');
    expect(coverageLevel({ id: 'T1', name: '', parentId: null, activeRules: 1, otherRules: 0, rules: [] })).toBe('covered');
    expect(coverageLevel({ id: 'T1', name: '', parentId: null, activeRules: 0, otherRules: 2, rules: [] })).toBe('planned');
    expect(coverageLevel({ id: 'T1', name: '', parentId: null, activeRules: 0, otherRules: 0, rules: [] })).toBe('none');
  });

  it('reads the rule list query from the URL, ignoring invalid values', () => {
    const q = parseRuleQuery(convertToParamMap({ status: 'ACTIVE,BOGUS', technique: 't1059.001', sort: 'nope', page: '2' }));
    expect(q.status).toEqual(['ACTIVE']);
    expect(q.technique).toBe('T1059.001');
    expect(q.sort).toBe(DEFAULT_RULE_QUERY.sort);
    expect(q.page).toBe(2);
    expect(parseRuleQuery(convertToParamMap({ technique: 'DROP TABLE' })).technique).toBe('');
  });

  describe('DetectionApiService', () => {
    let api: DetectionApiService;
    let http: HttpTestingController;
    const base = `${environment.apiBaseUrl}/detections`;

    beforeEach(() => {
      TestBed.configureTestingModule({
        imports: [HttpClientTestingModule],
        providers: [DetectionApiService, { provide: HTTP_INTERCEPTORS, useClass: HttpErrorInterceptor, multi: true }]
      });
      api = TestBed.inject(DetectionApiService);
      http = TestBed.inject(HttpTestingController);
    });

    afterEach(() => http.verify());

    it('sends filters and lifecycle actions with the version it last saw', () => {
      api.search({ ...DEFAULT_RULE_QUERY, status: ['ACTIVE', 'DRAFT'], technique: 't1110', q: ' spray ' }).subscribe();
      const search = http.expectOne((r) => r.url === `${base}/rules`);
      expect(search.request.params.get('status')).toBe('ACTIVE,DRAFT');
      expect(search.request.params.get('technique')).toBe('T1110');
      expect(search.request.params.get('q')).toBe('spray');
      expect(search.request.params.get('severity')).toBeNull();
      search.flush({ content: [], page: 0, size: 25, totalElements: 0, totalPages: 0 });

      api.lifecycle(makeRule({ version: 7 }), 'DEPLOY', '').subscribe();
      const deploy = http.expectOne(`${base}/rules/rule-1/deploy`);
      expect(deploy.request.body).toEqual({ version: 7, note: null });
      deploy.flush(makeRule());

      api.runTest('rule-1', 2, 30).subscribe();
      expect(http.expectOne(`${base}/rules/rule-1/tests`).request.body).toEqual({ versionNo: 2, backtestDays: 30 });
    });
  });

  describe('RuleDetailComponent', () => {
    let fixture: ComponentFixture<RuleDetailComponent>;
    let api: jasmine.SpyObj<DetectionApiService>;
    let current: RuleDetail;

    async function setup(rule: RuleDetail): Promise<void> {
      current = rule;
      api = jasmine.createSpyObj<DetectionApiService>('DetectionApiService', ['get', 'lifecycle', 'newVersion', 'update']);
      api.get.and.callFake(() => of(current));
      api.lifecycle.and.callFake(() => of(current));
      await TestBed.configureTestingModule({
        declarations: [RuleDetailComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [
          { provide: DetectionApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: rule.id })) } }
        ],
        schemas: [NO_ERRORS_SCHEMA] // tab components and the shared editors are tested on their own
      }).compileComponents();
      fixture = TestBed.createComponent(RuleDetailComponent);
      fixture.detectChanges();
    }

    const el = () => fixture.nativeElement as HTMLElement;
    const buttons = () => Array.from(el().querySelectorAll('.lifecycle button')).map((b) => b.textContent?.trim());

    it('offers exactly the actions the API allows and explains why it cannot deploy yet', async () => {
      await setup(makeRule());

      expect(buttons()).toEqual(['Deprecate']);
      expect(el().querySelector('.gate-note')?.textContent).toContain('Version 1 has not been tested yet.');
      expect(el().textContent).toContain('DET-000001');
    });

    it('deploys after a confirmation with an optional note', async () => {
      await setup(makeRule({ status: 'ACTIVE', latestVersion: 2, deployedVersion: 1, pendingChanges: true,
        deployBlockedReason: null, allowedActions: ['DEPLOY', 'DISABLE', 'DEPRECATE'] }));
      expect(buttons()).toEqual(['Deploy version 2', 'Disable', 'Deprecate']);
      expect(el().textContent).toContain('v2 not deployed');

      (el().querySelector('.lifecycle button') as HTMLButtonElement).click();
      fixture.detectChanges();
      expect(el().querySelector('.confirm')?.textContent).toContain('stops running version 1');
      (el().querySelector('.confirm button[type=submit]') as HTMLButtonElement).click();

      expect(api.lifecycle).toHaveBeenCalledWith(jasmine.objectContaining({ id: 'rule-1' }), 'DEPLOY', '');
    });

    it('saves an edited definition as a new version through the form', async () => {
      await setup(makeRule());
      api.newVersion.and.returnValue(of(current));
      (Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Edit as version 2')) as HTMLButtonElement).click();
      fixture.detectChanges();
      fixture.componentInstance.definition.patchValue({ threshold: 5 });
      fixture.componentInstance.changeNote.setValue('less noise');

      const form = el().querySelector('form.cs-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));

      expect(api.newVersion).toHaveBeenCalledWith(jasmine.objectContaining({ id: 'rule-1' }),
        jasmine.objectContaining({ threshold: 5, groupBy: ['source.ip'] }), 'less noise');
    });

    it('is read-only for someone who may not manage rules', async () => {
      await setup(makeRule({ status: 'DEPRECATED', allowedActions: [], deployBlockedReason: 'Deprecated rules cannot be deployed.',
        capabilities: { manage: false, deploy: false } }));

      expect(el().querySelector('.lifecycle')).toBeNull();
      expect(el().querySelector('.gate-note')).toBeNull();
      expect(el().textContent).not.toContain('Edit as version');
      expect(el().textContent).not.toContain('Save details');
    });
  });

  describe('RuleTestsComponent', () => {
    let fixture: ComponentFixture<RuleTestsComponent>;
    let api: jasmine.SpyObj<DetectionApiService>;

    beforeEach(async () => {
      api = jasmine.createSpyObj<DetectionApiService>('DetectionApiService', ['testCases', 'testRuns', 'addTestCase', 'runTest', 'removeTestCase']);
      api.testCases.and.returnValue(of([{ id: 'c-1', name: 'Failure counts', event: { 'event.type': 'authentication' },
        expectMatch: true, createdByName: 'Chris', createdAt: '2026-11-27T10:00:00Z' }]));
      api.testRuns.and.returnValue(of([makeTestRun()]));
      api.addTestCase.and.returnValue(of({ id: 'c-2', name: 'x', event: {}, expectMatch: false, createdByName: null, createdAt: '' }));
      api.runTest.and.returnValue(of(makeTestRun()));
      await TestBed.configureTestingModule({
        declarations: [RuleTestsComponent],
        imports: [SharedModule, ReactiveFormsModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: DetectionApiService, useValue: api }]
      }).compileComponents();
      fixture = TestBed.createComponent(RuleTestsComponent);
      fixture.componentInstance.rule = makeRule({ latestVersion: 2, testCaseCount: 1 });
      fixture.detectChanges();
    });

    const el = () => fixture.nativeElement as HTMLElement;

    it('shows the last run with its backtest and the test cases', () => {
      expect(el().querySelector('.test-result-card')?.textContent).toContain('Passed');
      expect(el().textContent).toContain('would have raised 2 alert(s)');
      expect(el().textContent).toContain('source.ip=203.0.113.77');
      expect(el().textContent).toContain('event.type = authentication');
    });

    it('runs the latest version by default and adds a case from field lines', () => {
      fixture.componentInstance.run();
      expect(api.runTest).toHaveBeenCalledWith('rule-1', 2, 7);

      fixture.componentInstance.caseForm.setValue({ name: 'Spray', event: 'event.type = authentication\nauth.outcome = failure',
        expectMatch: true });
      fixture.componentInstance.addCase();
      expect(api.addTestCase).toHaveBeenCalledWith('rule-1', 'Spray',
        { 'event.type': 'authentication', 'auth.outcome': 'failure' }, true);

      fixture.componentInstance.caseForm.setValue({ name: 'Bad', event: 'no equals sign', expectMatch: false });
      fixture.componentInstance.addCase();
      fixture.detectChanges();
      expect(el().textContent).toContain('Line 1: write "field = value".');
      expect(api.addTestCase).toHaveBeenCalledTimes(1);
    });
  });

  describe('CoverageComponent', () => {
    it('renders the matrix with a level per technique', async () => {
      const coverage: Coverage = {
        tactics: [{ id: 'TA0006', name: 'Credential Access', techniques: 2, covered: 1, items: [
          { id: 'T1110', name: 'Brute Force', parentId: null, activeRules: 1, otherRules: 0,
            rules: [{ id: 'r', reference: 'DET-000002', name: 'Spray', status: 'ACTIVE' }] },
          { id: 'T1110.003', name: 'Password Spraying', parentId: 'T1110', activeRules: 1, otherRules: 0, rules: [] },
          { id: 'T1003', name: 'OS Credential Dumping', parentId: null, activeRules: 0, otherRules: 1, rules: [] }
        ] }],
        summary: { techniques: 2, covered: 1, coveredPercent: 50, planned: 1, activeRules: 1, rules: 2 }
      };
      await TestBed.configureTestingModule({
        declarations: [CoverageComponent],
        imports: [SharedModule, RouterTestingModule, MatIconModule, MatButtonModule],
        providers: [{ provide: DetectionApiService, useValue: { coverage: () => of(coverage) } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(CoverageComponent);
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;

      expect(el.textContent).toContain('50%');
      const cells = Array.from(el.querySelectorAll('.technique-cell'));
      expect(cells.map((c) => c.getAttribute('data-level'))).toEqual(['covered', 'covered', 'planned']);
      expect(cells[1].classList).toContain('sub');
      expect(cells[0].getAttribute('href')).toContain('technique=T1110');
    });
  });
});
