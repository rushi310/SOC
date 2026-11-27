import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { ComponentFixture, TestBed, fakeAsync, tick } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { SharedModule } from '../../shared/shared.module';
import { makePlaybook, makeRun, makeRunStep } from '../../testing/playbook-testing';
import { PlaybookDetailComponent } from './components/playbook-detail/playbook-detail.component';
import { PlaybookEditorComponent, actionRef, toSteps } from './components/playbook-editor/playbook-editor.component';
import { RunDetailComponent } from './components/runs/runs.component';
import { RunDetail, inputNames, parseInputs } from './models/playbook.models';
import { PlaybooksApiService } from './services/playbooks-api.service';

const MATERIAL = [MatButtonModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule];

describe('Playbooks', () => {
  it('finds the inputs a playbook needs and parses input lines', () => {
    expect(inputNames(makePlaybook().steps.map((s) => s.step))).toEqual(['user', 'host']);
    expect(parseInputs('user = corp\\x\n\nhost=fin-ws-042\nbad line')).toEqual({ user: 'corp\\x', host: 'fin-ws-042' });
    expect(actionRef('int-1', 'block_ip')).toBe('int-1|block_ip');
    expect(actionRef(null, 'x')).toBe('');
  });

  it('posts approval decisions with an optional note', () => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [PlaybooksApiService] });
    const api = TestBed.inject(PlaybooksApiService);
    const http = TestBed.inject(HttpTestingController);
    api.decide('run-1', 'rs-1', false, '').subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/playbook-runs/run-1/steps/rs-1/reject`).request.body).toEqual({ note: null });
    api.runs({ status: ['WAITING_APPROVAL'] }).subscribe();
    expect(http.expectOne((r) => r.url === `${environment.apiBaseUrl}/playbook-runs`).request.params.get('status')).toBe('WAITING_APPROVAL');
    http.verify();
  });

  describe('PlaybookEditorComponent', () => {
    it('builds action parameters from the chosen connector action and saves the steps', async () => {
      const api = jasmine.createSpyObj<PlaybooksApiService>('api', ['actions', 'create', 'get']);
      api.actions.and.returnValue(of([{ integrationId: 'int-1', integrationName: 'Endpoint', connectorType: 'SIM_EDR',
        status: 'HEALTHY', action: { key: 'isolate_host', label: 'Isolate host', description: '',
          params: [{ key: 'host', label: 'Host name', type: 'HOST', required: true }] } }]));
      api.create.and.returnValue(of(makePlaybook()));
      await TestBed.configureTestingModule({
        declarations: [PlaybookEditorComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: PlaybooksApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { snapshot: { paramMap: convertToParamMap({}) } } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(PlaybookEditorComponent);
      spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
      fixture.detectChanges();
      const editor = fixture.componentInstance;

      const step = editor.steps.at(0);
      step.patchValue({ name: 'Isolate', actionRef: 'int-1|isolate_host' });
      expect(Object.keys(step.controls.params.controls)).toEqual(['host']);
      step.controls.params.setValue({ host: '{{input.host}}' });
      editor.addStep('APPROVAL');
      editor.move(1, -1);
      editor.form.patchValue({ name: 'Contain host' });
      editor.save();

      const request = api.create.calls.mostRecent().args[0];
      expect(request.steps.map((s) => s.type)).toEqual(['APPROVAL', 'ACTION']);
      expect(request.steps[1]).toEqual(jasmine.objectContaining({ integrationId: 'int-1', action: 'isolate_host',
        params: { host: '{{input.host}}' }, maxAttempts: 3, backoffSeconds: 30 }));
      expect(toSteps([editor.steps.at(0)])[0].params).toBeNull(); // approvals carry no parameters
    });
  });

  describe('PlaybookDetailComponent', () => {
    it('asks for the inputs the steps use and starts a run with them', async () => {
      const api = jasmine.createSpyObj<PlaybooksApiService>('api', ['get', 'runs', 'start', 'findAlert', 'setActive']);
      api.get.and.returnValue(of(makePlaybook()));
      api.runs.and.returnValue(of([]));
      api.start.and.returnValue(of(makeRun()));
      await TestBed.configureTestingModule({
        declarations: [PlaybookDetailComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: PlaybooksApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: 'pb-1' })) } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(PlaybookDetailComponent);
      const navigate = spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
      fixture.detectChanges();

      expect(fixture.componentInstance.inputKeys).toEqual(['user', 'host']);
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('input.user');
      fixture.componentInstance.inputs.setValue({ user: 'corp\\j.alvarez', host: '' });
      fixture.componentInstance.start(makePlaybook());

      expect(api.start).toHaveBeenCalledWith('pb-1', null, { user: 'corp\\j.alvarez', host: '' });
      expect(navigate).toHaveBeenCalledWith(['/playbooks/runs', 'run-1']);
    });
  });

  describe('RunDetailComponent', () => {
    let fixture: ComponentFixture<RunDetailComponent>;
    let api: jasmine.SpyObj<PlaybooksApiService>;

    async function setup(run: RunDetail): Promise<void> {
      api = jasmine.createSpyObj<PlaybooksApiService>('api', ['run', 'decide', 'cancel', 'retry']);
      api.run.and.returnValue(of(run));
      api.decide.and.returnValue(of(run));
      await TestBed.configureTestingModule({
        declarations: [RunDetailComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: PlaybooksApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: run.summary.id })) } }]
      }).compileComponents();
      fixture = TestBed.createComponent(RunDetailComponent);
      fixture.detectChanges();
    }

    const el = () => fixture.nativeElement as HTMLElement;
    const buttons = () => Array.from(el().querySelectorAll('button')).map((b) => b.textContent?.trim());

    it('lets an approver decide a waiting step with a note', async () => {
      await setup(makeRun());
      expect(buttons()).toContain('Approve');
      fixture.componentInstance.note.setValue('ok');
      fixture.componentInstance.decide(makeRun(), makeRunStep(), true);
      expect(api.decide).toHaveBeenCalledWith('run-1', 'rs-1', true, 'ok');
    });

    it('explains the four-eyes rule to someone who may not approve', async () => {
      await setup(makeRun({ capabilities: { run: true, approve: false } }));
      expect(buttons()).not.toContain('Approve');
      expect(el().textContent).toContain('not the person who started the run');
    });

    it('shows the attempt history and offers a retry for a failed run', async () => {
      await setup(makeRun({
        summary: { ...makeRun().summary, status: 'FAILED', finishedAt: '2026-11-27T10:05:00Z', error: 'Step 1 (Isolate) failed' },
        steps: [makeRunStep({ type: 'ACTION', name: 'Isolate', status: 'FAILED', attempts: 2, maxAttempts: 2,
          error: 'SIMULATED: outage', history: [
            { attemptNo: 1, success: false, retryable: true, message: 'SIMULATED: timeout', simulated: true,
              startedAt: '2026-11-27T10:00:00Z', finishedAt: '2026-11-27T10:00:01Z' },
            { attemptNo: 2, success: false, retryable: true, message: 'SIMULATED: outage', simulated: true,
              startedAt: '2026-11-27T10:00:30Z', finishedAt: '2026-11-27T10:00:31Z' }] })]
      }));
      expect(el().querySelectorAll('.attempts li').length).toBe(2);
      expect(buttons()).toContain('replay Retry from the failed step');
      expect(buttons()).not.toContain('Cancel run');
    });

    it('refreshes itself while the run is moving and stops when destroyed', fakeAsync(async () => {
      await setup(makeRun({ summary: { ...makeRun().summary, status: 'RETRY_WAIT' } }));
      expect(api.run).toHaveBeenCalledTimes(1);
      tick(RunDetailComponent.POLL_MS);
      expect(api.run).toHaveBeenCalledTimes(2);
      fixture.destroy();
      tick(RunDetailComponent.POLL_MS * 2);
      expect(api.run).toHaveBeenCalledTimes(2);
    }));
  });
});
