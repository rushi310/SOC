import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { ComponentFixture, TestBed, fakeAsync, tick } from '@angular/core/testing';
import { FormControl, ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { makeEvent } from '../../testing/telemetry-testing';
import { SharedModule } from '../shared.module';
import { QueryEditorComponent } from './query-editor.component';
import { techniqueOptions } from './technique-picker.component';
import { TelemetryApiService } from './telemetry-api.service';
import { TelemetryResultsComponent } from './telemetry-results.component';
import { describeEvent, formatBytes, groupLabel } from './telemetry.models';

describe('Telemetry query UI', () => {
  describe('TelemetryApiService', () => {
    let api: TelemetryApiService;
    let http: HttpTestingController;

    beforeEach(() => {
      TestBed.configureTestingModule({ imports: [HttpClientTestingModule] });
      api = TestBed.inject(TelemetryApiService);
      http = TestBed.inject(HttpTestingController);
    });

    afterEach(() => http.verify());

    it('fetches the field reference once and posts queries with their options', () => {
      api.fields().subscribe();
      api.fields().subscribe();
      http.expectOne(`${environment.apiBaseUrl}/telemetry/fields`).flush([]);

      api.validate('* | count by host.name', false).subscribe();
      const validate = http.expectOne(`${environment.apiBaseUrl}/telemetry/validate`);
      expect(validate.request.body).toEqual({ query: '* | count by host.name', allowAggregation: false });
      validate.flush({ valid: false, errors: [], aggregated: false, groupBy: [], fields: [] });

      api.search('event.type = dns', '2026-11-20T00:00:00Z', undefined, 200).subscribe();
      const search = http.expectOne(`${environment.apiBaseUrl}/telemetry/search`);
      expect(search.request.body).toEqual({ query: 'event.type = dns', from: '2026-11-20T00:00:00Z', to: undefined, limit: 200 });
      search.flush({});
    });

    it('fetches the ATT&CK matrix again after a failure', () => {
      api.matrix().subscribe({ error: () => undefined });
      http.expectOne(`${environment.apiBaseUrl}/attack/matrix`).flush('down', { status: 503, statusText: 'Unavailable' });
      let tactics: unknown[] | undefined;
      api.matrix().subscribe((t) => (tactics = t));
      http.expectOne(`${environment.apiBaseUrl}/attack/matrix`).flush([]);
      expect(tactics).toEqual([]);
    });
  });

  describe('QueryEditorComponent', () => {
    let fixture: ComponentFixture<QueryEditorComponent>;
    let validate: jasmine.Spy;

    beforeEach(async () => {
      validate = jasmine.createSpy('validate');
      await TestBed.configureTestingModule({
        declarations: [QueryEditorComponent],
        imports: [SharedModule, ReactiveFormsModule, MatFormFieldModule, MatInputModule, MatIconModule, MatButtonModule,
          NoopAnimationsModule],
        providers: [{ provide: TelemetryApiService, useValue: { validate, fields: () => of([]) } }]
      }).compileComponents();
      fixture = TestBed.createComponent(QueryEditorComponent);
    });

    it('validates as you type and marks the problem with its position', fakeAsync(() => {
      validate.and.returnValue(of({ valid: false, errors: [{ message: "Unknown field 'host.nam'", position: 0, length: 8 }],
        aggregated: false, groupBy: [], fields: [] }));
      const control = new FormControl('host.nam = x', { nonNullable: true });
      fixture.componentInstance.control = control;
      fixture.componentInstance.allowAggregation = false;
      fixture.detectChanges();
      tick(400);
      fixture.detectChanges();

      expect(validate).toHaveBeenCalledWith('host.nam = x', false);
      const problem = (fixture.nativeElement as HTMLElement).querySelector('.query-problem');
      expect(problem?.textContent).toContain("Unknown field 'host.nam' (position 1)");
      expect(problem?.querySelector('mark')?.textContent).toBe('host.nam');
      expect(control.hasError('query')).toBeTrue();
    }));

    it('shows the fields of a valid query and does not call the server for an empty one', fakeAsync(() => {
      validate.and.returnValue(of({ valid: true, errors: [], aggregated: true, groupBy: ['host.name'], fields: ['event.type', 'host.name'] }));
      const control = new FormControl('', { nonNullable: true });
      fixture.componentInstance.control = control;
      fixture.detectChanges();
      tick(400);
      expect(validate).not.toHaveBeenCalled();

      control.setValue('event.type = dns | count by host.name');
      tick(400);
      fixture.detectChanges();
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('grouped by host.name');
      fixture.destroy();
    }));
  });

  describe('TelemetryResultsComponent', () => {
    let fixture: ComponentFixture<TelemetryResultsComponent>;

    beforeEach(async () => {
      await TestBed.configureTestingModule({ declarations: [TelemetryResultsComponent], imports: [SharedModule, MatIconModule, MatButtonModule] }).compileComponents();
      fixture = TestBed.createComponent(TelemetryResultsComponent);
    });

    it('lists events with a SIMULATED note, details on demand and an optional action', () => {
      const emitted: string[] = [];
      fixture.componentInstance.events = [makeEvent()];
      fixture.componentInstance.actionLabel = 'Raise alert';
      fixture.componentInstance.action.subscribe((e) => emitted.push(e.id));
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;

      expect(el.textContent).toContain('SIMULATED');
      expect(el.textContent).toContain('powershell.exe ← winword.exe');
      (el.querySelector('.event-line button') as HTMLButtonElement).click();
      fixture.detectChanges();
      expect(el.querySelector('.event-detail')?.textContent).toContain('powershell -enc AAAA');
      (el.querySelector('.event-action') as HTMLButtonElement).click();
      expect(emitted).toEqual(['ev-1']);
    });

    it('shows the groups of an aggregated query as a table', () => {
      fixture.componentInstance.aggregated = true;
      fixture.componentInstance.groupBy = ['source.ip'];
      fixture.componentInstance.groups = [{ keys: { 'source.ip': '203.0.113.77' }, count: 15, firstSeen: '2026-11-27T09:00:00Z',
        lastSeen: '2026-11-27T09:02:00Z' }];
      fixture.detectChanges();

      const cells = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('td')).map((td) => td.textContent?.trim());
      expect(cells.slice(0, 2)).toEqual(['203.0.113.77', '15']);
    });
  });

  it('formats events, sizes, groups and technique labels', () => {
    expect(formatBytes(786432000)).toBe('750.0 MB');
    expect(formatBytes(512)).toBe('512 B');
    expect(describeEvent(makeEvent({ processName: null, parentProcess: null, sourceIp: '10.20.1.42', destinationIp: '203.0.113.45',
      destinationPort: 443, bytesOut: 2048 }))).toBe('10.20.1.42 → 203.0.113.45:443 · 2.0 KB out');
    expect(groupLabel({ 'host.name': 'fin-ws-042', 'user.name': null })).toBe('host.name=fin-ws-042, user.name=—');
    expect(groupLabel({})).toBe('all events');
    expect(techniqueOptions([
      { id: 'TA0002', name: 'Execution', techniques: [{ id: 'T1059.001', name: 'PowerShell', parentId: 'T1059' },
        { id: 'T1059', name: 'Command and Scripting Interpreter', parentId: null }] },
      { id: 'TA0004', name: 'Privilege Escalation', techniques: [{ id: 'T1059', name: 'Command and Scripting Interpreter', parentId: null }] }
    ]).map((o) => o.label)).toEqual(['T1059 · Command and Scripting Interpreter',
      'T1059.001 · Command and Scripting Interpreter: PowerShell']);
  });
});
