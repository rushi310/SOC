import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { of } from 'rxjs';

import { SharedModule } from '../../../../shared/shared.module';
import { makeInvestigation, makeObservable } from '../../../../testing/investigation-testing';
import { Relationship } from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';
import { InvestigationObservablesComponent, layout } from './investigation-observables.component';

const host = makeObservable({ id: 'o-1', type: 'HOSTNAME', value: 'fin-ws-042' });
const ip = makeObservable({ id: 'o-2', type: 'IP_ADDRESS', value: '203.0.113.45' });
const known = makeObservable({ id: 'o-3', type: 'DOMAIN', value: 'cdn-update.example', indicatorId: 'ioc-1',
  indicatorReputation: 82, indicatorVerdict: 'MALICIOUS' });
const rel: Relationship = {
  id: 'r-1', sourceId: 'o-1', sourceType: 'HOSTNAME', sourceValue: 'fin-ws-042', relation: 'COMMUNICATED_WITH',
  targetId: 'o-2', targetType: 'IP_ADDRESS', targetValue: '203.0.113.45', note: null, createdByName: 'Sam',
  createdAt: '2026-11-27T10:00:00Z'
};

describe('relationship map layout', () => {
  it('places every observable and draws only edges whose ends exist', () => {
    const stray: Relationship = { ...rel, id: 'r-2', targetId: 'gone' };

    const { nodes, edges } = layout([host, ip], [rel, stray]);

    expect(nodes.length).toBe(2);
    expect(edges.map((e) => e.id)).toEqual(['r-1']);
    expect(edges[0].x1).toBe(nodes[0].x);
    expect(edges[0].y2).toBe(nodes[1].y);
    expect(nodes.every((n) => n.x >= 0 && n.x <= 360 && n.y >= 0 && n.y <= 360)).toBeTrue();
  });

  it('shortens long values for the label', () => {
    const long = makeObservable({ id: 'o-3', type: 'URL', value: 'https://very-long-domain-name.example/path' });

    expect(layout([long], []).nodes[0].label.length).toBe(22);
  });
});

describe('InvestigationObservablesComponent', () => {
  let fixture: ComponentFixture<InvestigationObservablesComponent>;
  let api: jasmine.SpyObj<InvestigationsApiService>;

  async function setup(manage: boolean, status: 'ACTIVE' | 'CONCLUDED' = 'ACTIVE'): Promise<void> {
    api = jasmine.createSpyObj<InvestigationsApiService>('InvestigationsApiService',
      ['observables', 'relationships', 'addObservable', 'addRelationship', 'removeObservable', 'promote']);
    api.observables.and.returnValue(of([host, ip, known]));
    api.relationships.and.returnValue(of([rel]));
    await TestBed.configureTestingModule({
      declarations: [InvestigationObservablesComponent],
      imports: [SharedModule, ReactiveFormsModule, NoopAnimationsModule, MatFormFieldModule, MatInputModule,
        MatSelectModule, MatIconModule],
      providers: [{ provide: InvestigationsApiService, useValue: api }]
    }).compileComponents();
    fixture = TestBed.createComponent(InvestigationObservablesComponent);
    fixture.componentInstance.investigation = makeInvestigation({ status, capabilities: { manage, promote: manage } });
    fixture.detectChanges();
  }

  const el = () => fixture.nativeElement as HTMLElement;

  it('lists observables and relationships and draws the map', async () => {
    await setup(true);

    expect(el().textContent).toContain('fin-ws-042');
    expect(el().textContent).toContain('Communicated with');
    expect(el().querySelectorAll('svg line').length).toBe(1);
    expect(el().querySelectorAll('svg g').length).toBe(3);
  });

  it('offers no forms or remove buttons to read-only users', async () => {
    await setup(false);
    expect(el().querySelector('form')).toBeNull();
    expect(el().querySelector('button[aria-label^="Remove"]')).toBeNull();
  });

  it('refuses a relationship from an observable to itself before calling the API', async () => {
    await setup(true);
    fixture.componentInstance.relationshipForm.setValue({ sourceId: 'o-1', relation: 'RELATED_TO', targetId: 'o-1', note: '' });

    fixture.componentInstance.addRelationship();
    fixture.detectChanges();

    expect(api.addRelationship).not.toHaveBeenCalled();
    expect(el().querySelector('.cs-error')?.textContent).toContain('two different observables');
  });

  it('adds an observable and tells the workspace to reload', async () => {
    await setup(true);
    api.addObservable.and.returnValue(of(makeObservable({ id: 'o-9' })));
    const changed = spyOn(fixture.componentInstance.changed, 'emit');
    fixture.componentInstance.observableForm.setValue({ type: 'DOMAIN', value: ' evil[.]example ', note: '' });

    fixture.componentInstance.addObservable();

    expect(api.addObservable).toHaveBeenCalledWith('v-1', { type: 'DOMAIN', value: 'evil[.]example', note: null });
    expect(changed).toHaveBeenCalled();
    expect(fixture.componentInstance.observableForm.getRawValue().type).toBe('DOMAIN');
  });

  it('marks known indicators and offers promotion only for unknown network and file observables', async () => {
    await setup(true);
    api.promote.and.returnValue(of({ indicatorId: 'ioc-9', value: '203.0.113.45', created: true }));
    const changed = spyOn(fixture.componentInstance.changed, 'emit');
    const promoteButtons = () => Array.from(el().querySelectorAll('button.promote')).map((b) => b.getAttribute('aria-label'));

    expect(el().textContent).toContain('IOC · Malicious 82');
    expect(promoteButtons()).toEqual(['Promote 203.0.113.45 to an indicator']); // not the host, not the known domain

    fixture.componentInstance.promote(ip);
    expect(api.promote).toHaveBeenCalledWith('v-1', 'o-2');
    expect(changed).toHaveBeenCalled();
  });
});
