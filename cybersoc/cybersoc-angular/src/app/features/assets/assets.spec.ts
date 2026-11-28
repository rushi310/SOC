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
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../../core/auth/auth.service';
import { RelatedAssetsComponent, RelatedAssetsModule } from '../../shared/assets/related-assets.component';
import { SharedModule } from '../../shared/shared.module';
import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { makeAsset } from '../../testing/asset-testing';
import { AssetDetailComponent } from './components/asset-detail.component';
import { AssetFormComponent } from './components/asset-form.component';
import { toAssetParams } from './components/asset-list.component';
import { DiscoveryRunComponent } from './components/discovery.component';
import { DEFAULT_ASSET_QUERY, parseAssetQuery, parseTags, riskBand, targetRoute } from './models/asset.models';
import { AssetsApiService } from './services/assets-api.service';

const MATERIAL = [MatButtonModule, MatCheckboxModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule];

describe('Assets', () => {
  it('round-trips the inventory query through the URL and ignores unknown values', () => {
    const query = parseAssetQuery((k) => ({ q: 'fin', type: 'SERVER,TOASTER', criticality: 'HIGH', status: 'ALL',
      internetFacing: 'true', sort: 'hostname', page: '2' } as Record<string, string>)[k] ?? null);
    expect(query).toEqual({ ...DEFAULT_ASSET_QUERY, q: 'fin', type: ['SERVER'], criticality: ['HIGH'], status: 'ALL',
      internetFacing: 'true', sort: 'hostname', page: 2 });
    expect(toAssetParams(DEFAULT_ASSET_QUERY)).toEqual({ q: null, type: null, criticality: null, environment: null, status: null,
      internetFacing: null, sort: null, page: null });
    expect(parseAssetQuery(() => null).sort).toBe('riskScore');
  });

  it('normalises tags, bands risk and routes linked records', () => {
    expect(parseTags(' PCI, web  web,dmz ')).toEqual(['pci', 'web', 'dmz']);
    expect([riskBand(0), riskBand(10), riskBand(45), riskBand(65), riskBand(90)]).toEqual(['none', 'low', 'medium', 'high', 'critical']);
    expect(targetRoute('INCIDENT', 'i-1')).toEqual(['/incidents', 'i-1']);
  });

  it('sends search filters, sort direction and link requests to the API', () => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [AssetsApiService] });
    const api = TestBed.inject(AssetsApiService);
    const http = TestBed.inject(HttpTestingController);
    api.search({ ...DEFAULT_ASSET_QUERY, q: ' 10.20 ', type: ['SERVER', 'CLOUD'], internetFacing: 'true' }).subscribe();
    const search = http.expectOne((r) => r.url === `${environment.apiBaseUrl}/assets`);
    expect(search.request.params.get('q')).toBe('10.20');
    expect(search.request.params.get('type')).toBe('SERVER,CLOUD');
    expect(search.request.params.get('sort')).toBe('riskScore,desc');
    expect(search.request.params.get('internetFacing')).toBe('true');
    expect(search.request.params.has('criticality')).toBeFalse();
    api.link('a-1', 'ALERT', ' ALT-000001 ', '  ').subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/assets/a-1/links`).request.body)
      .toEqual({ type: 'ALERT', reference: 'ALT-000001', note: null });
    api.review('r-1', ['x'], 'IGNORE', null).subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/asset-discovery/runs/r-1/review`).request.body)
      .toEqual({ resultIds: ['x'], decision: 'IGNORE', criticality: null });
    http.verify();
  });

  describe('AssetFormComponent', () => {
    async function setup(id: string | null) {
      const api = jasmine.createSpyObj<AssetsApiService>('api', ['get', 'create', 'update', 'owners']);
      api.owners.and.returnValue(of([{ id: 'u-1', displayName: 'Priya' }]));
      api.get.and.returnValue(of(makeAsset()));
      api.create.and.returnValue(of(makeAsset()));
      api.update.and.returnValue(of(makeAsset()));
      await TestBed.configureTestingModule({
        declarations: [AssetFormComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: AssetsApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { snapshot: { paramMap: convertToParamMap(id ? { id } : {}) } } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(AssetFormComponent);
      const navigate = spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
      fixture.detectChanges();
      return { fixture, api, navigate };
    }

    it('creates an asset with trimmed values, parsed tags and no empty owner', async () => {
      const { fixture, api, navigate } = await setup(null);
      fixture.componentInstance.form.patchValue({ hostname: ' web-02 ', ipAddress: '', tags: 'PCI, dmz', ownerTeam: '  ' });
      fixture.componentInstance.save();
      expect(api.create).toHaveBeenCalledWith(jasmine.objectContaining({ hostname: 'web-02', ipAddress: null, tags: ['pci', 'dmz'],
        ownerId: null, ownerTeam: null }));
      expect(navigate).toHaveBeenCalledWith(['/assets/inventory', 'as-1']);
    });

    it('loads the asset for editing and saves with its version', async () => {
      const { fixture, api } = await setup('as-1');
      expect(fixture.componentInstance.form.getRawValue().hostname).toBe('fin-ws-042');
      expect(fixture.componentInstance.form.getRawValue().tags).toBe('finance, workstation');
      fixture.componentInstance.form.patchValue({ criticality: 'CRITICAL' });
      fixture.componentInstance.save();
      expect(api.update.calls.mostRecent().args[0].version).toBe(3);
      expect(api.update.calls.mostRecent().args[1].criticality).toBe('CRITICAL');
    });

    it('does not submit without a host name', async () => {
      const { fixture, api } = await setup(null);
      fixture.componentInstance.form.patchValue({ hostname: '' });
      fixture.componentInstance.save();
      expect(api.create).not.toHaveBeenCalled();
    });
  });

  describe('AssetDetailComponent', () => {
    async function setup(permissions: string[]) {
      const api = jasmine.createSpyObj<AssetsApiService>('api', ['get', 'relations', 'history', 'risk', 'link', 'unlink', 'setRetired']);
      api.get.and.returnValue(of(makeAsset()));
      api.relations.and.returnValue(of({ links: [{ id: 'l-1', type: 'ALERT', targetId: 'al-1', reference: 'ALT-000001', title: 'Beacon',
        state: 'NEW', severity: 'HIGH', origin: 'AUTOMATIC', note: null, linkedByName: null, linkedAt: '2026-11-27T10:00:00Z' }],
      suggestions: [{ type: 'INVESTIGATION', targetId: 'inv-1', reference: 'INV-000001', title: 'Beaconing', state: 'ACTIVE',
        severity: 'HIGH', reason: 'Host name observed', at: '2026-11-27T10:00:00Z' }] }));
      api.history.and.returnValue(of([]));
      api.risk.and.returnValue(of({ score: 71, factors: [{ label: 'Highest open exposure', effect: '+66' }], openAlerts: 1, liveExposures: [] }));
      api.link.and.returnValue(of({ links: [], suggestions: [] }));
      const auth = new FakeAuthService();
      auth.signIn(makeUser(permissions));
      await TestBed.configureTestingModule({
        declarations: [AssetDetailComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: AssetsApiService, useValue: api }, { provide: AuthService, useValue: auth },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: 'as-1' })) } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(AssetDetailComponent);
      fixture.detectChanges();
      return { fixture, api, text: () => (fixture.nativeElement as HTMLElement).textContent ?? '' };
    }

    it('shows links, suggestions and the risk factors to users who can read exposures', async () => {
      const { text, api, fixture } = await setup(['assets.read', 'exposures.read']);
      expect(text()).toContain('ALT-000001');
      expect(text()).toContain('linked automatically');
      expect(text()).toContain('Host name observed');
      expect(text()).toContain('Highest open exposure');
      fixture.componentInstance.linkSuggestion(makeAsset(), { type: 'INVESTIGATION', targetId: 'inv-1', reference: 'INV-000001',
        title: '', state: '', severity: '', reason: 'Host name observed', at: '' });
      expect(api.link).toHaveBeenCalledWith('as-1', 'INVESTIGATION', 'INV-000001', 'Host name observed');
    });

    it('never asks for the risk without exposures.read', async () => {
      const { text, api } = await setup(['assets.read']);
      expect(api.risk).not.toHaveBeenCalled();
      expect(text()).not.toContain('Highest open exposure');
    });
  });

  describe('DiscoveryRunComponent', () => {
    it('accepts the selected new hosts with the chosen criticality', async () => {
      const run = { summary: { id: 'r-1', reference: 'DSC-000001', source: 'SIM_NETWORK_SCAN' as const, scope: '10.20.1.0/24',
        simulated: true, startedByName: 'Sam', startedAt: '2026-11-27T10:00:00Z', found: 2, newCount: 1, matched: 1, pending: 1 },
      results: [{ id: 'x-1', hostname: 'printer-01', ipAddress: '10.20.1.200', assetType: 'ENDPOINT' as const, operatingSystem: null,
        outcome: 'NEW' as const, reviewStatus: 'PENDING' as const, assetId: null, assetReference: null }], canReview: true };
      const api = jasmine.createSpyObj<AssetsApiService>('api', ['run', 'review']);
      api.run.and.returnValue(of(run));
      api.review.and.returnValue(of(run));
      await TestBed.configureTestingModule({
        declarations: [DiscoveryRunComponent],
        imports: [SharedModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: AssetsApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: 'r-1' })) } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(DiscoveryRunComponent);
      fixture.detectChanges();
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('New: to review');
      fixture.componentInstance.toggle('x-1');
      fixture.componentInstance.criticality = 'HIGH';
      fixture.componentInstance.review(run, 'ACCEPT');
      expect(api.review).toHaveBeenCalledWith('r-1', ['x-1'], 'ACCEPT', 'HIGH');
      expect(fixture.componentInstance.selected.size).toBe(0);
    });
  });

  describe('RelatedAssetsComponent', () => {
    async function setup(permissions: string[]) {
      const auth = new FakeAuthService();
      auth.signIn(makeUser(permissions));
      await TestBed.configureTestingModule({
        imports: [RelatedAssetsModule, HttpClientTestingModule, RouterTestingModule],
        providers: [{ provide: AuthService, useValue: auth }]
      }).compileComponents();
      const fixture = TestBed.createComponent(RelatedAssetsComponent);
      return { fixture, http: TestBed.inject(HttpTestingController) };
    }

    it('lists the assets related to an incident with how they relate', async () => {
      const { fixture, http } = await setup(['assets.read']);
      fixture.componentInstance.incidentId = 'inc-1';
      fixture.componentInstance.ngOnChanges();
      fixture.detectChanges();
      http.expectOne(`${environment.apiBaseUrl}/assets/related?incidentId=inc-1`).flush([{ relation: 'VIA_ALERT', linkId: null,
        asset: { id: 'as-1', reference: 'AST-000001', hostname: 'fin-ws-042', criticality: 'HIGH', ipAddress: '10.20.1.42',
          internetFacing: false, riskScore: 71, ownerName: null, ownerTeam: null } }]);
      fixture.detectChanges();
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('fin-ws-042');
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('Through a linked alert');
      http.verify();
    });

    it('stays hidden and silent without assets.read', async () => {
      const { fixture, http } = await setup(['alerts.read']);
      fixture.componentInstance.alertId = 'al-1';
      fixture.componentInstance.ngOnChanges();
      fixture.detectChanges();
      http.verify();
      expect((fixture.nativeElement as HTMLElement).textContent?.trim()).toBe('');
    });
  });
});
