import { ComponentFixture, TestBed, fakeAsync, tick } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatPaginatorModule } from '@angular/material/paginator';
import { MatSelectModule } from '@angular/material/select';
import { MatSortModule } from '@angular/material/sort';
import { MatTableModule } from '@angular/material/table';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { BehaviorSubject, of, throwError } from 'rxjs';

import { AuthService } from '../../../../core/auth/auth.service';
import { SharedModule } from '../../../../shared/shared.module';
import { makeAlert } from '../../../../testing/alert-testing';
import { FakeAuthService, makeUser } from '../../../../testing/auth-testing';
import { DEFAULT_ALERT_QUERY } from '../../models/alert.models';
import { AlertsApiService } from '../../services/alerts-api.service';
import { AlertListComponent, parseAlertQuery, toQueryParams } from './alert-list.component';

describe('alert queue URL state', () => {
  it('parses valid values and ignores invalid ones', () => {
    const query = parseAlertQuery(convertToParamMap({
      q: 'dump', severity: 'CRITICAL,BOGUS', status: 'CLOSED', sort: 'password', dir: 'asc', page: '2', size: '999'
    }));

    expect(query.q).toBe('dump');
    expect(query.severity).toEqual(['CRITICAL']);
    expect(query.status).toEqual(['CLOSED']);
    expect(query.sort).toBe('detectedAt');
    expect(query.direction).toBe('asc');
    expect(query.page).toBe(2);
    expect(query.size).toBe(25);
  });

  it('defaults to the open queue and keeps default values out of the URL', () => {
    const query = parseAlertQuery(convertToParamMap({}));

    expect(query).toEqual(DEFAULT_ALERT_QUERY);
    expect(toQueryParams(query)).toEqual(jasmine.objectContaining({ q: null, sort: null, page: null, status: 'NEW,IN_PROGRESS,ESCALATED' }));
  });
});

describe('AlertListComponent', () => {
  let fixture: ComponentFixture<AlertListComponent>;
  let api: jasmine.SpyObj<AlertsApiService>;
  let params: BehaviorSubject<ReturnType<typeof convertToParamMap>>;
  let router: Router;
  let auth: FakeAuthService;

  const page = (alerts = [makeAlert(), makeAlert({ id: 'a-2', reference: 'ALT-000002', incidentId: 'i-1', incidentReference: 'INC-000001' })]) =>
    of({ content: alerts, page: 0, size: 25, totalElements: alerts.length, totalPages: 1 });

  async function setup(): Promise<void> {
    api = jasmine.createSpyObj<AlertsApiService>('AlertsApiService', ['search']);
    api.search.and.returnValue(page());
    params = new BehaviorSubject(convertToParamMap({}));
    auth = new FakeAuthService();
    auth.signIn(makeUser(['alerts.read', 'incidents.update']));
    await TestBed.configureTestingModule({
      declarations: [AlertListComponent],
      imports: [
        SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatTableModule, MatSortModule,
        MatPaginatorModule, MatCheckboxModule, MatFormFieldModule, MatInputModule, MatSelectModule, MatIconModule
      ],
      providers: [
        { provide: AlertsApiService, useValue: api },
        { provide: AuthService, useValue: auth },
        { provide: ActivatedRoute, useValue: { queryParamMap: params, get snapshot() { return { queryParamMap: params.value }; } } }
      ]
    }).compileComponents();
    router = TestBed.inject(Router);
    spyOn(router, 'navigate').and.resolveTo(true);
    fixture = TestBed.createComponent(AlertListComponent);
    fixture.detectChanges();
  }

  const text = () => (fixture.nativeElement as HTMLElement).textContent ?? '';

  it('requests the query from the URL and renders the rows', async () => {
    await setup();

    expect(api.search).toHaveBeenCalledWith(DEFAULT_ALERT_QUERY);
    expect(text()).toContain('ALT-000001');
    expect(text()).toContain('INC-000001');
  });

  it('re-queries when the URL changes', async () => {
    await setup();

    params.next(convertToParamMap({ severity: 'CRITICAL', page: '1' }));
    fixture.detectChanges();

    expect(api.search).toHaveBeenCalledWith(jasmine.objectContaining({ severity: ['CRITICAL'], page: 1 }));
  });

  it('shows the API error message with a retry', async () => {
    await setup();
    api.search.and.returnValue(throwError(() => ({ status: 503, code: 'X', message: 'API unavailable', fieldErrors: [] })));

    fixture.componentInstance.refresh();
    fixture.detectChanges();

    expect(text()).toContain('API unavailable');
  });

  it('puts debounced filter changes into the URL and resets to the first page', fakeAsync(async () => {
    await setup();

    fixture.componentInstance.filters.patchValue({ q: ' powershell ' });
    tick(300);

    expect(router.navigate).toHaveBeenCalledWith([], jasmine.objectContaining({
      queryParams: jasmine.objectContaining({ q: 'powershell', page: null })
    }));
  }));

  it('sorts on the server via the URL', async () => {
    await setup();

    fixture.componentInstance.onSort({ active: 'severity', direction: 'asc' });

    expect(router.navigate).toHaveBeenCalledWith([], jasmine.objectContaining({
      queryParams: jasmine.objectContaining({ sort: 'severity', dir: 'asc' })
    }));
  });

  it('hands selected alerts to the incident form', async () => {
    await setup();

    fixture.componentInstance.toggle(makeAlert({ id: 'a-1' }));
    fixture.componentInstance.toggle(makeAlert({ id: 'a-9' }));
    fixture.componentInstance.createIncident();

    expect(router.navigate).toHaveBeenCalledWith(['/incidents/new'], { queryParams: { alerts: 'a-1,a-9' } });
  });

  it('hides "Create incident" from users who cannot create incidents', async () => {
    await setup();
    auth.signIn(makeUser(['alerts.read']));
    fixture.detectChanges();

    expect(text()).not.toContain('Create incident');
  });
});
