import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { AuthService } from '../auth/auth.service';
import { AssigneeDirectoryService } from './assignee-directory.service';

describe('AssigneeDirectoryService', () => {
  let service: AssigneeDirectoryService;
  let http: HttpTestingController;
  let auth: FakeAuthService;

  beforeEach(() => {
    auth = new FakeAuthService();
    TestBed.configureTestingModule({
      imports: [HttpClientTestingModule],
      providers: [{ provide: AuthService, useValue: auth }]
    });
    service = TestBed.inject(AssigneeDirectoryService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('loads each capability once per signed-in user', () => {
    auth.signIn(makeUser());
    const received: number[] = [];
    service.assignees('ALERTS').subscribe((list) => received.push(list.length));
    service.assignees('ALERTS').subscribe((list) => received.push(list.length));

    // expectOne fails if a second request was sent
    http.expectOne('/api/v1/users/assignees?capability=ALERTS').flush([{ id: 'u-2', displayName: 'Sam' }]);
    expect(received).toEqual([1, 1]);
  });

  it('never reuses the list after a different user signs in', () => {
    auth.signIn(makeUser());
    service.assignees('ALERTS').subscribe();
    http.expectOne('/api/v1/users/assignees?capability=ALERTS').flush([{ id: 'u-2', displayName: 'Tenant A' }]);

    auth.signIn({ ...makeUser(), id: 'other-user', tenantId: 't-2' });
    let names: string[] = [];
    service.assignees('ALERTS').subscribe((list) => (names = list.map((a) => a.displayName)));
    http.expectOne('/api/v1/users/assignees?capability=ALERTS').flush([{ id: 'u-9', displayName: 'Tenant B' }]);

    expect(names).toEqual(['Tenant B']);
  });
});
