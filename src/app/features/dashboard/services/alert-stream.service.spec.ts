import { TestBed } from '@angular/core/testing';

import { AlertStreamService } from './alert-stream.service';

describe('AlertStreamService', () => {
  let service: AlertStreamService;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(AlertStreamService);
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });
});
