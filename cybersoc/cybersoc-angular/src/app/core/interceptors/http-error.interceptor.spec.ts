import { HTTP_INTERCEPTORS, HttpClient } from '@angular/common/http';
import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { ApiError } from '../models/api.model';
import { HttpErrorInterceptor } from './http-error.interceptor';

describe('HttpErrorInterceptor', () => {
  let http: HttpClient;
  let httpMock: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [HttpClientTestingModule],
      providers: [{ provide: HTTP_INTERCEPTORS, useClass: HttpErrorInterceptor, multi: true }]
    });
    http = TestBed.inject(HttpClient);
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => httpMock.verify());

  function requestAndCaptureError(): ApiError[] {
    const captured: ApiError[] = [];
    http.get('/api/v1/alerts').subscribe({ error: (e: ApiError) => captured.push(e) });
    return captured;
  }

  it('maps a Problem Details body to ApiError, keeping code, traceId and field errors', () => {
    const errors = requestAndCaptureError();

    httpMock.expectOne('/api/v1/alerts').flush(
      {
        title: 'Validation failed',
        status: 400,
        detail: 'One or more fields are invalid.',
        code: 'VALIDATION_FAILED',
        traceId: 'abc123',
        errors: [{ field: 'severity', message: 'must not be null' }]
      },
      { status: 400, statusText: 'Bad Request' }
    );

    expect(errors[0]).toEqual({
      status: 400,
      code: 'VALIDATION_FAILED',
      message: 'One or more fields are invalid.',
      fieldErrors: [{ field: 'severity', message: 'must not be null' }],
      traceId: 'abc123'
    });
  });

  it('reports a network failure (status 0) as NETWORK_ERROR', () => {
    const errors = requestAndCaptureError();

    httpMock.expectOne('/api/v1/alerts').error(new ProgressEvent('error'), { status: 0 });

    expect(errors[0].status).toBe(0);
    expect(errors[0].code).toBe('NETWORK_ERROR');
  });

  it('falls back to a status-based message when the body is not Problem Details', () => {
    const errors = requestAndCaptureError();

    httpMock.expectOne('/api/v1/alerts').flush(null, { status: 403, statusText: 'Forbidden' });

    expect(errors[0].code).toBe('HTTP_403');
    expect(errors[0].message).toBe('You do not have permission to perform this action.');
  });

  it('never shows a raw 500 body to the user', () => {
    const errors = requestAndCaptureError();

    httpMock.expectOne('/api/v1/alerts').flush('java.lang.NullPointerException at ...', {
      status: 500,
      statusText: 'Server Error'
    });

    expect(errors[0].message).toBe('The server encountered an error. Please try again later.');
  });
});
