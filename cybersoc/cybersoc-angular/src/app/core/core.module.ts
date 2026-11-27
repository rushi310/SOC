import { HTTP_INTERCEPTORS, HttpClientModule, HttpClientXsrfModule } from '@angular/common/http';
import { APP_INITIALIZER, NgModule, Optional, SkipSelf } from '@angular/core';
import { lastValueFrom } from 'rxjs';

import { AuthService } from './auth/auth.service';
import { AuthInterceptor } from './interceptors/auth.interceptor';
import { HttpErrorInterceptor } from './interceptors/http-error.interceptor';

/** Restores a session from the HttpOnly refresh cookie before the router's first navigation. */
export function restoreSessionFactory(auth: AuthService): () => Promise<void> {
  return () => lastValueFrom(auth.restoreSession());
}

/**
 * Application-wide singletons: HTTP client, interceptors, session bootstrap.
 * Import ONLY in AppModule. Feature modules must not import it.
 */
@NgModule({
  imports: [
    HttpClientModule,
    // Same names as Spring Security's CookieCsrfTokenRepository defaults.
    HttpClientXsrfModule.withOptions({ cookieName: 'XSRF-TOKEN', headerName: 'X-XSRF-TOKEN' })
  ],
  providers: [
    // Order matters: interceptors run top-to-bottom on requests, bottom-to-top on responses.
    // AuthInterceptor (inner) sees raw 401s first; HttpErrorInterceptor (outer) normalises what remains.
    { provide: HTTP_INTERCEPTORS, useClass: HttpErrorInterceptor, multi: true },
    { provide: HTTP_INTERCEPTORS, useClass: AuthInterceptor, multi: true },
    { provide: APP_INITIALIZER, useFactory: restoreSessionFactory, deps: [AuthService], multi: true }
  ]
})
export class CoreModule {
  constructor(@Optional() @SkipSelf() parentModule: CoreModule | null) {
    if (parentModule) {
      throw new Error('CoreModule is already loaded. Import it in AppModule only.');
    }
  }
}
