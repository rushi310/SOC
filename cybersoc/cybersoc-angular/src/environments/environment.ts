// Development configuration. `ng build --configuration production` swaps this file
// for environment.prod.ts (see fileReplacements in angular.json).
export const environment = {
  production: false,
  // Relative URL: in development `ng serve` proxies /api to the Spring Boot API
  // (see proxy.conf.json); in production Nginx does the same. No host is hard-coded.
  apiBaseUrl: '/api/v1',
  // Lists the synthetic demo accounts on the login page. Never true in production.
  showDemoAccounts: true
};
