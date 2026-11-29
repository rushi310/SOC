# cybersoc-angular

Angular 14 frontend of CyberSOC Enterprise. Run and test guide:
[Local development](../../documentation/guides/LOCAL_DEVELOPMENT.md). Architecture: [ARCHITECTURE.md §3](../../documentation/ARCHITECTURE.md#3-frontend-cybersoc-angular).

| Command | What |
|---|---|
| `npm start` | Dev server on http://localhost:4200, `/api` proxied to :8080 |
| `npx ng test --watch=false --browsers=ChromeHeadless` | Unit tests |
| `npx ng build` | Production build (bundle budget enforced) |
| `npm run e2e` | Browser end-to-end checks against a running Docker stack |
