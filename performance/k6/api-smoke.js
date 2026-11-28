// k6 performance smoke test of the busiest read paths, through the public entry point (Nginx -> API).
// SYNTHETIC data only (prod,demo stack). Thresholds fail the run, so CI catches regressions.
//   docker run --rm --network host -e K6_PASSWORD=<DEMO_USER_PASSWORD> -e BASE_URL=http://localhost:8088 \
//     -v "$PWD/performance/k6:/scripts:ro" grafana/k6:0.55.0 run /scripts/api-smoke.js
// Profile: ramp to 20 virtual users for ~1 minute. Each VU reuses one access token (sign-in is rate limited by design
// and is not what this measures). Raise VUS / DURATION for a real load test on dedicated infrastructure.
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE = __ENV.BASE_URL || 'http://localhost:8088';
const VUS = Number(__ENV.VUS || 20);
const DURATION = __ENV.DURATION || '40s';

export const options = {
  scenarios: {
    analysts: {
      executor: 'ramping-vus',
      startVUs: 1,
      stages: [{ duration: '10s', target: VUS }, { duration: DURATION, target: VUS }, { duration: '5s', target: 0 }],
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{endpoint:alerts}': ['p(95)<800'],
    'http_req_duration{endpoint:alerts_search}': ['p(95)<800'],
    'http_req_duration{endpoint:dashboard}': ['p(95)<800'],
    'http_req_duration{endpoint:assets}': ['p(95)<800'],
    'http_req_duration{endpoint:exposures}': ['p(95)<800'],
    'http_req_duration{endpoint:incidents}': ['p(95)<800'],
    checks: ['rate>0.99'],
  },
};

/** One sign-in for the whole run (rate limit: 10 per minute per client IP). */
export function setup() {
  const r = http.post(`${BASE}/api/v1/auth/login`, JSON.stringify({ email: 'manager@cybersoc.example', password: __ENV.K6_PASSWORD }),
    { headers: { 'Content-Type': 'application/json' } });
  if (r.status !== 200) {
    throw new Error(`sign-in failed: ${r.status}`);
  }
  return { token: r.json('accessToken') };
}

export default function (data) {
  const params = (endpoint) => ({ headers: { Authorization: `Bearer ${data.token}` }, tags: { endpoint } });
  const responses = http.batch([
    ['GET', `${BASE}/api/v1/alerts?page=0&size=25`, null, params('alerts')],
    ['GET', `${BASE}/api/v1/alerts?page=0&size=25&q=beacon`, null, params('alerts_search')],
    ['GET', `${BASE}/api/v1/dashboard/summary`, null, params('dashboard')],
    ['GET', `${BASE}/api/v1/assets?page=0&size=25`, null, params('assets')],
    ['GET', `${BASE}/api/v1/exposures?page=0&size=25`, null, params('exposures')],
    ['GET', `${BASE}/api/v1/incidents?page=0&size=25`, null, params('incidents')],
  ]);
  for (const r of responses) {
    check(r, { 'status 200': (x) => x.status === 200 });
  }
  sleep(1);
}
