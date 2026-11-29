// k6: playbook runs through the public entry point. SYNTHETIC data and SIMULATED connectors only (prod,demo stack).
// Each iteration starts a manual run of three connector actions and reads it back. Compares execution modes.
//   docker run --rm --network host -e K6_PASSWORD=<DEMO_USER_PASSWORD> -e BASE_URL=http://localhost:8088 \
//     -v "$PWD/performance/k6:/scripts:ro" grafana/k6:0.55.0 run /scripts/playbooks.js
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';

const BASE = __ENV.BASE_URL || 'http://localhost:8088';
const succeeded = new Counter('runs_succeeded');
const unfinished = new Counter('runs_unfinished');

export const options = {
  scenarios: { runs: { executor: 'constant-vus', vus: Number(__ENV.VUS || 10), duration: __ENV.DURATION || '40s' } },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{endpoint:start}': ['p(95)<1500'],
    'http_req_duration{endpoint:read}': ['p(95)<800'],
    checks: ['rate>0.99'],
  },
};

const json = (token) => ({ headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` } });

export function setup() {
  const login = http.post(`${BASE}/api/v1/auth/login`, JSON.stringify({ email: 'manager@cybersoc.example', password: __ENV.K6_PASSWORD }),
    { headers: { 'Content-Type': 'application/json' } });
  if (login.status !== 200) {
    throw new Error(`sign-in failed: ${login.status}`);
  }
  const token = login.json('accessToken');
  const name = `k6 ${Date.now()}`;
  const fw = http.post(`${BASE}/api/v1/integrations`, JSON.stringify({ connectorType: 'SIM_FIREWALL', name, config: {} }), json(token));
  const integrationId = fw.json('summary.id');
  const step = (n) => ({ key: `s${n}`, name: `Block ${n}`, type: 'ACTION', integrationId, action: 'block_ip',
    params: { ip: `203.0.113.${n}` }, maxAttempts: 1, backoffSeconds: 1, onFailure: 'STOP' });
  const pb = http.post(`${BASE}/api/v1/playbooks`, JSON.stringify({ name, triggerType: 'MANUAL', conditions: {}, maxRunsPerHour: 100,
    steps: [step(1), step(2), step(3)] }), json(token));
  const id = pb.json('summary.id');
  const active = http.post(`${BASE}/api/v1/playbooks/${id}/activate`, JSON.stringify({ version: pb.json('version') }), json(token));
  if (active.status !== 200) {
    throw new Error(`playbook not ready: ${fw.status} ${pb.status} ${active.status}`);
  }
  return { token, id };
}

export default function (data) {
  const start = http.post(`${BASE}/api/v1/playbooks/${data.id}/runs`, '{}', { ...json(data.token), tags: { endpoint: 'start' } });
  if (!check(start, { 'run created': (r) => r.status === 201 })) {
    return;
  }
  const run = http.get(`${BASE}/api/v1/playbook-runs/${start.json('summary.id')}`, { ...json(data.token), tags: { endpoint: 'read', name: 'run' } });
  check(run, { 'run read': (r) => r.status === 200 });
  (run.json('summary.status') === 'SUCCEEDED' ? succeeded : unfinished).add(1);
}
