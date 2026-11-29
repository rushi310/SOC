// CyberSOC browser end-to-end suite. Zero dependencies: Node 22 drives a headless Chrome over the DevTools protocol.
// Runs against a deployed stack with the SYNTHETIC demo data (SPRING_PROFILES_ACTIVE=prod,demo), e.g. the CI job or:
//   docker compose -f infrastructure/docker/docker-compose.prod.yml --env-file .env.prod up -d --wait
//   E2E_BASE_URL=http://localhost:8088 E2E_PASSWORD=<DEMO_USER_PASSWORD> CHROME_PATH=<chrome> node e2e/run.mjs
// Only real user interactions are used (production build: no Angular debugging API). Screenshots go to e2e/results/.
// Exit code 1 if any check fails.
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const BASE = (process.env.E2E_BASE_URL ?? 'http://localhost:8088').replace(/\/$/, '');
const PASSWORD = process.env.E2E_PASSWORD;
const CHROME = process.env.CHROME_PATH ?? (process.platform === 'win32'
  ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : 'google-chrome');
const OUT = new URL('./results/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const PORT = 9400 + Math.floor(Math.random() * 400);
if (!PASSWORD) {
  console.error('E2E_PASSWORD (the stack\'s DEMO_USER_PASSWORD) is required');
  process.exit(2);
}
mkdirSync(OUT, { recursive: true });
const profile = mkdtempSync(join(tmpdir(), 'cybersoc-e2e-'));
const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
  '--hide-scrollbars', `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, 'about:blank'], { stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- DevTools plumbing ----------------------------------------------------------------------------------------------
async function pageSocket() {
  for (let i = 0; i < 100; i++) {
    try {
      const page = (await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json()).find((t) => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* starting */ }
    await sleep(200);
  }
  throw new Error('Chrome did not start: set CHROME_PATH');
}
const ws = new WebSocket(await pageSocket());
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let seq = 0;
const pending = new Map();
const consoleErrors = [];
const cspViolations = [];
ws.addEventListener('message', (e) => {
  const msg = JSON.parse(e.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
    consoleErrors.push(msg.params.args.map((a) => a.value ?? a.description).join(' ').slice(0, 300));
  }
  if (msg.method === 'Log.entryAdded' && /Content Security Policy/i.test(msg.params.entry.text)) {
    cspViolations.push(msg.params.entry.text.slice(0, 300));
  }
});
const send = (method, params = {}) => new Promise((res) => { const n = ++seq; pending.set(n, res); ws.send(JSON.stringify({ id: n, method, params })); });
const js = async (expression) => {
  const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.result?.exceptionDetails) throw new Error('page error: ' + JSON.stringify(r.result.exceptionDetails).slice(0, 300));
  return r.result?.result?.value;
};
const go = async (path) => { await send('Page.navigate', { url: BASE + path }); await sleep(300); };
const shot = async (name) => {
  const { result } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(OUT, `${name}.png`), Buffer.from(result.data, 'base64'));
};
/** Polls until the page expression is truthy (default 10 s). */
const waitFor = async (expression, timeout = 10000) => {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (await js(`(() => { try { return !!(${expression}); } catch { return false; } })()`)) return true;
    await sleep(200);
  }
  return false;
};
const text = () => js('document.body.innerText');
const path = () => js('location.pathname');
const typeInto = (selector, value) => js(`(() => { const el = document.querySelector(${JSON.stringify(selector)});
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, ${JSON.stringify(value)});
  el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('blur')); return true; })()`);
const click = (selector, label) => js(`(() => {
  const el = [...document.querySelectorAll(${JSON.stringify(selector)})]
    .find((e) => ${label ? `e.textContent.trim().includes(${JSON.stringify(label)})` : 'true'});
  if (!el) return false; el.click(); return true; })()`);

let failures = 0;
const check = (label, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${ok || !detail ? '' : '  -> ' + detail}`);
  if (!ok) failures++;
};

// ---- API helpers (the same public entry point the browser uses) ----------------------------------------------------
async function apiLogin(email) {
  for (let i = 0; i < 8; i++) {
    const r = await fetch(`${BASE}/api/v1/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: PASSWORD }) });
    if (r.status !== 429) return r;
    await sleep(10000); // shared client IP: the sign-in rate limit applies to the whole suite
  }
  throw new Error('rate limited');
}
async function api(token, method, p, body) {
  const r = await fetch(`${BASE}/api/v1${p}`, { method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, body: r.headers.get('content-type')?.includes('json') ? await r.json() : null };
}

async function signIn(email) {
  for (let attempt = 0; attempt < 6; attempt++) {
    await go('/login');
    await waitFor("document.querySelector('input[formcontrolname=email]')");
    await typeInto('input[formcontrolname=email]', email);
    await typeInto('input[formcontrolname=password]', PASSWORD);
    await click('button[type=submit]');
    if (await waitFor("location.pathname !== '/login'", 8000)) return true;
    if (!/too many/i.test(await text())) return false;
    await sleep(15000);
  }
  return false;
}
async function signOut() {
  await click('.profile-button');
  await waitFor("document.querySelector('[role=menu]')", 3000);
  await click('.profile-menu-item', 'Sign out');
  await waitFor("location.pathname === '/login'", 8000);
}

// ---- suite ----------------------------------------------------------------------------------------------------------
await send('Page.enable');
await send('Runtime.enable');
await send('Log.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });

try {
  // 1. Edge hardening
  const index = await fetch(`${BASE}/`);
  const csp = index.headers.get('content-security-policy') ?? '';
  check('index.html has a CSP without unsafe-inline scripts', csp.includes("script-src 'self'") && !/script-src[^;]*unsafe-inline/.test(csp), csp);
  check('index.html is revalidated (no stale app after a deploy)', index.headers.get('cache-control') === 'no-cache');
  check('frame, sniffing and referrer protections', index.headers.get('x-frame-options') === 'DENY'
    && index.headers.get('x-content-type-options') === 'nosniff' && index.headers.get('referrer-policy') === 'no-referrer');
  check('actuator is not reachable through the web entry point', (await fetch(`${BASE}/actuator/prometheus`)).status === 404);
  check('API is behind authentication', (await fetch(`${BASE}/api/v1/alerts`)).status === 401);
  const forged = await fetch(`${BASE}/api/v1/auth/me`, { headers: { Authorization: 'Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.' } });
  check('an unsigned token is refused', forged.status === 401);

  // 2. Sign-in errors are generic (retries when an earlier run has used up the per-IP limit)
  let generic = false;
  for (let attempt = 0; attempt < 6 && !generic; attempt++) {
    await go('/login');
    await waitFor("document.querySelector('input[formcontrolname=email]')");
    await typeInto('input[formcontrolname=email]', 'tier1@cybersoc.example');
    await typeInto('input[formcontrolname=password]', 'wrong-password-123');
    await click('button[type=submit]');
    generic = await waitFor("/invalid email or password/i.test(document.body.innerText)", 8000);
    if (!generic) {
      if (!/too many/i.test(await text())) break;
      await sleep(15000);
    }
  }
  check('wrong password shows a generic error', generic, await text());

  // 3. Manager: dashboard, queue, lazy features with Material
  check('manager signs in', await signIn('manager@cybersoc.example'));
  check('dashboard renders live KPIs', await waitFor("/Command Center/.test(document.body.innerText) && document.querySelectorAll('.kpi-card, .cs-card').length > 2", 15000));
  check('top bar shows the organisation', await waitFor("/Enterprise SOC/.test(document.querySelector('.topbar .tenant-name')?.textContent ?? '')"));
  await shot('01-dashboard');
  await go('/alerts');
  check('alert queue lists synthetic alerts', await waitFor("document.querySelectorAll('tr.mat-row, tr[mat-row]').length > 0", 15000));
  check('Material select works in a lazy feature (shell carries no Material)', await (async () => {
    await click('mat-select');
    return waitFor("document.querySelectorAll('mat-option').length > 0", 5000);
  })());
  await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  await shot('02-alerts');
  for (const [route, marker] of [['/assets/inventory', 'AST-'], ['/exposure/exposures', 'EXP-'], ['/reports', 'Report'], ['/incidents', 'INC-']]) {
    await go(route);
    check(`${route} loads`, await waitFor(`document.body.innerText.includes(${JSON.stringify(marker)})`, 15000));
  }
  await signOut();
  check('sign out returns to the login page', (await path()) === '/login');

  // 4. Least privilege in the UI
  check('tier 1 analyst signs in', await signIn('tier1@cybersoc.example'));
  await go('/administration/users');
  check('administration is denied to a tier 1 analyst', await waitFor("/Access denied/.test(document.body.innerText)"));
  check('sidebar hides administration', !(await js("[...document.querySelectorAll('.nav-item')].some((a) => a.textContent.includes('Administration'))")));
  await shot('03-forbidden');

  // 5. Revocation is immediate: an administrator signs the analyst out everywhere; the open browser loses access.
  const ownerToken = (await (await apiLogin('owner@cybersoc.example')).json()).accessToken;
  const users = await api(ownerToken, 'GET', '/admin/users?q=tier1%40cybersoc.example');
  const tier1 = (users.body ?? []).find((u) => u.email === 'tier1@cybersoc.example');
  check('owner finds the analyst', !!tier1);
  check('owner signs the analyst out everywhere',
    (await api(ownerToken, 'POST', `/admin/users/${tier1?.id}/revoke-sessions`)).status === 200);
  await go('/alerts');
  check('the analyst\'s open session ends at once (back to sign-in)',
    await waitFor("location.pathname === '/login'", 15000), await path());

  // 6. Mobile layout
  await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  check('manager signs in on a phone', await signIn('manager@cybersoc.example'));
  await waitFor("document.querySelector('.menu-button')");
  check('no horizontal scrolling at 390 px', await js('document.documentElement.scrollWidth <= window.innerWidth + 1'));
  await click('.menu-button');
  check('navigation drawer opens', await waitFor("document.querySelector('app-sidebar.open')", 3000));
  await sleep(600); // let the slide-in transition finish before the screenshot
  await shot('04-mobile');

  check('no CSP violations', cspViolations.length === 0, cspViolations.join(' | '));
  const unexpected = consoleErrors.filter((e) => !/401|Unauthorized|status of 4\d\d/.test(e));
  check('no unexpected console errors', unexpected.length === 0, unexpected.slice(0, 3).join(' | '));
} catch (e) {
  check('suite completed', false, e.message);
} finally {
  ws.close();
  chrome.kill();
  await sleep(500);
  try { rmSync(profile, { recursive: true, force: true }); } catch { /* Chrome may still hold files */ }
}
console.log(failures === 0 ? '\nAll E2E checks passed.' : `\n${failures} E2E check(s) failed.`);
process.exit(failures === 0 ? 0 : 1);
