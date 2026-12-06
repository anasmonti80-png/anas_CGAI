// Real-site sweep: a fresh CyberGuard instance (empty, as a new installation) and the same instance after loading data.
// For each role (admin, analyst, viewer) and each language, open every page the role can see in headless Chromium and
// record page errors, console errors, HTTP 5xx responses and error banners; then call every read API as each role and
// require no 5xx. Synthetic local data only.
import { createRequire } from 'node:module'; const { chromium } = createRequire(import.meta.url)('playwright');
import { createApp } from '../server.js';
import { totpCode } from '../lib/auth.js';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { randomBytes } from 'node:crypto';
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-role-sweep-'));
const setupToken = randomBytes(32).toString('hex'), pw = () => randomBytes(20).toString('hex');
const app = createApp({ dataDir, setupToken }); const addr = await app.listen(0), base = `http://127.0.0.1:${addr.port}`;
const src = fs.readFileSync(new URL('../server.js', import.meta.url), 'utf8');
const getRoutes = [...new Set([...src.matchAll(/p==='(\/api\/[A-Za-z0-9/_-]+)'(?:&&method==='GET')?/g)].map(m => m[1]))].filter(r => !/auth|logout|setup|stream/.test(r));
const findings = [], stats = { pages: 0, api_calls: 0 }, perPage = {};
// The server allows 600 requests a minute per address; stay below it by counting the requests actually sent.
const sent = []; const pace = async (n = 0) => { const now = Date.now(); while (sent.length && sent[0] < now - 60000) sent.shift(); if (sent.length + n > 450) { await new Promise(r => setTimeout(r, sent[0] + 60500 - now)); return pace(n); } };
let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || undefined, headless: true, args: ['--no-sandbox'] });
  const creds = { admin: pw(), analyst: pw(), viewer: pw() }, seeds = {};
  const login = async (role) => {
    const ctx = await browser.newContext({ viewport: { width: 1450, height: 900 } });
    const post = async (p, data, csrf) => { const r = await ctx.request.post(base + p, { data, headers: { Origin: base, ...(csrf ? { 'X-CSRF-Token': csrf } : {}) } }); if (!r.ok()) throw new Error(`${p} ${r.status()} ${await r.text()}`); return r.json(); };
    const l = await post('/api/auth/login', { username: role, password: creds[role], ...(seeds[role] ? { mfa_code: totpCode(seeds[role], Date.now()) } : {}) });
    if (!seeds[role]) { const e = await post('/api/auth/mfa/enroll', {}, l.csrf); await post('/api/auth/mfa/confirm', { code: totpCode(e.seed, Date.now()) }, l.csrf); seeds[role] = e.seed; }
    return { ctx, post, csrf: l.csrf };
  };
  { const r = await fetch(base + '/api/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json', origin: base }, body: JSON.stringify({ setup_token: setupToken, username: 'admin', password: creds.admin }) }); if (!r.ok) throw new Error('setup ' + r.status); }
  const admin = await login('admin');
  for (const role of ['analyst', 'viewer']) await admin.post('/api/users', { username: role, password: creds[role], role }, admin.csrf);
  await admin.ctx.close();
  const sweep = async (phase) => {
    for (const role of ['admin', 'analyst', 'viewer']) {
      await pace(10); const { ctx } = await login(role);
      for (const r of getRoutes) { await pace(1); sent.push(Date.now()); const res = await ctx.request.get(base + r); stats.api_calls++; if (res.status() >= 500) findings.push({ phase, role, kind: 'api-5xx', route: r, status: res.status(), body: (await res.text()).slice(0, 200) }); }
      console.error(`[sweep] ${phase} ${role} api done ${new Date().toISOString()}`); const page = await ctx.newPage();
      page.on('pageerror', e => findings.push({ phase, role, kind: 'pageerror', view: page.__view, message: e.message.slice(0, 300) }));
      page.on('console', m => { if (m.type() === 'error' && !/status of 403|status of 404/.test(m.text())) findings.push({ phase, role, kind: 'console-error', view: page.__view, message: m.text().slice(0, 300) }); });
      page.on('request', r => { sent.push(Date.now()); if (r.url().includes('/api/')) perPage[page.__view] = (perPage[page.__view] || 0) + 1; });
      page.on('response', r => { if (r.status() >= 500) findings.push({ phase, role, kind: 'http-5xx', view: page.__view, url: r.url().replace(base, ''), status: r.status() }); });
      await page.goto(base); await page.locator('.sidebar nav').waitFor();
      for (const lang of ['ar', 'en']) {
        const ids = await page.locator('.sidebar nav [data-action="nav"]').evaluateAll(b => b.map(x => x.dataset.id));
        for (const id of ids) {
          page.__view = `${lang}:${id}`; await pace(40);
          await page.locator(`.sidebar nav [data-action="nav"][data-id="${id}"]`).click();
          await page.waitForLoadState('networkidle'); await page.locator('#main').waitFor();
          stats.pages++;
          const text = await page.locator('#main').innerText();
          if (/undefined|\[object Object\]|NaN\b/.test(text)) findings.push({ phase, role, kind: 'bad-text', view: page.__view, sample: (text.match(/.{0,60}(undefined|\[object Object\]|NaN\b).{0,60}/) || [''])[0] });
          const banner = await page.locator('.error, [role="alert"].error, .banner.error').allInnerTexts().catch(() => []);
          for (const b of banner) if (b.trim()) findings.push({ phase, role, kind: 'error-banner', view: page.__view, message: b.slice(0, 200) });
        }
        if (lang === 'ar') await page.locator('.sidebar [data-action="language"]').click();
      }
      await ctx.close();
    }
  };
  await sweep('empty-installation');
  // Load data the way an operator would: the smoke fixtures ingest through the real HTTP API.
  const actor = app.store.get('SELECT id FROM users WHERE username=?', 'admin').id;
  const source = app.domain.createSource(actor, { name: 'Role sweep synthetic lab', stale_seconds: 3600 });
  app.domain.ingest(actor, source.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 6 }, (_, i) => ({ event_id: `sweep-${i}`, kind: 'auth.failed', observed_at: new Date(Date.now() - 60000 + i * 1000).toISOString(), asset: { external_id: 'sweep-srv', hostname: 'SWEEP-SRV', os_family: 'linux', device_type: 'server', addresses: ['192.0.2.50'] }, details: { account: 'root', source_ip: '198.51.100.50', protocol: 'ssh' } })) });
  const alert = app.store.get("SELECT id FROM alerts LIMIT 1"); if (alert) app.domain.createCase(actor, { title: 'Role sweep case', alert_ids: [alert.id] });
  await sweep('with-data');
} finally { await browser?.close(); await app.close?.(); }
const out = { at: new Date().toISOString(), level: 'Actual local Chromium role sweep', routes: getRoutes.length, ...stats, max_api_requests_per_page: Object.entries(perPage).sort((a, b) => b[1] - a[1]).slice(0, 8), findings_count: findings.length, findings };
console.log(JSON.stringify(out, null, 1));
process.exit(findings.length ? 1 : 0);
