import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessConsoleExposure, sourceEvidence, SOURCE_CHECKS } from '../lib/console-exposure.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const base = () => ({ listen: { host: '127.0.0.1', port: 4310 }, access: { mode: 'loopback', public_hosts: [], ztna: null, vpn: null, device_certificates: false }, tls: false, sso: { enabled: true, issuer: 'https://login.example.invalid' }, admins: [{ mfa_enabled: true }, { mfa_enabled: true }], session: { absolute_hours: 8, idle_minutes: 30 }, audit: { valid: true, checked: 12 }, source: sourceEvidence(ROOT) });
const status = (r, id) => r.controls.find(c => c.id === id)?.status;

test('CG-242 the shipped source carries every console control', () => {
  const ev = sourceEvidence(ROOT);
  assert.equal(ev.length, SOURCE_CHECKS.length); assert.ok(ev.every(e => e.present), JSON.stringify(ev.filter(e => !e.present)));
  const r = assessConsoleExposure(base());
  assert.deepEqual([r.verdict, r.gaps, r.direct_internet_exposure], ['minimized', [], false]);
});

test('CG-242 each weakening of the console is reported as a gap with its fix', () => {
  const exposed = assessConsoleExposure({ ...base(), listen: { host: '0.0.0.0', port: 4310 } });
  assert.deepEqual([exposed.verdict, exposed.direct_internet_exposure, status(exposed, 'listen-address')], ['exposed', true, 'failed']);
  const ztna = assessConsoleExposure({ ...base(), access: { mode: 'ztna', public_hosts: ['cg.example.invalid'], ztna: { issuer: 'https://idp.example.invalid', audience: 'cg', header: 'cf-access-jwt-assertion', device_claim: null, device_value: null }, vpn: null, device_certificates: false }, tls: true });
  assert.deepEqual([ztna.verdict, ztna.gaps], ['gaps', ['device-restriction']]);
  const vpn = assessConsoleExposure({ ...base(), listen: { host: '10.8.0.5', port: 4310 }, access: { mode: 'vpn', public_hosts: [], ztna: null, vpn: { listen_host: '10.8.0.5', cidrs: ['10.8.0.0/24'] }, device_certificates: true }, tls: true });
  assert.deepEqual([vpn.verdict, status(vpn, 'listen-address'), status(vpn, 'device-restriction')], ['minimized', 'enforced', 'enforced']);
  const noTls = assessConsoleExposure({ ...base(), listen: { host: '10.8.0.5', port: 4310 }, access: { mode: 'vpn', public_hosts: [], ztna: null, vpn: { listen_host: '10.8.0.5', cidrs: ['10.8.0.0/24'] }, device_certificates: true }, tls: false });
  assert.equal(status(noTls, 'tls'), 'missing');
  const weak = assessConsoleExposure({ ...base(), sso: { enabled: false }, admins: [{ mfa_enabled: true }, { mfa_enabled: false }], session: { absolute_hours: 24, idle_minutes: 30 }, audit: { valid: false, checked: 3 } });
  assert.deepEqual(weak.gaps, ['sso', 'admin-mfa', 'session-expiry', 'audit']);
  assert.equal(weak.verdict, 'gaps-high'); assert.match(weak.controls.find(c => c.id === 'admin-mfa').detail, /1 of 2/);
  assert.equal(status(assessConsoleExposure({ ...base(), listen: null }), 'listen-address'), 'unknown');
});

test('CG-242 removing a control from the source is detected', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cg242-')); try {
    fs.mkdirSync(path.join(tmp, 'lib'));
    fs.writeFileSync(path.join(tmp, 'server.js'), fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8').replace("if(mutation) fail(equal(req.headers['x-csrf-token']", "if(false) fail(equal(req.headers['x-csrf-token']").replace("res.setHeader('X-Frame-Options','DENY');", ''));
    fs.writeFileSync(path.join(tmp, 'lib/auth.js'), fs.readFileSync(path.join(ROOT, 'lib/auth.js'), 'utf8').replace('row.last_seen+30*60*1000<=now', 'row.last_seen+90*60*1000<=now'));
    const r = assessConsoleExposure({ ...base(), source: sourceEvidence(tmp) });
    assert.deepEqual(r.gaps, ['session-expiry', 'csrf', 'browser-headers']); assert.equal(r.verdict, 'gaps-high');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
