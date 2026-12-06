import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { digest } from '../lib/common.js';
import { classifyClient, needsStepUp, isDangerous } from '../lib/mobile-step-up.js';
import { grantDeclaredCapabilities } from './helpers/write-grant.js';

const IPHONE = { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148' };
const IPAD = { 'user-agent': 'Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) AppleWebKit/605.1.15' };
const ANDROID_TAB = { 'user-agent': 'Mozilla/5.0 (Linux; Android 15; SM-X910) AppleWebKit/537.36 Chrome/131.0 Safari/537.36' };
const DESKTOP = { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36' };

test('CG-241 phones and tablets are recognised and only dangerous actions need step-up', () => {
  assert.deepEqual([IPHONE, IPAD, ANDROID_TAB, DESKTOP, { ...DESKTOP, 'sec-ch-ua-mobile': '?1' }].map(classifyClient), ['mobile', 'tablet', 'tablet', 'desktop', 'mobile']);
  for (const t of ['endpoint.isolate-device', 'network.switch-port-admin-down', 'endpoint.shutdown-host', 'endpoint.stop-service', 'endpoint.disable-service', 'network.block-ip', 'dns.block-domain', 'network.nac-quarantine-endpoint', 'cloud.isolate-instance', 'cloud.disable-access-key', 'endpoint.remove-service']) assert.ok(isDangerous(t), t);
  for (const t of ['network.allow-ip', 'endpoint.reconnect-device', 'network.nac-release-endpoint', 'asset.set-criticality']) assert.ok(!isDangerous(t), t);
  assert.deepEqual([needsStepUp('mobile', 'network.block-ip'), needsStepUp('tablet', 'endpoint.isolate-device'), needsStepUp('desktop', 'network.block-ip'), needsStepUp('mobile', 'network.allow-ip')], [true, true, false, false]);
});

function fixture(t) {
  const s = new Store(':memory:'); t.after(() => s.close()); let now = Date.parse('2026-11-11T10:00:00.000Z'); const d = new Domain(s, { clock: () => now });
  const mfa = (id, at = now) => s.run('INSERT INTO mfa_assertions VALUES (?,?,?,?,?,?,?)', `${id}-mfa-${at}`, id, `fixture-session-${id}`, 'totp', new Date(at).toISOString(), new Date(at + 5 * 60000).toISOString(), digest({ id, at }));
  for (const id of ['admin-a', 'admin-b']) { s.run('INSERT INTO users VALUES (?,?,?,?,?)', id, id, 'fixture-not-a-password-hash', 'admin', new Date(now).toISOString()); s.run('INSERT INTO sessions(token_hash,user_id,csrf,created_at,last_seen,expires_at,mfa_at) VALUES (?,?,?,?,?,?,?)', `fixture-session-${id}`, id, 'fixture-csrf', now, now, now + 8 * 3600000, now); mfa(id); }
  const source = d.createSource('admin-a', { name: 'Synthetic lab', stale_seconds: 60 }), responder = d.createSource('admin-a', { name: 'Synthetic responder', stale_seconds: 86400, source_type: 'response-connector' });
  const event = (id, kind, details = {}) => ({ event_id: id, kind, observed_at: new Date(now).toISOString(), asset: { external_id: 'synthetic-01', hostname: 'LAB-01', os_family: 'windows', device_type: 'workstation', addresses: ['192.0.2.10'] }, details });
  d.ingest('admin-a', source.id, { schema_version: 'cg.telemetry/1', events: [event('seen', 'asset.observed'), event('ctx', 'asset.context', { owner: { owner_id: 'ops', display_name: 'Ops team', contact: null }, business_service: 'Payroll', service_name: null, site: 'HQ', data_sensitivity: 'internal', maintenance_windows: [], service_criticality: 'medium' })] });
  d.ingest('admin-a', responder.id, { schema_version: 'cg.telemetry/1', events: [event('cap', 'response.capability', { connector_id: 'SYNTHETIC-FW-241', owner_system: 'cyberguard-connector', capabilities: ['network.block-ip'], target_asset_refs: ['synthetic-01'], tested_at: '2026-11-11T09:00:00.000Z', evidence_ref: 'SYNTHETIC-CONNECTOR-241', status: 'active' }), event('mgmt', 'response.management_preflight', { connector_id: 'SYNTHETIC-FW-241', action_type: 'network.block-ip', target_hash: digest({ ip: '198.51.100.23' }), protected_role: 'none', management_channel_impact: 'none', alternate_management: { status: 'not-applicable', evidence_ref: null }, captured_at: '2026-11-11T10:00:00.000Z', evidence_ref: 'SYNTHETIC-MGMT-241' }), event('mgmt2', 'response.management_preflight', { connector_id: 'SYNTHETIC-FW-241', action_type: 'network.block-ip', target_hash: digest({ ip: '198.51.100.24' }), protected_role: 'none', management_channel_impact: 'none', alternate_management: { status: 'not-applicable', evidence_ref: null }, captured_at: '2026-11-11T10:00:00.000Z', evidence_ref: 'SYNTHETIC-MGMT-241B' })] });
  grantDeclaredCapabilities(s, { clock: () => now });
  const asset = { id: s.get("SELECT asset_id FROM events WHERE kind='asset.context'").asset_id };
  const request = (ip = '198.51.100.23') => d.previewAction('admin-a', { type: 'network.block-ip', asset_id: asset.id, target: { ip }, connector_id: 'SYNTHETIC-FW-241', authorization_ref: 'IR-241', reason: 'Synthetic step-up validation', ttl_seconds: 900 });
  return { s, d, mfa, request, advance: ms => { now += ms; }, now: () => now };
}

test('CG-241 a phone approval of a dangerous action needs a fresh impact review and MFA re-verification bound to the session', t => {
  const { s, d, mfa, request, advance, now } = fixture(t);
  const ctx = { client: 'mobile', session_hash: 'fixture-session-admin-b' };
  const a1 = request();
  assert.throws(() => d.approveAction('admin-b', a1.id, ctx), /mobile_step_up_review_required/);
  const review = d.stepUpReview('admin-b', a1.id, ctx);
  assert.deepEqual([review.impact.affected.asset_ref, review.impact.affected.business_service, review.impact.affected.owner, review.impact.duration.kind, review.impact.rollback], ['synthetic-01', 'Payroll', 'Ops team', 'until-rollback', { method: 'inverse-action', action_type: 'network.allow-ip' }]);
  assert.equal(review.impact.action.target.ip, '198.51.100.23');
  // The MFA from before the review does not count: the approver must re-verify after seeing the impact.
  advance(1000);
  assert.throws(() => d.approveAction('admin-b', a1.id, { ...ctx, review_token: review.review_token }), /mobile_step_up_reverification_required/);
  // The token was consumed by that attempt; a new review is needed.
  assert.throws(() => d.approveAction('admin-b', a1.id, { ...ctx, review_token: review.review_token }), /mobile_step_up_review_unknown_or_used/);
  const r2 = d.stepUpReview('admin-b', a1.id, ctx); advance(1000); mfa('admin-b', now());
  assert.throws(() => d.approveAction('admin-b', a1.id, { ...ctx, session_hash: 'fixture-session-admin-a', review_token: r2.review_token }), /mobile_step_up_session_changed/);
  const r3 = d.stepUpReview('admin-b', a1.id, ctx); advance(1000); mfa('admin-b', now());
  const ok = d.approveAction('admin-b', a1.id, { ...ctx, review_token: r3.review_token });
  assert.equal(ok.status, 'approved');
  assert.deepEqual(JSON.parse(s.get("SELECT details FROM audit WHERE action='action.approved' AND target=?", a1.id).details).step_up, true);
  // A desktop approval keeps the normal gate (recent MFA, independent approver) without the mobile review.
  const a2 = request('198.51.100.24'); assert.equal(d.approveAction('admin-b', a2.id, { client: 'desktop', session_hash: 'fixture-session-admin-b' }).status, 'approved');
});

test('CG-241 nothing is applied after the review expires, the session ends or the action changes', t => {
  const { s, d, mfa, request, advance, now } = fixture(t);
  const ctx = { client: 'tablet', session_hash: 'fixture-session-admin-b' };
  const a = request();
  const r1 = d.stepUpReview('admin-b', a.id, ctx); advance(121000); mfa('admin-b', now());
  assert.throws(() => d.approveAction('admin-b', a.id, { ...ctx, review_token: r1.review_token }), /mobile_step_up_review_expired/);
  const r2 = d.stepUpReview('admin-b', a.id, ctx); advance(1000); mfa('admin-b', now());
  s.run('DELETE FROM sessions WHERE token_hash=?', 'fixture-session-admin-b');
  assert.throws(() => d.approveAction('admin-b', a.id, { ...ctx, review_token: r2.review_token }), /mobile_step_up_session_ended/);
  s.run('INSERT INTO sessions(token_hash,user_id,csrf,created_at,last_seen,expires_at,mfa_at) VALUES (?,?,?,?,?,?,?)', 'fixture-session-admin-b', 'admin-b', 'fixture-csrf', now(), now(), now() + 3600000, now());
  const r3 = d.stepUpReview('admin-b', a.id, ctx); advance(1000); mfa('admin-b', now());
  s.run('UPDATE actions SET expires_at=? WHERE id=?', new Date(now() + 600000).toISOString(), a.id);
  assert.throws(() => d.approveAction('admin-b', a.id, { ...ctx, review_token: r3.review_token }), /mobile_step_up_action_changed/);
  assert.equal(s.get('SELECT status FROM actions WHERE id=?', a.id).status, 'pending-approval');
  const v = d.stepUpStatus();
  assert.deepEqual([v.counts.reviews_issued, v.counts.refused, v.counts.step_up_approvals, v.policy.offline_queue], [3, 3, 0, false]);
  assert.deepEqual(v.refusals.map(r => r.reason).sort(), ['mobile_step_up_action_changed', 'mobile_step_up_review_expired', 'mobile_step_up_session_ended']);
  assert.match(v.claim_ar, /لا يوجد طابور دون اتصال/);
  assert.throws(() => d.stepUpReview('admin-b', a.id, { client: 'mobile' }), /session_required_for_step_up/);
});
