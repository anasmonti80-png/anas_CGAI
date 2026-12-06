import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { CriticalShutdown, POLICY_BY_ROLE } from '../lib/critical-shutdown.js';

const setup = t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const now = Date.parse('2026-12-01T00:00:00Z');
  const d = new Domain(s, { clock: () => now }), cs = new CriticalShutdown(s, { clock: () => now });
  for (const id of ['admin-a', 'admin-b', 'admin-c']) s.run('INSERT INTO users VALUES (?,?,?,?,?)', id, id, 'fixture-not-a-password-hash', 'admin', new Date(now).toISOString());
  const src = d.createSource('admin-a', { name: 'Sensors', stale_seconds: 86400 }), at = new Date(now).toISOString();
  const asset = (id, device_type = 'server') => ({ external_id: id, hostname: id, os_family: 'unknown', device_type, addresses: [] });
  const prof = c => ({ ot_class: c, vendor: null, model: null, firmware: null, purdue_level: 1, protocols: ['modbus'], process_impact: 'production', reachable_from_it: false, remote_access: 'jump-host', passive_monitoring: true, logic_backup: 'offline', evidence_ref: 'fixture:ot' });
  d.ingest('admin-a', src.id, { schema_version: 'cg.telemetry/1', events: [
    { event_id: 'dns', kind: 'asset.observed', observed_at: at, asset: asset('fixture-dns-01'), details: {} },
    { event_id: 'plc', kind: 'ot.asset_profile', observed_at: at, asset: asset('fixture-plc-01', 'iot'), details: prof('plc') },
    { event_id: 'hist', kind: 'ot.asset_profile', observed_at: at, asset: asset('fixture-hist-01', 'iot'), details: prof('historian') }] });
  s.run("INSERT INTO impact_roles(id,asset_ref,role,consumers_json,note,declared_by,declared_at) VALUES ('ir1','fixture-dns-01','dns','[\"*\"]',NULL,'admin-a',?)", at);
  return { s, cs };
};

test('CG-232 DNS servers and OT controllers join the protected roles and their safeguards follow service sensitivity', t => {
  const { s, cs } = setup(t), a = id => s.get('SELECT * FROM assets WHERE external_id=?', id);
  assert.deepEqual(cs.roleOf(a('fixture-dns-01')), { role: 'dns-server', basis: 'impact-graph' });
  assert.deepEqual(cs.roleOf(a('fixture-plc-01')), { role: 'ot-controller', basis: 'ot-profile' });
  assert.equal(cs.roleOf(a('fixture-hist-01')), null);
  assert.throws(() => cs.gate(a('fixture-dns-01'), 'endpoint.isolate-device', null), /critical_asset_requires_composite_plan:dns-server/);
  assert.throws(() => cs.gate(a('fixture-plc-01'), 'endpoint.shutdown-host', null), /critical_asset_requires_composite_plan:ot-controller/);
  const oob = { method: 'console-server', owner: 'fixture-ot-ops', evidence_ref: 'fixture:console' };
  assert.throws(() => cs.plan('admin-a', { asset_ref: 'fixture-plc-01', steps: ['endpoint.isolate-device', 'endpoint.shutdown-host'], change_ref: 'CHG-232', reason: 'Controller replacement', oob }), /composite_plan_requires_window_and_out_of_band_recovery:ot-controller/);
  const p = cs.plan('admin-a', { asset_ref: 'fixture-dns-01', steps: ['endpoint.isolate-device', 'endpoint.shutdown-host'], change_ref: 'CHG-232', reason: 'DNS server rebuild', oob });
  assert.deepEqual([p.role, p.policy.sensitivity, p.policy.approvals], ['dns-server', 'identity-tier-0', 2]);
  assert.throws(() => cs.approve('admin-a', p.id), /plan_needs_two_distinct_approvers/);
  cs.approve('admin-b', p.id); const done = cs.approve('admin-c', p.id);
  assert.deepEqual([done.status, done.change_log.map(x => x.action)], ['approved', ['composite_plan.requested', 'composite_plan.approved', 'composite_plan.approved']]);
  const v = cs.view(); assert.equal(v.automated_disruption_allowed, false); assert.equal(v.policy_by_role['ot-controller'].also_requires, 'ot-safety-approval');
  assert.deepEqual(Object.keys(POLICY_BY_ROLE).sort(), [...v.roles].sort()); assert.match(v.policy_claim_ar, /نافذة صيانة واستعادة خارج النطاق معًا/);
});
