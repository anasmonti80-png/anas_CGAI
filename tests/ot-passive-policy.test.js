import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { OtSafety } from '../lib/ot-safety.js';
import { normalizeOtPolicy, assessOtPolicy } from '../lib/ot-passive-policy.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/ot-policy/policies.json', import.meta.url), 'utf8')).policies;
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = p => assessOtPolicy(normalizeOtPolicy(p, NOW), NOW);

test('CG-229 a site is passive-first only with passive protocol monitoring, scanning blocked and owner and sensitivity on every asset', () => {
  const [a, b, c] = F().map(run);
  assert.deepEqual([a.state, a.gaps, a.controllers], ['passive-first', [], ['fixture-plc-1']]);
  assert.deepEqual([b.state, b.gaps], ['gaps', ['flow-only-no-protocol-visibility', 'active-scanning-exception-path', 'assets-without-owner', 'assets-without-safety-sensitivity']]);
  assert.deepEqual([b.assets_without_owner, b.assets_without_sensitivity], [['fixture-rtu-7'], ['fixture-rtu-7', 'fixture-hmi-2']]);
  assert.deepEqual([c.state, c.gaps], ['non-compliant', ['no-passive-monitoring', 'active-scanning-allowed']]);
  const old = F()[0]; old.reviewed_at = '2025-10-01T00:00:00Z'; assert.deepEqual(run(old).gaps, ['policy-review-older-than-365-days']);
  assert.ok(a.default_blocked_controller_actions.includes('network.switch-port-admin-down') && a.default_blocked_controller_actions.includes('endpoint.shutdown-host'));
  const bad = F()[0]; bad.assets[0].safety_sensitivity = 'low'; assert.throws(() => normalizeOtPolicy(bad, NOW), /invalid_ot_policy_sensitivity/);
  const dup = F()[0]; dup.assets[1].asset_ref = dup.assets[0].asset_ref; assert.throws(() => normalizeOtPolicy(dup, NOW), /duplicate_ot_policy_asset/);
});

test('CG-229 port shutdown, host shutdown and isolation of PLC, RTU and SCADA/HMI are blocked by default in the response guard', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW }), ot = new OtSafety(s, { clock: () => NOW, domain: d });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'OT', stale_seconds: 86400 });
  const prof = c => ({ ot_class: c, vendor: null, model: null, firmware: null, purdue_level: 1, protocols: ['modbus'], process_impact: 'production', reachable_from_it: false, remote_access: 'jump-host', passive_monitoring: true, logic_backup: 'offline', evidence_ref: 'fixture:ot' });
  const asset = id => ({ external_id: id, hostname: id, os_family: 'unknown', device_type: 'iot', addresses: [] });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [['fixture-plc-1', 'plc'], ['fixture-rtu-7', 'rtu'], ['fixture-hmi-2', 'scada-hmi'], ['fixture-hist-1', 'historian']].map(([id, c]) => ({ event_id: id, kind: 'ot.asset_profile', observed_at: new Date(NOW).toISOString(), asset: asset(id), details: prof(c) })) });
  const get = id => s.get('SELECT * FROM assets WHERE external_id=?', id);
  for (const id of ['fixture-plc-1', 'fixture-rtu-7', 'fixture-hmi-2']) for (const type of ['network.switch-port-admin-down', 'network.block-port', 'endpoint.shutdown-host', 'endpoint.isolate-device', 'network.nac-quarantine-endpoint'])
    assert.throws(() => ot.checkPreview(get(id), type), /ot_controller_action_blocked_by_default/);
  assert.equal(ot.checkPreview(get('fixture-plc-1'), 'network.block-ip').ot_class, 'plc');
  assert.equal(ot.checkPreview(get('fixture-hist-1'), 'endpoint.isolate-device').ot_class, 'historian');
  assert.deepEqual(ot.overview().default_blocked_controller_actions.length, 5);
});

test('CG-229 the domain lists OT site policies worst first', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'OT', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: F().map((p, i) => ({ event_id: `otp-${i}`, kind: 'ot.passive_policy', observed_at: new Date(NOW).toISOString(), asset: { external_id: `ot-site:${p.site_ref}`, hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: p })) });
  const v = d.otPassivePolicies(); assert.deepEqual([v.counts.sites, v.counts.passive_first, v.counts.non_compliant, v.counts.assets_without_owner, v.counts.assets_without_sensitivity], [3, 1, 1, 1, 2]);
  assert.equal(v.items[0].site_ref, 'fixture-plant-c'); assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /حتى مع موافقة السلامة/);
});
