import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeCleanRoomPlan, assessCleanRoomPlan } from '../lib/clean-room.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/clean-room/plan.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => assessCleanRoomPlan(normalizeCleanRoomPlan(d, NOW), NOW);

test('CG-227 systems are restored in dependency order and reconnect only after checks, dependencies and three approvals', () => {
  const a = run(F());
  assert.deepEqual([a.plan_state, a.gaps, a.restore_order], ['ready', [], ['fixture-dc-01', 'fixture-sql', 'fixture-erp', 'fixture-files']]);
  const by = Object.fromEntries(a.systems.map(s => [s.system_ref, s]));
  assert.equal(by['fixture-dc-01'].reconnection, 'ready-to-reconnect');
  assert.deepEqual([by['fixture-sql'].reconnection, by['fixture-sql'].pending_checks], ['checks-pending', ['credential_rotation']]);
  assert.deepEqual([by['fixture-erp'].reconnection, by['fixture-erp'].blocked_by], ['waiting-on-dependencies', ['fixture-sql']]);
  assert.deepEqual([by['fixture-files'].reconnection, by['fixture-files'].failed_checks], ['checks-failed', ['malware_scan']]);
  const fixed = F(); fixed.systems[2].checks.credential_rotation = 'passed'; const f = Object.fromEntries(run(fixed).systems.map(s => [s.system_ref, s]));
  assert.deepEqual([f['fixture-sql'].reconnection, f['fixture-sql'].missing_approvals], ['awaiting-approval', ['system-owner', 'security-lead']]);
  assert.equal(a.execution_allowed, false);
});

test('CG-227 routed recovery VLANs, production management identity, cycles and stale trials are plan gaps', () => {
  const routed = F(); routed.recovery_vlan.routed_to_production = true; routed.management_network.identity = 'production-domain';
  const r = run(routed); assert.equal(r.plan_state, 'unsafe'); assert.deepEqual(r.gaps, ['recovery-vlan-routed-to-production', 'management-identity-in-production-domain']);
  assert.ok(r.systems.every(s => s.reconnection !== 'ready-to-reconnect'));
  const cyc = F(); cyc.systems[1].depends_on = ['fixture-erp']; const c = run(cyc); assert.deepEqual([c.plan_state, c.restore_order], ['unsafe', null]); assert.ok(c.gaps.includes('dependency-cycle'));
  const old = F(); old.trials = [{ ...old.trials[1], at: '2025-10-01T00:00:00Z' }]; assert.deepEqual(run(old).gaps, ['trial-older-than-365-days']);
  const none = F(); none.trials = []; none.management_network.out_of_band = false; assert.deepEqual([run(none).plan_state, run(none).gaps], ['incomplete', ['no-out-of-band-management', 'never-trialled']]);
  const bad = F(); bad.systems[0].depends_on = ['fixture-unknown']; assert.throws(() => normalizeCleanRoomPlan(bad, NOW), /unknown_clean_room_dependency/);
  const role = F(); role.systems[0].approvals[0].role = 'ai-agent'; assert.throws(() => normalizeCleanRoomPlan(role, NOW), /invalid_clean_room_approval_role/);
});

test('CG-227 the domain shows the latest plan version without reconnecting anything', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'DR', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'cr-1', kind: 'resilience.clean_room_plan', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'clean-room:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.cleanRoomPlans(); assert.deepEqual([v.counts.plans, v.counts.ready_plans, v.counts.systems, v.counts.ready_to_reconnect], [1, 1, 4, 1]);
  assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /لا يعيد ربط أي نظام/);
});
