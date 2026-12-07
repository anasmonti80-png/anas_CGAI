import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizePolicyRollouts, assessPolicyRollout } from '../lib/policy-impact-budget.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/policy-budget/policies.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizePolicyRollouts(d, NOW).policies.map(assessPolicyRollout);

test('CG-237 false positives, policy-caused incidents, time to restore and latency are measured against the budget', () => {
  const [asr, waf, cfa, ips] = run(F());
  assert.deepEqual([asr.false_positive_rate, asr.confirmed_incidents, asr.latency_increase_pct, asr.breaches, asr.decision], [0.03, 0, 5, [], 'promotion-within-budget']);
  assert.deepEqual([waf.false_positive_rate, waf.confirmed_incidents, waf.median_time_to_restore_minutes, waf.latency_increase_pct], [0.3, 3, 60, 50]);
  assert.deepEqual([waf.breaches, waf.decision, waf.last_known_good, waf.requires_approval], [['false-positive-rate', 'policy-caused-incidents', 'latency'], 'revert-to-last-known-good-proposed', '1.4.0', true]);
  assert.deepEqual([cfa.open_incidents, cfa.decision, cfa.unmeasured], [['fixture-inc-4'], 'halt-no-last-known-good', ['latency']]);
  assert.deepEqual([ips.breaches, ips.decision], [['false-positive-rate'], 'halt-promotion']);
  const nolat = F(); nolat.policies[0].metrics.p95_latency_ms_after = null; assert.deepEqual([run(nolat)[0].decision, run(nolat)[0].requires_approval], ['hold-until-measured', false]);
  assert.ok(run(F()).every(x => x.execution_allowed === false));
});

test('CG-237 malformed rollouts are refused', () => {
  const two = F(); two.policies[0].versions[0].state = 'current'; assert.throws(() => normalizePolicyRollouts(two, NOW), /policy_needs_one_current_version/);
  const fp = F(); fp.policies[0].metrics.false_positives = 999; assert.throws(() => normalizePolicyRollouts(fp, NOW), /false_positives_exceed_alerts/);
  const t = F(); t.policies[1].metrics.service_incidents[0].restored_at = '2026-11-21T00:00:00Z'; assert.throws(() => normalizePolicyRollouts(t, NOW), /invalid_policy_incident_times/);
});

test('CG-237 the domain lists policies worst decision first', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Policy', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'pb-1', kind: 'protection.policy_rollout', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'policy:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.policyImpactBudget(); assert.deepEqual([v.counts.policies, v.counts.within_budget, v.counts.halted, v.counts.revert_proposed], [4, 1, 2, 1]);
  assert.equal(v.items[0].decision, 'halt-no-last-known-good'); assert.match(v.claim_ar, /Last Known Good/);
});
