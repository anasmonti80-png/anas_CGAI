import test from 'node:test';
import assert from 'node:assert/strict';
import { assessMicrosegmentation, normalizeMicrosegmentation } from '../lib/microsegmentation.js';
import { microsegmentationFixture, defaultDenyFixture, egressFixture, ipsTrialFixture, addressParityFixture } from './helpers/microsegmentation-fixture.js';

const at = new Date().toISOString();
const normalize = data => normalizeMicrosegmentation(data, at);

test('CG-203 shows same internal VLAN/VRF context and missing roles instead of claiming isolation', () => {
  const report = assessMicrosegmentation(normalize(microsegmentationFixture(at)));
  assert.deepEqual(report.zones.map(zone => zone.shared_context), [true, true, false]);
  assert.deepEqual(report.missing_roles, ['lab', 'management']);
  assert.equal(report.isolation_verified, false);
});

test('CG-203 reports required flow impact without treating incomplete observations as no use', () => {
  const data = microsegmentationFixture(at);
  const report = assessMicrosegmentation(normalize(data));
  assert.equal(report.flows[0].change_impact, 'required-flow-at-risk');
  assert.equal(report.flows[1].change_impact, 'unknown');
  assert.equal(report.flows[1].policy_review, true);
  data.flows[1].observed_count = 3;
  assert.equal(assessMicrosegmentation(normalize(data)).flows[1].change_impact, 'observed-flow-at-risk');
});

test('CG-203 rejects unknown zones and raw addresses, and blanks revoked or old evidence', () => {
  const data = microsegmentationFixture(at);
  data.zones[0].ip = '192.0.2.1';
  assert.throws(() => normalize(data), /unknown_microsegmentation_zone_field/);
  delete data.zones[0].ip;
  data.flows[0].from_sha256 = '0'.repeat(64);
  assert.throws(() => normalize(data), /flow_zone_binding/);
  const normalized = normalize(microsegmentationFixture(at));
  assert.deepEqual(assessMicrosegmentation(normalized, { stale: true }).flows, []);
  assert.deepEqual(assessMicrosegmentation(normalized, { now: Date.parse(at) + 8 * 86_400_000 }).zones, []);
});

test('CG-204 reviews only observed exact approved tuples and never yields a deployable rule set', () => {
  const data = defaultDenyFixture(at);
  const plan = assessMicrosegmentation(normalize(data)).default_deny;
  assert.equal(plan.state, 'review-in-simulation');
  assert.equal(plan.exceptions[0].port, 8443);
  assert.equal(plan.exceptions[0].review_state, 'candidate-for-review');
  assert.equal(plan.deployable, false);
  data.default_deny.tuples[0].observed_count = 7;
  assert.equal(assessMicrosegmentation(normalize(data)).default_deny.state, 'hold-for-evidence');
});

test('CG-204 rejects wildcard ports and retains expired approval as a review gap', () => {
  const data = defaultDenyFixture(at);
  data.default_deny.tuples[0].port = '*';
  assert.throws(() => normalize(data), /invalid_microsegmentation_exception_port/);
  data.default_deny.tuples[0].port = 8443;
  data.default_deny.tuples[0].approval.expires_at = at;
  const plan = assessMicrosegmentation(normalize(data)).default_deny;
  assert.equal(plan.exceptions[0].review_state, 'owner-approval-missing-or-expired');
  assert.equal(plan.state, 'hold-for-evidence');
  assert.equal(assessMicrosegmentation(normalize(microsegmentationFixture(at))).default_deny.state, 'not-collected');
});

test('CG-205 does not hide a deviation just because the destination is an approved CDN', () => {
  const result = assessMicrosegmentation(normalize(egressFixture(at))).egress;
  assert.deepEqual(result.observations.map(r => [r.port_state, r.location_state]), [
    ['outside-baseline', 'outside-baseline'], ['insufficient-evidence', 'insufficient-evidence']
  ]);
  assert.equal(result.observations[0].service.approval, 'reported-approved');
  assert.equal(result.observations[0].review_required, true);
  assert.equal(result.policy_changes[0].review, 'not-reviewed');
  assert.equal(result.blocking_allowed, false);
});

test('CG-205 incomplete baseline and policy changes without a diff cannot imply a violation', () => {
  const data = egressFixture(at);
  data.egress.baseline.coverage = 'partial';
  assert.equal(assessMicrosegmentation(normalize(data)).egress.observations[0].port_state, 'insufficient-evidence');
  data.egress.policy_changes[0].after_sha256 = data.egress.policy_changes[0].before_sha256;
  assert.throws(() => normalize(data), /egress_policy_not_changed/);
});

test('CG-207 measured IDS and rollback evidence permit pilot review without claiming block evidence', () => {
  const report = assessMicrosegmentation(normalize(ipsTrialFixture(at))).ips_trials;
  assert.equal(report.items[0].recommendation, 'review-limited-ips-pilot');
  assert.equal(report.items[0].block_evidence, 'block-not-evidenced');
  assert.equal(report.execution_allowed, false);
});

test('CG-207 missing rollback or excessive drops and latency hold staging in IDS review', () => {
  const data = ipsTrialFixture(at);
  data.ips_trials[0].rollback = null;
  data.ips_trials[0].metrics.p95_latency_ms = 6;
  data.ips_trials[0].metrics.dropped_packets = 12;
  const result = assessMicrosegmentation(normalize(data)).ips_trials.items[0];
  assert.equal(result.recommendation, 'remain-in-ids-review');
  assert.deepEqual(result.reasons, ['drop-limit', 'latency-limit', 'rollback-not-evidenced']);
});

test('CG-207 accepts only independently referenced inline block evidence bound to the same sector and rule', () => {
  const data = ipsTrialFixture(at), trial = data.ips_trials[0];
  trial.ips_receipt = { zone_sha256: trial.zone_sha256, rule_sha256: trial.rule_sha256,
    mode: 'passive', decision: 'block', at, evidence_sha256: '3'.repeat(64) };
  assert.throws(() => normalize(data), /microsegmentation_ips_passive_block/);
  trial.ips_receipt.mode = 'inline';
  trial.ips_receipt.evidence_sha256 = trial.evidence_sha256;
  assert.throws(() => normalize(data), /microsegmentation_ips_independent_receipt_required/);
  trial.ips_receipt.evidence_sha256 = '3'.repeat(64);
  assert.equal(assessMicrosegmentation(normalize(data)).ips_trials.items[0].block_evidence, 'inline-block-reported');
});

test('CG-208 compares dual-stack decisions without claiming enforcement and surfaces unsupported controls', () => {
  const report = assessMicrosegmentation(normalize(addressParityFixture(at))).address_parity;
  assert.equal(report.items[0].status, 'policy-mismatch');
  assert.equal(report.items[0].rules[0].comparison, 'reported-mismatch');
  assert.equal(report.items[0].ipv6_controls_review, true);
  assert.equal(report.enforcement_verified, false);
});

test('CG-208 missing IPv6 coverage cannot declare parity and evidence must bind to an existing zone', () => {
  const data = addressParityFixture(at), zone = data.address_parity[0];
  zone.ipv6_coverage = 'unavailable';
  assert.throws(() => normalize(data), /address_parity_coverage_conflict/);
  zone.rules[0].ipv6 = 'unknown';
  assert.equal(assessMicrosegmentation(normalize(data)).address_parity.items[0].status, 'coverage-incomplete');
  zone.zone_sha256 = '0'.repeat(64);
  assert.throws(() => normalize(data), /address_parity_unknown_zone/);
  assert.deepEqual(assessMicrosegmentation(normalize(addressParityFixture(at)), {stale:true}).address_parity.items, []);
});
