import test from 'node:test';
import assert from 'node:assert/strict';
import { assessMicrosegmentation, normalizeMicrosegmentation } from '../lib/microsegmentation.js';
import { microsegmentationFixture } from './helpers/microsegmentation-fixture.js';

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
