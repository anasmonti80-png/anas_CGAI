import test from 'node:test';
import assert from 'node:assert/strict';
import { assessBrowserPosture, normalizeBrowserPosture } from '../lib/browser-posture.js';
import { browserPostureFixture } from './helpers/browser-posture-fixture.js';

const at = new Date().toISOString();
const normalize = data => normalizeBrowserPosture(data, at);

test('CG-202 separates SmartScreen, network audit and observed versus declared public management exposure', () => {
  const result = assessBrowserPosture(normalize(browserPostureFixture(at)));
  assert.equal(result.browsers[0].safe_browsing, 'enabled');
  assert.deepEqual(result.browsers[0].gaps, ['network-protection']);
  assert.deepEqual(result.management.map(row => row.exposure), ['public-observed', 'public-declared']);
  assert.equal(result.management[0].isolation, 'isolated-review-required');
  assert.equal(result.prevention_verified, false);
});

test('CG-202 refuses raw management URLs and review from a regular browser', () => {
  const data = browserPostureFixture(at);
  data.management[0].url = 'https://fixture.test/';
  assert.throws(() => normalize(data), /unknown_browser_posture_management_field/);
  delete data.management[0].url;
  data.management[0].review = { environment: 'regular', state: 'reported-reviewed', at, evidence_sha256: 'f'.repeat(64) };
  assert.throws(() => normalize(data), /invalid_browser_posture_review_environment/);
  data.management[0].review.environment = 'isolated';
  assert.equal(assessBrowserPosture(normalize(data)).management[0].isolation, 'reported-reviewed');
});

test('CG-202 stale evidence is not a current public exposure and revoked sources stop returning rows', () => {
  const data = normalize(browserPostureFixture(at));
  assert.equal(assessBrowserPosture(data, { now: Date.parse(at) + 8 * 86_400_000 }).management[0].exposure, 'stale-evidence');
  assert.deepEqual(assessBrowserPosture(data, { stale: true }).browsers, []);
});
