import test from 'node:test';
import assert from 'node:assert/strict';
import { assessBrowserPosture, normalizeBrowserPosture } from '../lib/browser-posture.js';
import { browserPostureFixture, secureAdminFixture } from './helpers/browser-posture-fixture.js';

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

test('CG-206 recommends only reported access capabilities and uses intermediary MFA when device MFA is unsupported', () => {
  const row = assessBrowserPosture(normalize(secureAdminFixture(at))).admin_paths[0];
  assert.equal(row.exposure, 'public-observed');
  assert.deepEqual(row.recommendations, ['review-trusted-zone', 'review-bastion', 'review-mfa-at-intermediary']);
});

test('CG-206 contradictory, missing and revoked evidence do not imply verified public administrative access', () => {
  const evidence = normalize(secureAdminFixture(at));
  assert.equal(assessBrowserPosture(evidence).admin_paths[1].exposure, 'conflicting-evidence');
  assert.equal(assessBrowserPosture(normalize(browserPostureFixture(at))).admin_path_visibility, 'not-collected');
  assert.deepEqual(assessBrowserPosture(evidence, { stale: true }).admin_paths, []);
  const raw = secureAdminFixture(at);
  raw.admin_paths[0].hostname = 'fixture.test';
  assert.throws(() => normalize(raw), /unknown_browser_posture_admin_path_field/);
});
