import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizePhishingExposure, summarizePhishingExposure } from '../lib/email-security.js';
import { phishingExposureFixture } from './helpers/phishing-exposure-fixture.js';

const at = new Date().toISOString();
const normalize = metadata => normalizePhishingExposure(metadata, at);

test('CG-201 binds recipient and delivery to link evidence and preserves conflicting verdicts', () => {
  const metadata = phishingExposureFixture(at);
  const result = summarizePhishingExposure(normalize(metadata));
  assert.equal(result.rows[0].recipient_sha256, metadata.rows[0].recipient_sha256);
  assert.equal(result.rows[0].delivery, 'delivered');
  assert.equal(result.rows[0].links[0].interaction, 'blocked-click');
  assert.equal(result.rows[0].links[0].assessment, 'mixed-source-results');
  assert.equal(result.compromise_confirmed, false);
  assert.equal(result.links_opened, false);
});

test('CG-201 rejects raw URL, mailbox and message fields at separate schema levels', () => {
  const metadata = phishingExposureFixture(at);
  metadata.rows[0].links[0].url = 'https://fixture.test/';
  assert.throws(() => normalize(metadata), /unknown_phishing_exposure_link_field/);
  delete metadata.rows[0].links[0].url;
  metadata.rows[0].recipient = 'synthetic@fixture.test';
  assert.throws(() => normalize(metadata), /unknown_phishing_exposure_row_field/);
  delete metadata.rows[0].recipient;
  metadata.rows[0].body = 'synthetic body';
  assert.throws(() => normalize(metadata), /unknown_phishing_exposure_row_field/);
});

test('CG-201 expired ratings do not become clean verdicts and revocation clears current results', () => {
  const data = normalize(phishingExposureFixture(at));
  const day = 86_400_000;
  assert.equal(summarizePhishingExposure(data, { now: Date.parse(at) + 8 * day }).rows[0].links[0].assessment, 'unknown');
  assert.deepEqual(summarizePhishingExposure(data, { stale: true }).rows, []);
});
