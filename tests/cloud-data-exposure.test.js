import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeDataExposure, assessDataExposure } from '../lib/cloud-data-exposure.js';

const fixture = () => JSON.parse(fs.readFileSync(new URL('./fixtures/cloud-data/aws-exposure.json', import.meta.url), 'utf8'));
const store = (extra = {}) => ({ store_id: 'fixture-finance-reports', owner: 'finance-owner', classification: 'confidential', content_inspection: null, ...extra });

test('CG-214 exposed buckets, encryption bypass and cross-account secrets are classified with owner and classification from the data store', () => {
  const [bucket, db, secret] = normalizeDataExposure(fixture()).resources;
  const b = assessDataExposure(bucket, store());
  assert.deepEqual([b.exposure_state, b.encryption_state, b.severity, b.change_readiness], ['exposed', 'bypass-possible', 'critical', 'owner-and-classification-known']);
  const d = assessDataExposure(db, null);
  assert.deepEqual([d.exposure_state, d.encryption_state, d.severity, d.change_readiness], ['not-exposed-reported', 'bypass-possible', 'high', 'blocked-until-owner-and-classification']);
  const s = assessDataExposure(secret, null);
  assert.deepEqual([s.exposure_state, s.encryption_state, s.severity], ['shared-cross-account', 'enforced-reported', 'medium']);
  assert.equal(assessDataExposure({ ...bucket, store_id: null }, null).severity, 'critical', 'an exposed resource with unknown classification is treated as sensitive');
});

test('CG-214 object names stay masked unless content inspection was approved for that store', () => {
  const bucket = normalizeDataExposure(fixture()).resources[0];
  const masked = assessDataExposure(bucket, store());
  assert.equal(masked.samples_masked, true);
  assert.deepEqual(masked.samples.map(x => x.extension), ['xlsx', 'txt']);
  assert.ok(!JSON.stringify(masked).includes('payroll'), 'no clear object name leaks');
  const approved = assessDataExposure(bucket, store({ content_inspection: { approved: true, legal_ref: 'L-1', privacy_reviewer: 'dpo', scope: 'names only' } }));
  assert.deepEqual([approved.samples_masked, approved.samples[0].name], [false, '2026/payroll-export.xlsx']);
});

test('CG-214 import validates provider accounts and duplicates, raises alerts and keeps execution off', () => {
  const bad = fixture(); bad.resources[0].account_id = 'not-an-account';
  assert.throws(() => normalizeDataExposure(bad), /invalid_data_exposure_account/);
  const dup = fixture(); dup.resources.push({ ...dup.resources[0] });
  assert.throws(() => normalizeDataExposure(dup), /duplicate_data_exposure_resource/);
  const s = new Store(':memory:'); const d = new Domain(s, {}); const at = new Date().toISOString();
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', at);
  const src = d.createSource('a', { name: 'Data exposure', stale_seconds: 86400 });
  const asset = { external_id: 'aws:444455556666', hostname: 'AWS', os_family: 'unknown', device_type: 'unknown', addresses: [] };
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [
    { event_id: 'store-214', kind: 'data.store', observed_at: at, asset, details: { store_id: 'fixture-finance-reports', store_type: 'object-storage', classification: 'confidential', owner: 'finance-owner', location: 'eu-west-1', encryption_at_rest: 'enabled', public_access: true, contains_personal_data: true, legal_basis: 'contract', retention_days: 365, content_inspection: null, evidence_ref: 'fixture' } },
    { event_id: 'exp-214', kind: 'cloud.data_exposure', observed_at: at, asset, details: fixture() }] });
  const view = d.cloudDataExposure();
  assert.deepEqual(view.counts, { total: 3, exposed: 1, bypass_possible: 2, unknown: 0, owner_or_classification_missing: 2 });
  assert.equal(view.items[0].owner, 'finance-owner');
  assert.equal(view.execution_allowed, false);
  const alerts = s.all("SELECT severity FROM alerts WHERE rule_id='CG-CLOUD-DATA-EXPOSURE-214'").map(r => r.severity).sort();
  assert.deepEqual(alerts, ['critical', 'high']);
  s.close();
});
