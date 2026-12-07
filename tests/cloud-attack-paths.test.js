import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { attackPaths, attackPathView } from '../lib/cloud-attack-paths.js';

const EVENTS = JSON.parse(fs.readFileSync(new URL('./fixtures/cloud-paths/events.json', import.meta.url), 'utf8'));
const asset = { external_id: 'aws:111122223333', hostname: 'AWS 111122223333', os_family: 'unknown', device_type: 'unknown', addresses: [] };
function fixture(t, events) {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString()); const src = d.createSource('a', { name: 'Cloud', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: events.map(e => ({ ...e, observed_at: new Date().toISOString(), asset })) }); return { s, d, src };
}

test('attack paths link exposure, misconfiguration, identity, permission and sensitive target from stored records, and external reachability is validated only by an external observation (CG-153)', t => {
  const { s } = fixture(t, EVENTS), paths = attackPaths(s);
  const web = paths.find(p => p.entry_name === 'web-frontend' && p.target_name === 'customer-exports');
  assert.equal(web.status, 'validated-external-reachability', 'an external observation reached the entry resource');
  assert.deepEqual(web.steps.map(x => x.type), ['exposure', 'misconfiguration', 'identity', 'permission', 'sensitive-target']);
  assert.deepEqual(web.inferred_steps, ['identity'], 'the attached identity comes from a declared tag');
  assert.ok(web.steps.every(x => x.event_ids.length), 'every step names its stored record');
  const self = paths.find(p => p.entry_name === 'public-reports'); assert.equal(self.status, 'inferred', 'public by configuration only'); assert.equal(self.target_name, 'public-reports');
  assert.ok(!paths.some(p => p.entry_name === 'batch-worker'), 'an admin identity on an unexposed resource is not an entry point');
  const noEasm = fixture(t, EVENTS.filter(e => e.kind !== 'easm.observation')); assert.equal(attackPaths(noEasm.s).find(p => p.entry_name === 'web-frontend').status, 'inferred', 'without the observation the same path is inferred');
  const v = attackPathView(s); assert.deepEqual([v.summary.validated, v.summary.inferred], [2, 1], 'web-frontend also reaches the confidential bucket in its granted account'); assert.equal(v.comparison.length, 4);
});

test('critical paths and high paths with validated reachability raise one alert each, and a broken step removes the path (CG-153)', t => {
  const { s } = fixture(t, EVENTS), alerts = s.all("SELECT title,severity FROM alerts WHERE rule_id='CG-CLOUD-PATH-153'");
  assert.deepEqual(alerts.map(a => a.title.split(' (')[0].replace('Possible attack path ', '')).sort(), ['web-frontend → customer-exports', 'web-frontend → public-reports']);
  assert.ok(alerts.every(a => a.severity === 'critical' && /external reachability validated/.test(a.title)), 'the inferred public-reports self path stays below the alert threshold');
  const narrowed = EVENTS.map(e => e.kind === 'cloud.access_grant' ? { ...e, details: { ...e.details, grants: e.details.grants.filter(g => g.grant_id !== 'g-web') } } : e);
  const { s: s2 } = fixture(t, narrowed); assert.ok(!attackPaths(s2).some(p => p.target_name === 'customer-exports'), 'removing the grant breaks the path');
});

const cg215 = () => [...EVENTS,
  { event_id: 'insp-215', kind: 'cloud.finding', details: { finding_id: 'insp-215', provider: 'aws', account_id: '111122223333', region: 'us-east-1', product: 'inspector', title: 'CVE-2026-0001 in openssl package', severity: 'critical', resource_type: 'AwsEc2Instance', resource_id: 'arn:aws:ec2:us-east-1:111122223333:instance/i-0web', status: 'active', compliance: null, types: ['Software and Configuration Checks/Vulnerabilities/CVE'], first_seen: '2026-11-20T00:00:00Z', updated_at: '2026-11-26T00:00:00Z' } },
  { event_id: 'store-215', kind: 'data.store', details: { store_id: 'hr-archive', store_type: 'object-storage', classification: 'confidential', owner: 'hr-team', location: 'hr-archive-location', encryption_at_rest: 'enabled', public_access: false, contains_personal_data: true, legal_basis: 'contract', retention_days: 365, content_inspection: null, evidence_ref: 'dpia-215' } },
  { event_id: 'dx-215', kind: 'cloud.data_exposure', details: { inventory_ref: 'cg215', provider: 'aws', resources: [{ resource_id: 'arn:aws:s3:::hr-archive', account_id: '111122223333', kind: 'bucket', exposure: { network: 'public', anonymous_access: 'allowed', cross_account: 'absent' }, encryption: { at_rest: 'provider-key', in_transit: 'enforced', bypass_allowed: 'no' }, store_id: 'hr-archive', object_samples: [], evidence_ref: 'fixture:hr-archive-policy' }] } }];

test('CG-215 vulnerability findings become their own reported link and every path carries a confidence without claiming compromise', t => {
  const { s } = fixture(t, cg215()), paths = attackPaths(s);
  const web = paths.find(p => p.entry_name === 'web-frontend' && p.target_name === 'customer-exports');
  assert.deepEqual(web.steps.map(x => x.type), ['exposure', 'vulnerability', 'misconfiguration', 'identity', 'permission', 'sensitive-target']);
  const vul = web.steps.find(x => x.type === 'vulnerability'); assert.equal(vul.basis, 'reported'); assert.deepEqual(vul.sources, ['inspector']); assert.equal(vul.confidence, 0.8);
  assert.equal(web.confidence, Math.round(1 * 0.8 * 1 * 0.7 * 1 * 1 * 1000) / 1000); assert.equal(web.confidence_label, 'medium'); assert.equal(web.weakest_link, 'identity');
  assert.deepEqual(web.inferred_steps, ['identity'], 'a provider-reported vulnerability is not an inferred step');
  assert.ok(web.link_sources.every(l => l.sources.length && l.event_ids.length), 'every link names its source and stored record');
  assert.ok(paths.every(p => p.compromise_claimed === false && p.classification === 'probable-path'));
  const inferred = paths.find(p => p.entry_name === 'public-reports'); assert.ok(inferred.confidence < 0.8, 'a configuration-only exposure lowers the path confidence');
});

test('CG-215 a CG-214 public data exposure links to its classified store as an entry and target, and the view reports confidence counts', t => {
  const { s } = fixture(t, cg215()), paths = attackPaths(s);
  const hr = paths.find(p => p.entry === 'arn:aws:s3:::hr-archive'); assert.ok(hr, 'a reported public bucket is a node even when absent from the inventory');
  assert.deepEqual(hr.steps[0].sources, ['data-exposure-report']); assert.equal(hr.steps.at(-1).sources[0], 'data-exposure-store');
  assert.ok(hr.steps.at(-1).event_ids.length === 2, 'the sensitive target cites the store record and the exposure report');
  const v = attackPathView(s); assert.equal(v.summary.compromise_claimed, false);
  assert.equal(v.summary.confidence.high + v.summary.confidence.medium + v.summary.confidence.low, v.summary.total);
  assert.match(v.claim_ar, /CG-215/); assert.equal(v.step_confidence.reported, 0.8);
  const without = fixture(t, cg215().filter(e => e.kind !== 'cloud.data_exposure')); assert.ok(!attackPaths(without.s).some(p => p.entry === 'arn:aws:s3:::hr-archive'), 'without the exposure report the bucket is not an entry');
});
