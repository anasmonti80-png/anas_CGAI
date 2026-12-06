import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { assess, requiredDomains, domainOf, assertPromotable, DOMAINS } from '../lib/evidence-completeness.js';

test('CG-249 each detection family needs its own signal domains, and asset-bound domains only count on the case assets', () => {
  assert.deepEqual(DOMAINS, ['endpoint', 'identity', 'network', 'cloud', 'email', 'backup']);
  assert.deepEqual(requiredDomains(['CG-AUTH-FAILURES-5-IN-5M']).domains, ['endpoint', 'identity', 'network']);
  assert.deepEqual(requiredDomains(['CG-RANSOMWARE-SIGNALS']).domains, ['endpoint', 'network', 'backup']);
  assert.deepEqual(requiredDomains(['CG-EMAIL-PHISHING-EXPOSURE']).domains, ['endpoint', 'identity', 'email']);
  assert.deepEqual(requiredDomains(['CG-CLOUD-PUBLIC-BUCKET']).domains, ['identity', 'cloud']);
  assert.deepEqual([domainOf('auth.failed'), domainOf('remote.authenticated'), domainOf('resilience.backup_survivability'), domainOf('k8s.audit_batch'), domainOf('governance.risk_record')], ['identity', 'network', 'backup', 'cloud', null]);
  const rows = [{ kind: 'auth.failed', events: 5, sources: 1, last_at: 't', scope: 'organization' }, { kind: 'endpoint.process_causality', events: 2, sources: 1, last_at: 't', scope: 'organization' }];
  let a = assess({ ruleIds: ['CG-AUTH-FAILURES-5-IN-5M'], rows, window: {} });
  assert.deepEqual([a.score, a.complete, a.missing_required], [33, false, ['endpoint', 'network']], 'an endpoint event from another asset does not cover this case');
  a = assess({ ruleIds: ['CG-AUTH-FAILURES-5-IN-5M'], rows: [...rows, { kind: 'endpoint.process_causality', events: 1, sources: 1, last_at: 't', scope: 'asset' }, { kind: 'remote.authenticated', events: 1, sources: 2, last_at: 't', scope: 'asset' }], window: {} });
  assert.deepEqual([a.score, a.complete, a.domains.find(d => d.domain === 'email').status], [100, true, 'not-collected']);
  assert.throws(() => assertPromotable({ complete: false, missing_required: ['network'], score: 67 }, { band: 'low', score: 30 }), /weak_suspicion_with_incomplete_logs:network/);
  assert.deepEqual(assertPromotable({ complete: false, missing_required: ['network'], score: 67 }, { band: 'medium', score: 55 }).missing_required, ['network'], 'a stronger case may proceed with the gap on record');
  assert.equal(assertPromotable({ complete: true, missing_required: [], score: 100 }, { band: 'low', score: 30 }).weak, true);
});

function fixture(t) {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  for (const [u, role] of [['analyst', 'analyst'], ['admin1', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, new Date().toISOString());
  const src = d.createSource('admin1', { name: 'Auth', stale_seconds: 86400 }), asset = { external_id: 'srv', hostname: 'srv', os_family: 'linux', device_type: 'server', addresses: [] }, at = new Date().toISOString();
  d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 5 }, (_, i) => ({ event_id: `f${i}`, kind: 'auth.failed', observed_at: at, asset, details: { account: 'root', source_ip: '198.51.100.8', protocol: 'ssh' } })) });
  const alert = s.get("SELECT id,asset_id,evidence_ids FROM alerts WHERE rule_id='CG-AUTH-FAILURES-5-IN-5M'"), ev = JSON.parse(alert.evidence_ids);
  const c = d.createCase('analyst', { title: 'Root SSH guessing', alert_ids: [alert.id] }); d.dispositionAlert('analyst', alert.id, { disposition: 'true-positive', note: 'Not a scanner' });
  // Stored events of other domains, written as the event store holds them, to exercise the read side.
  const put = (id, kind, assetId) => s.run('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', id, src.id, id, assetId, kind, at, at, 'cg.telemetry/1', 'fixture', 'a'.repeat(64), 'a'.repeat(64), '{"details":{}}');
  return { s, d, c, ev, alert, put };
}

test('CG-249 a weak suspicion with missing logs is not promoted, and becomes promotable once the missing domains deliver evidence', t => {
  const { s, d, c, ev, alert, put } = fixture(t), input = { rationale: 'Five failures from an unknown address', evidence_event_ids: ev.slice(0, 1) };
  let e = d.evidenceCompleteness(c.id);
  assert.deepEqual([e.required_domains, e.missing_required, e.score, e.confidence.band, e.weak_suspicion_blocked], [['endpoint', 'identity', 'network'], ['endpoint', 'network'], 33, 'low', true]);
  assert.equal(e.domains.find(x => x.domain === 'identity').events, 5);
  assert.throws(() => d.promoteIncident('analyst', c.id, 'verify', input), /weak_suspicion_with_incomplete_logs:endpoint,network/);
  assert.equal(s.get('SELECT COUNT(*) n FROM case_confidence').n, 0);
  s.run("INSERT INTO assets(id,source_id,external_id,hostname,os_family,device_type,addresses,first_seen,last_seen,received_at,protection) VALUES ('other-asset',(SELECT source_id FROM events LIMIT 1),'other','other','linux','server','[]',datetime('now'),datetime('now'),datetime('now'),'{}')");
  put('x-other', 'endpoint.process_causality', 'other-asset'); put('x-idp', 'identity.signin_activity', 'other-asset');
  e = d.evidenceCompleteness(c.id); assert.deepEqual([e.missing_required, e.domains.find(x => x.domain === 'identity').events], [['endpoint', 'network'], 6], 'endpoint evidence from another asset does not cover this case; identity is organization-wide');
  put('x-edr', 'endpoint.process_causality', alert.asset_id); put('x-net', 'remote.authenticated', alert.asset_id);
  e = d.evidenceCompleteness(c.id); assert.deepEqual([e.complete, e.score, e.weak_suspicion_blocked], [true, 100, false]);
  const v = d.promoteIncident('analyst', c.id, 'verify', input);
  assert.deepEqual([v.level, v.evidence_completeness.complete], ['verified-security-incident', true]);
  assert.equal(JSON.parse(s.get("SELECT details FROM audit WHERE action='incident.promotion_evidence'").details).score, 100);
});

test('CG-249 a stronger case is promoted with the missing domains kept on record, and the view lists every case', t => {
  const { s, d, c, ev } = fixture(t);
  for (const h of ['user-error', 'misconfigured-service', 'authorized-test']) d.decideHypothesis('analyst', c.id, { hypothesis_id: h, status: 'ruled-out', rationale: 'Checked with the owner and the scanner inventory', evidence_event_ids: ev.slice(0, 1) });
  const e = d.evidenceCompleteness(c.id); assert.deepEqual([e.confidence.band, e.complete, e.weak_suspicion_blocked], ['medium', false, false]);
  const v = d.promoteIncident('analyst', c.id, 'verify', { rationale: 'Alternatives ruled out', evidence_event_ids: ev.slice(0, 1) });
  assert.deepEqual(v.evidence_completeness.missing_required, ['endpoint', 'network']);
  assert.deepEqual(JSON.parse(s.get("SELECT details FROM audit WHERE action='incident.promotion_evidence'").details).missing_required, ['endpoint', 'network']);
  const view = d.evidenceCompletenessView(); assert.deepEqual([view.counts.cases, view.counts.incomplete, view.items[0].domains.length], [1, 1, 6]);
  assert.match(view.policy.reference, /2024-08-21/);
});
