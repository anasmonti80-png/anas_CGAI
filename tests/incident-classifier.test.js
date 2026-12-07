import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { IncidentConfidence } from '../lib/incident-confidence.js';
import { hypothesesFor, indicatorsOf } from '../lib/incident-classifier.js';

const NOW = Date.parse('2026-12-01T00:00:00Z');

test('CG-244 alternative hypotheses come from a fixed catalog per detection family', () => {
  assert.deepEqual(hypothesesFor(['CG-AUTH-FAILURES-5-IN-5M']).map(h => h.id), ['user-error', 'misconfigured-service', 'authorized-test']);
  assert.deepEqual(hypothesesFor(['CG-RANSOMWARE-SIGNALS-226']).map(h => h.id), ['legitimate-bulk-change', 'authorized-encryption', 'sensor-error']);
  assert.deepEqual(hypothesesFor(['CG-SOMETHING-ELSE']).map(h => h.family), ['general', 'general', 'general']);
  assert.ok(hypothesesFor(['CG-AUTH-FAILURES-5-IN-5M']).every(h => h.en && h.ar && h.discriminating_evidence));
  const ind = indicatorsOf([{ id: 'e1', kind: 'auth.failed', source_id: 's1', source_name: 'Auth', observed_at: '2026-11-30T00:00:00Z', sanitized_sha256: 'a'.repeat(64), details: { account: 'root', source_ip: '198.51.100.8', file: { sha256: 'B'.repeat(64) }, token: '[REDACTED]' } }, { id: 'e2', kind: 'auth.failed', source_id: 's2', source_name: 'SIEM', observed_at: '2026-11-30T00:01:00Z', sanitized_sha256: 'c'.repeat(64), details: { source_ip: '198.51.100.8' } }]);
  assert.deepEqual(ind.map(i => [i.type, i.value, i.sources.map(s => s.source_name)]), [['ip', '198.51.100.8', ['Auth', 'SIEM']], ['account', 'root', ['Auth']], ['hash', 'b'.repeat(64), ['Auth']]]);
});

test('CG-244 a case is classified from evidence with confidence, justifications, sourced indicators and alternatives; compromise is never stated early', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW }), ic = new IncidentConfidence(s, { clock: () => NOW });
  for (const [u, role] of [['analyst', 'analyst'], ['admin1', 'admin'], ['admin2', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, new Date(NOW).toISOString());
  const src = d.createSource('admin1', { name: 'Auth', stale_seconds: 86400 }), asset = { external_id: 'srv', hostname: 'srv', os_family: 'linux', device_type: 'server', addresses: [] };
  d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 5 }, (_, i) => ({ event_id: `f${i}`, kind: 'auth.failed', observed_at: new Date(NOW - 60000 + i * 1000).toISOString(), asset, details: { account: 'root', source_ip: '198.51.100.8', protocol: 'ssh' } })) });
  const alert = s.get("SELECT id,evidence_ids FROM alerts WHERE rule_id='CG-AUTH-FAILURES-5-IN-5M'"), ev = JSON.parse(alert.evidence_ids);
  const c = d.createCase('analyst', { title: 'Root SSH guessing', alert_ids: [alert.id] });
  let k = d.incidentClassification(c.id);
  assert.equal(k.level, 'suspicious-indicator'); assert.equal(k.compromise_stated, false); assert.match(k.statement, /Compromise is not confirmed/); assert.match(k.statement_ar, /الاختراق غير مؤكد/);
  assert.ok(k.justifications.length >= 1 && k.justifications.every(j => j.evidence.length >= 1 && j.evidence.every(e => e.event_id && e.source_name === 'Auth' && /^[a-f0-9]{64}$/.test(e.sanitized_sha256))));
  assert.deepEqual(k.indicators.find(i => i.type === 'ip').sources.length, ev.length);
  assert.deepEqual(k.open_alternatives, ['user-error', 'misconfigured-service', 'authorized-test']);
  assert.equal(k.confidence.band, 'low'); assert.ok(k.confidence.factors.some(f => f.factor === 'alternatives-ruled-out' && f.points === 0));
  const low = k.confidence.score;
  d.dispositionAlert('analyst', alert.id, { disposition: 'true-positive', note: 'Not a scanner' });
  ic.verify('analyst', c.id, { rationale: 'Five failures from an unknown address', evidence_event_ids: ev.slice(0, 2) });
  assert.throws(() => d.decideHypothesis('analyst', c.id, { hypothesis_id: 'legitimate-bulk-change', status: 'ruled-out', rationale: 'x', evidence_event_ids: ev.slice(0, 1) }), /hypothesis_not_applicable_to_case/);
  assert.throws(() => d.decideHypothesis('analyst', c.id, { hypothesis_id: 'user-error', status: 'ruled-out', rationale: 'x', evidence_event_ids: ['other'] }), /hypothesis_evidence_must_belong_to_case_alerts/);
  assert.throws(() => d.decideHypothesis('analyst', c.id, { hypothesis_id: 'user-error', status: 'ruled-out', rationale: 'x', evidence_event_ids: [] }), /hypothesis_decision_requires_evidence/);
  assert.throws(() => d.decideHypothesis('ai-analyst', c.id, { hypothesis_id: 'user-error', status: 'ruled-out', rationale: 'x', evidence_event_ids: ev.slice(0, 1) }), /hypothesis_decision_requires_a_person/);
  d.decideHypothesis('analyst', c.id, { hypothesis_id: 'user-error', status: 'ruled-out', rationale: 'Owner confirmed no login attempts', evidence_event_ids: ev.slice(0, 1) });
  k = d.decideHypothesis('analyst', c.id, { hypothesis_id: 'authorized-test', status: 'supported', rationale: 'A scanner window overlaps', evidence_event_ids: ev.slice(0, 1) });
  assert.ok(k.confidence.factors.find(f => f.factor === 'alternative-supported').points < 0);
  assert.equal(k.compromise_confirmation_ready, false);
  assert.throws(() => ic.confirm('admin2', c.id, { compromise_type: 'attacker-access', evidence_refs: ['EVD-1'], rationale: 'x' }), /compromise_requires_alternatives_ruled_out:misconfigured-service,authorized-test/);
  d.decideHypothesis('analyst', c.id, { hypothesis_id: 'authorized-test', status: 'ruled-out', rationale: 'Scanner logs show no run on that host', evidence_event_ids: ev.slice(-1) });
  k = d.decideHypothesis('analyst', c.id, { hypothesis_id: 'misconfigured-service', status: 'ruled-out', rationale: 'No service uses root over SSH', evidence_event_ids: ev.slice(-1) });
  assert.deepEqual([k.level, k.open_alternatives, k.compromise_confirmation_ready, k.compromise_stated], ['verified-security-incident', [], true, false]);
  assert.ok(k.confidence.score > low); assert.equal(k.alternative_hypotheses.find(h => h.id === 'misconfigured-service').evidence[0].event_id, ev.at(-1));
  ic.confirm('admin2', c.id, { compromise_type: 'attacker-access', evidence_refs: ['EVD-2026-244-auth-log'], rationale: 'Attacker shell found' });
  k = d.incidentClassification(c.id);
  assert.deepEqual([k.level, k.compromise_stated], ['confirmed-compromise', true]); assert.match(k.statement, /Confirmed compromise \(attacker-access\)/);
  assert.deepEqual(k.justifications.at(-1).evidence, [{ forensic_ref: 'EVD-2026-244-auth-log' }]);
  assert.equal(s.all("SELECT 1 FROM audit WHERE action='incident.hypothesis_decided'").length, 4);
});
