import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain, evidenceKinds } from '../lib/domain.js';
import { CorrelationRules } from '../lib/correlation-rules.js';
import { Hypotheses } from '../lib/hypotheses.js';
import { conditionBasis, ruleBasis, actorNamesIn } from '../lib/behavior-basis.js';

const fwd = (m, actor, extra = {}) => ({ kind: 'change.sensitive', observed_at: new Date(Date.UTC(2026, 10, 1, 8, m)).toISOString(), details: { category: 'account', action: 'added', actor_ref: actor, ...extra } });
const rule = over => ({ title: 'Three account additions by one actor within ten minutes', title_ar: 'ثلاث إضافات حسابات من جهة واحدة خلال عشر دقائق', severity: 'high', window_seconds: 600, ordered: false, allow_keys: [],
  stages: [{ name: 'adds', kind: 'change.sensitive', key: 'actor_ref', conditions: [{ field: 'category', operator: 'equals', value: 'account' }, { field: 'action', operator: 'equals', value: 'added' }], min_count: 3 }],
  samples: { malicious: [[fwd(0, 'x'), fwd(2, 'x'), fwd(4, 'x')]], benign: [[fwd(0, 'x'), fwd(20, 'x'), fwd(40, 'x')]] }, ...over });

test('CG-245 rules are classified by what they match: behavior, indicators only, or an actor name', () => {
  assert.deepEqual(['sha256', 'details.source_ip', 'domain', 'action', 'command_line'].map(field => conditionBasis({ field, operator: 'equals', value: 'x' })), ['volatile-indicator', 'volatile-indicator', 'volatile-indicator', 'behavior', 'behavior']);
  assert.equal(conditionBasis({ field: 'sha256', operator: 'exists', value: null }), 'behavior', 'presence of a field is not a literal indicator');
  assert.equal(conditionBasis({ field: 'note', operator: 'contains', value: 'LockBit' }), 'actor-name');
  assert.deepEqual(actorNamesIn(['APT29 and Volt Typhoon', 'a playbook for the royal hive']), ['APT29', 'Volt Typhoon'], 'ordinary words are not actor names');
  assert.equal(ruleBasis({ title: 'Hash match', logic: { kind: 'endpoint.process_causality', conditions: [{ field: 'sha256', operator: 'in', value: ['a'] }] } }).basis, 'indicator-only');
  assert.equal(ruleBasis({ title: 'Unsigned binary with a known hash', logic: { kind: 'endpoint.process_causality', conditions: [{ field: 'sha256', operator: 'in', value: ['a'] }, { field: 'signer.status', operator: 'equals', value: 'unsigned' }] } }).basis, 'behavior', 'an indicator next to behavior is allowed');
  assert.deepEqual(ruleBasis({ title: 'Conti lateral movement', stages: [] }).actor_names, ['Conti']);
});

test('CG-245 a custom correlation rule or hypothesis that names an actor or matches only indicators is refused', t => {
  const s = new Store(':memory:'); t.after(() => s.close());
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'author', 'author', 'fixture-not-a-password-hash', 'analyst', '2026-11-20T10:00:00.000Z');
  const cr = new CorrelationRules(s, { kinds: evidenceKinds });
  assert.equal(cr.create('author', rule()).status, 'draft', 'a behavior rule is accepted');
  assert.throws(() => cr.create('author', rule({ title: 'LockBit affiliate adds accounts' })), /detection_rule_must_not_name_an_actor/);
  const hashOnly = rule({ stages: [{ name: 'adds', kind: 'change.sensitive', key: 'actor_ref', conditions: [{ field: 'sha256', operator: 'equals', value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' }], min_count: 1 }] });
  assert.throws(() => cr.create('author', hashOnly), /detection_rule_must_describe_behavior_not_only_indicators/);
  const h = new Hypotheses(s, { evidenceKinds });
  const base = { source_type: 'internal-observation', source_ref: 'SOC note 245', technique_ids: [], severity: 'medium', rationale: 'Synthetic CG-245 check' };
  assert.throws(() => h.create('author', { ...base, title: 'Known bad address', logic: { kind: 'auth.failed', match: 'all', conditions: [{ field: 'source_ip', operator: 'equals', value: '203.0.113.9' }] } }), /detection_rule_must_describe_behavior_not_only_indicators/);
  assert.throws(() => h.create('author', { ...base, title: 'APT28 password guessing', logic: { kind: 'auth.failed', match: 'all', conditions: [{ field: 'protocol', operator: 'equals', value: 'rdp' }] } }), /detection_rule_must_not_name_an_actor/);
  assert.equal(h.create('author', { ...base, title: 'RDP failures against the administrator account', logic: { kind: 'auth.failed', match: 'all', conditions: [{ field: 'protocol', operator: 'equals', value: 'rdp' }, { field: 'account', operator: 'equals', value: 'administrator' }] } }).status, 'draft');
});

test('CG-245 every shipped rule is behavior-based and attribution is recorded on a case without changing any alert', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const now = Date.parse('2026-11-20T10:00:00.000Z'); const d = new Domain(s, { clock: () => now });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'analyst-1', 'analyst-1', 'fixture-not-a-password-hash', 'analyst', new Date(now).toISOString());
  const v0 = d.behaviorBasis();
  assert.ok(v0.counts.rules >= 100); assert.equal(v0.counts.behavior, v0.counts.rules, JSON.stringify(v0.rules.filter(r => r.basis !== 'behavior')));
  assert.deepEqual([v0.separation.separated, v0.separation.alert_columns_with_attribution, v0.indicator_policy.automatic_block_from_feed], [true, [], false]);
  const src = d.createSource('analyst-1', { name: 'Synthetic CG-245', stale_seconds: 3600 });
  d.ingest('analyst-1', src.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 5 }, (_, i) => ({ event_id: `cg245-${i}`, kind: 'auth.failed', observed_at: new Date(now - 60000 + i * 1000).toISOString(), asset: { external_id: 'cg245-srv', hostname: 'CG245', os_family: 'linux', device_type: 'server', addresses: [] }, details: { account: 'root', source_ip: '198.51.100.45', protocol: 'ssh' } })) });
  const alert = s.get("SELECT * FROM alerts WHERE rule_id='CG-AUTH-FAILURES-5-IN-5M'"); const c = d.createCase('analyst-1', { title: 'CG-245 case', alert_ids: [alert.id] });
  const evidence = JSON.parse(alert.evidence_ids), before = s.all('SELECT * FROM alerts ORDER BY id');
  const input = { actor_name: 'Unknown SSH brute-force operator', actor_type: 'unknown', confidence: 'low', rationale: 'Same source address as a public report; not independently confirmed.', sources: [{ ref: 'https://example.org/report-245', published_at: '2026-11-01' }], evidence_event_ids: evidence.slice(0, 1) };
  assert.throws(() => d.recordAttribution('analyst-1', c.id, { ...input, sources: [] }), /attribution_requires_sources/);
  assert.throws(() => d.recordAttribution('analyst-1', c.id, { ...input, evidence_event_ids: ['not-in-case'] }), /attribution_evidence_must_belong_to_case_alerts/);
  assert.throws(() => d.recordAttribution('analyst-1', c.id, { ...input, sources: [{ ref: 'http://insecure.example/x' }] }), /must_be_https_or_report_id/);
  const a = d.recordAttribution('analyst-1', c.id, input);
  assert.equal(a.effect_on_detection, 'none');
  assert.deepEqual(s.all('SELECT * FROM alerts ORDER BY id'), before, 'attribution creates, suppresses and re-scores nothing');
  const v = d.behaviorBasis(); assert.deepEqual([v.counts.attributions, v.attributions[0].actor_name, v.attributions[0].confidence, v.cases[0].id], [1, input.actor_name, 'low', c.id]);
  assert.equal(s.get("SELECT COUNT(*) n FROM audit WHERE action='case.attribution_recorded' AND target=?", c.id).n, 1);
  assert.match(v.claim_ar, /لا يُنشئ تنبيهًا/);
});
