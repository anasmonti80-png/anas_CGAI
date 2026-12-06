import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { MAPPINGS } from '../lib/attack-mapping.js';
import { loadChangeSet, proposeFromChangeSet, normalizePackage, effectiveMappings } from '../lib/knowledge-freshness.js';

test('CG-250 the ATT&CK change set comes from the official v16.1 and v20.0 bundles and turns revoked techniques into remaps', () => {
  const cs = loadChangeSet();
  assert.deepEqual([cs.from.version, cs.to.version, cs.to.released], ['16.1', '20.0', '2026-10-13']);
  assert.match(cs.to.source, /github\.com\/mitre\/cti\/tree\/ATT%26CK-v20\.0\//); assert.match(cs.to.sha256, /^[a-f0-9]{64}$/);
  const t = Object.fromEntries(cs.techniques.map(x => [x.id, x]));
  assert.deepEqual([t['T1562.001'].status, t['T1562.001'].revoked_by.id, t['T1562.008'].revoked_by.id, t['T1070.001'].revoked_by.id], ['revoked', 'T1685', 'T1685.002', 'T1685.005']);
  assert.deepEqual(cs.tactics.map(x => [x.id, x.previous_name, x.name]), [['TA0005', 'Defense Evasion', 'Stealth'], ['TA0112', null, 'Defense Impairment']]);
  assert.deepEqual([cs.data_model.to.data_sources_deprecated, cs.data_model.to.data_sources, cs.data_model.from.detection_strategies > 0, cs.data_model.to.detection_strategies > 0], [38, 38, false, true]);
  const p = proposeFromChangeSet(cs), revoked = new Set(cs.techniques.filter(x => x.status !== 'active').map(x => x.id));
  assert.equal(p.changes.length, MAPPINGS.filter(m => m.techniques.some(x => revoked.has(x))).length);
  assert.ok(p.changes.every(c => c.techniques_to.every(x => !revoked.has(x)) && c.tactics_to.includes('TA0112') && /revoked by T168/.test(c.reason)));
  const only = { rule: 'X', tactics: ['TA0005'], techniques: ['T1562.001'] }, mixed = { rule: 'Y', tactics: ['TA0005'], techniques: ['T1562.001', 'T1036'] };
  const [a, b] = proposeFromChangeSet(cs, [only, mixed]).changes;
  assert.deepEqual([a.techniques_to, a.tactics_to], [['T1685'], ['TA0112']], 'a rule whose only technique moved to Defense Impairment leaves Stealth');
  assert.deepEqual([b.techniques_to, b.tactics_to], [['T1685', 'T1036'], ['TA0005', 'TA0112']], 'Masquerading keeps the Stealth tactic');
});

test('CG-250 a package needs a dated notice and refuses to retire built-in detection logic', () => {
  const ids = { ruleIds: new Set(MAPPINGS.map(m => m.rule)), customRuleIds: new Set(['CG-CORR-C1']) }, rule = MAPPINGS[0].rule;
  const notice = { type: 'product-support', ref: 'Vendor end of support for an endpoint agent', published_at: '2026-11-30', summary: 'The agent no longer receives detection updates' };
  assert.throws(() => normalizePackage({ notice: { ...notice, published_at: 'soon' }, changes: [{ rule: 'CG-CORR-C1', action: 'retire', reason: 'x' }] }, ids), /knowledge_notice_requires_publication_date/);
  assert.throws(() => normalizePackage({ notice, changes: [{ rule, action: 'retire', reason: 'x' }] }, ids), /builtin_rule_retirement_requires_code_release/);
  assert.throws(() => normalizePackage({ notice, changes: [{ rule, action: 'remap', techniques_to: ['Defense Evasion'], tactics_to: ['TA0112'], reason: 'x' }] }, ids), /knowledge_change_invalid_techniques/);
  assert.throws(() => normalizePackage({ notice, changes: [{ rule: 'CG-NOT-A-RULE', action: 'remap', techniques_to: ['T1685'], tactics_to: ['TA0112'], reason: 'x' }] }, ids), /knowledge_change_unknown_rule/);
  assert.equal(normalizePackage({ notice, changes: [{ rule: 'CG-CORR-C1', action: 'retire', reason: 'Depends on the unsupported agent' }] }, ids).changes[0].action, 'retire');
  const eff = effectiveMappings([{ rule_id: rule, techniques: '["T1685"]', tactics: '["TA0112"]', retired: 0, package_id: 7 }]);
  assert.deepEqual([eff[0].techniques, eff[0].attack_basis, eff[1].attack_basis], [['T1685'], 'override', 'catalog']);
});

test('CG-250 a package is applied by a second administrator, keeps the previous state and rolls back newest first', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => Date.parse('2026-12-01T10:00:00.000Z') });
  for (const [u, role] of [['analyst', 'analyst'], ['admin1', 'admin'], ['admin2', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, '2026-12-01T10:00:00.000Z');
  let v = d.knowledgeFreshness(); const stale = v.counts.stale_rules;
  assert.deepEqual([v.catalog_attack_version, v.latest_known.version, v.major_versions_behind], ['16', '20.0', 4]); assert.ok(stale >= 1);
  assert.equal(v.tactic_names.TA0005, 'Stealth');
  const p1 = d.proposeKnowledgePackage('analyst', { from_attack_change_set: true });
  assert.deepEqual([p1.status, p1.notice.type, p1.notice.published_at, p1.impact.rules], ['proposed', 'attack-release', '2026-10-13', stale]);
  assert.ok(p1.impact.coverage.added.includes('T1685') && p1.impact.coverage.removed.includes('T1562.001'));
  assert.throws(() => d.applyKnowledgePackage('analyst', p1.id), /knowledge_package_apply_requires_admin/);
  const p0 = d.proposeKnowledgePackage('admin1', { from_attack_change_set: true });
  assert.throws(() => d.applyKnowledgePackage('admin1', p0.id), /knowledge_package_needs_second_person/);
  assert.equal(d.applyKnowledgePackage('admin1', p1.id).status, 'applied');
  v = d.knowledgeFreshness(); assert.deepEqual([v.counts.stale_rules, v.overridden_rules], [0, stale]);
  const rule = p1.changes[0].rule, second = { notice: { type: 'new-control', ref: 'New tamper protection control', published_at: '2026-11-20', summary: 'Adds a firewall tamper mapping' }, changes: [{ rule, action: 'remap', techniques_to: ['T1686'], tactics_to: ['TA0112'], reason: 'Map to the firewall impairment technique' }] };
  const p2 = d.proposeKnowledgePackage('analyst', second); assert.deepEqual(p2.changes[0].techniques_from, p1.changes[0].techniques_to, 'the second package starts from the applied state');
  d.applyKnowledgePackage('admin2', p2.id);
  assert.throws(() => d.rollbackKnowledgePackage('admin2', p1.id, { reason: 'x' }), new RegExp(`knowledge_package_roll_back_newer_first:${p2.id}`));
  d.rollbackKnowledgePackage('admin2', p2.id, { reason: 'Control not deployed yet' });
  assert.equal(s.get('SELECT techniques FROM knowledge_overrides WHERE rule_id=?', rule).techniques, JSON.stringify(p1.changes[0].techniques_to), 'rollback restores the exact previous override');
  d.rollbackKnowledgePackage('admin2', p1.id, { reason: 'Re-review against v20.1' });
  assert.equal(s.get('SELECT COUNT(*) n FROM knowledge_overrides').n, 0); assert.equal(d.knowledgeFreshness().counts.stale_rules, stale);
  assert.equal(s.get("SELECT COUNT(*) n FROM audit WHERE action LIKE 'knowledge.package_%'").n, 7);
});

test('CG-250 retiring a custom correlation rule stops it and rolling back restores it', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => Date.parse('2026-12-01T10:00:00.000Z') });
  for (const [u, role] of [['analyst', 'analyst'], ['admin1', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, '2026-12-01T10:00:00.000Z');
  const ev = (m, action, pid) => ({ kind: 'change.sensitive', observed_at: new Date(Date.UTC(2026, 10, 1, 8, m)).toISOString(), details: { category: 'service', action, process_id: pid } });
  const rules = [{ name: 'a', logsource: { product: 'cyberguard', category: 'change.sensitive' }, detection: { sel: { action: 'created' }, condition: 'sel' } }, { name: 'b', logsource: { product: 'cyberguard', category: 'change.sensitive' }, detection: { sel: { action: 'modified' }, condition: 'sel' } }];
  const r = d.importSigmaCorrelation('analyst', { correlation: { title: 'Process creates then modifies a service', correlation: { type: 'temporal_ordered', rules: ['a', 'b'], 'group-by': ['process_id'], timespan: '15m' } }, rules, samples: { malicious: [[ev(0, 'created', 'p'), ev(1, 'modified', 'p')]], benign: [[ev(0, 'created', 'p'), ev(1, 'modified', 'q')]] } }).rule;
  d.correlationRules.approve('admin1', r.row_id);
  const p = d.proposeKnowledgePackage('analyst', { notice: { type: 'product-support', ref: 'Service telemetry source retired', published_at: '2026-11-30', summary: 'The source of change.sensitive service events is end of support' }, changes: [{ rule: r.id, action: 'retire', reason: 'Its evidence source is no longer supported' }] });
  assert.deepEqual([p.changes[0].status_from, p.impact.retirements], ['active', 1]);
  d.applyKnowledgePackage('admin1', p.id); assert.equal(s.get('SELECT status FROM correlation_rules WHERE id=?', r.row_id).status, 'disabled');
  d.rollbackKnowledgePackage('admin1', p.id, { reason: 'Source support extended' }); assert.equal(s.get('SELECT status FROM correlation_rules WHERE id=?', r.row_id).status, 'active');
});
