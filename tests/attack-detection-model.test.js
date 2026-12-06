import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain, evidenceKinds } from '../lib/domain.js';
import { parseDetectionModel, ruleCoverage, DC_KINDS } from '../lib/attack-detection-model.js';

const ref = (type, n, extId, extra = {}) => ({ type, id: `${type}--0000000${n}`, ...(extId ? { external_references: [{ source_name: 'mitre-attack', external_id: extId }] } : {}), ...extra });
const tech = ref('attack-pattern', 1, 'T1110.001', { name: 'Password Guessing' }), gone = ref('attack-pattern', 2, 'T1562.001', { name: 'Disable or Modify Tools', revoked: true });
const ds = ref('x-mitre-data-source', 3, 'DS0002', { name: 'User Account', x_mitre_deprecated: true });
const dc = ref('x-mitre-data-component', 4, 'DC0002', { name: 'User Account Authentication', x_mitre_data_source_ref: ds.id });
const an = ref('x-mitre-analytic', 5, 'AN1', { x_mitre_platforms: ['Windows'], x_mitre_log_source_references: [{ x_mitre_data_component_ref: dc.id, name: 'WinEventLog:Security', channel: 'EventCode=4625' }], x_mitre_mutable_elements: [{ field: 'TimeWindow' }] });
const an2 = ref('x-mitre-analytic', 6, 'AN2', { x_mitre_deprecated: true, x_mitre_log_source_references: [] });
const det = ref('x-mitre-detection-strategy', 7, 'DET1', { name: 'Password guessing by failure correlation', x_mitre_analytic_refs: [an.id, an2.id] });
const rel = (n, s, t) => ref('relationship', n, null, { relationship_type: 'detects', source_ref: s, target_ref: t });

test('CG-251 the v18+ Detection Strategy model is used whenever present, and deprecated Data Sources are never the basis', () => {
  const m = parseDetectionModel([tech, gone, ds, dc, an, an2, det, rel(8, det.id, tech.id), rel(9, dc.id, tech.id), rel(10, det.id, gone.id)]);
  assert.equal(m.schema, 'detection-strategies');
  assert.deepEqual(m.warnings, ['legacy_data_component_detects_ignored_detection_strategies_present', 'data_sources_deprecated_not_used_as_basis']);
  assert.deepEqual(m.techniques.map(t => t.technique), ['T1110.001'], 'a revoked technique is skipped');
  const s = m.techniques[0].strategies[0];
  assert.deepEqual([s.id, s.analytics.map(a => a.id), s.analytics[0].log_sources[0], s.analytics[0].mutable_elements, m.techniques[0].legacy_data_components], ['DET1', ['AN1'], { data_component: { id: 'DC0002', name: 'User Account Authentication' }, name: 'WinEventLog:Security', channel: 'EventCode=4625' }, ['TimeWindow'], []]);
});

test('CG-251 a bundle without Detection Strategies is read through Data Components and flagged as legacy', () => {
  const m = parseDetectionModel([tech, { ...ds, x_mitre_deprecated: false }, dc, rel(9, dc.id, tech.id)]);
  assert.deepEqual([m.schema, m.warnings], ['legacy-data-components', ['legacy_model_only_no_detection_strategies']]);
  assert.deepEqual(m.techniques[0].legacy_data_components, [{ id: 'DC0002', name: 'User Account Authentication', data_source: { id: 'DS0002', name: 'User Account', deprecated: false } }]);
  assert.throws(() => parseDetectionModel([]), /attack_bundle_requires_objects/);
});

test('CG-251 the shipped v20.0 model matches its source, the collection map names real data components and kinds, and rules are graded', t => {
  const m = JSON.parse(fs.readFileSync(new URL('../docs/knowledge/attack-v20.0-detections.json', import.meta.url), 'utf8'));
  assert.deepEqual([m.attack.version, m.attack.released, m.schema, m.data_sources], ['20.0', '2026-10-13', 'detection-strategies', { total: 38, deprecated: 38 }]);
  assert.match(m.attack.sha256, /^[a-f0-9]{64}$/); assert.ok(m.warnings.includes('data_sources_deprecated_not_used_as_basis'));
  for (const [id, x] of Object.entries(DC_KINDS)) { assert.equal(m.data_components[id], x.name, `${id} is ${x.name} in ATT&CK 20.0`); assert.ok(x.kinds.every(k => evidenceKinds.includes(k)), `${id} kinds are CyberGuard evidence kinds`); }
  const guess = m.techniques.find(x => x.technique === 'T1110.001'); assert.ok(guess.strategies.length && guess.strategies[0].analytics.every(a => /^AN\d{4}$/.test(a.id)));
  assert.ok(['T1685', 'T1686', 'T1685.002'].every(x => m.techniques.some(y => y.technique === x && y.strategies.length)), 'replacements from the change set carry their strategies');
  const cov = ruleCoverage([{ rule: 'R', techniques: ['T1110.001'], sensor_kinds: ['auth.failed'] }, { rule: 'S', techniques: ['T1110.001'], sensor_kinds: ['log.batch'] }, { rule: 'Q', techniques: ['T1562.001'], sensor_kinds: [] }], m);
  assert.deepEqual(cov.map(c => c.status), ['rule-reads-a-required-component', 'component-collected-not-read-by-rule', 'no-detection-strategy']);
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {}); const v = d.attackDetectionModel();
  assert.equal(v.rules.find(r => r.rule === 'CG-AUTH-FAILURES-5-IN-5M').status, 'rule-reads-a-required-component');
  assert.ok(v.counts.techniques_without_strategies.some(x => x.technique === 'T1562.001' && /revoked in ATT&CK 20.0 by T1685/.test(x.reason)));
});

test('CG-251 applying the CG-250 remap package moves rules onto techniques that have detection strategies', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => Date.parse('2026-12-01T10:00:00.000Z') });
  for (const [u, role] of [['analyst', 'analyst'], ['admin1', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, '2026-12-01T10:00:00.000Z');
  const before = d.attackDetectionModel().counts; d.applyKnowledgePackage('admin1', d.proposeKnowledgePackage('analyst', { from_attack_change_set: true }).id);
  const after = d.attackDetectionModel().counts;
  assert.ok(before.techniques_without_strategies.some(x => /revoked/.test(x.reason))); assert.ok(!after.techniques_without_strategies.some(x => /revoked/.test(x.reason)));
  assert.ok(after.no_detection_strategy < before.no_detection_strategy);
});
