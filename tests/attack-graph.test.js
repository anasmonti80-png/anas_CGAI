import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { buildAttackGraph, techniqueProfile } from '../lib/attack-graph.js';
import { MAPPINGS, ATTACK_VERSION, navigatorLayer } from '../lib/attack-mapping.js';
import { MAP } from '../lib/control-traceability.js';

const NOW = Date.parse('2026-12-01T00:00:00Z');
const trace = (over = {}) => MAP.map(r => ({ ...r, evidence: { enforced: 0, assets_reporting: 0 }, status: 'untested', gap: 'never-validated', validation: null, ...(over[`${r.technique}:${r.control}`] || {}) }));

test('CG-243 the graph links every mapped rule and control to known nodes with the ATT&CK version', () => {
  const g = buildAttackGraph({ trace: trace() });
  assert.deepEqual([g.integrity.valid, g.integrity.dangling_edges, g.attack_version, navigatorLayer([]).versions.attack], [true, 0, ATTACK_VERSION, ATTACK_VERSION]);
  for (const m of MAPPINGS) for (const t of m.techniques) assert.ok(g.edges.some(e => e.from === `rule:${m.rule}` && e.rel === 'detects' && e.to === `technique:${t}`), `${m.rule} -> ${t}`);
  for (const r of MAP) assert.ok(g.edges.some(e => e.from === `control:${r.control}` && e.rel === 'prevents' && e.to === `technique:${r.technique}`));
  assert.ok(g.nodes.filter(n => n.type === 'technique' && !n.attack_id.startsWith('AML.')).every(n => n.attack_version === ATTACK_VERSION));
  assert.ok(g.nodes.filter(n => n.attack_id?.startsWith('AML.')).every(n => n.attack_version === 'ATLAS'));
});

test('CG-243 a technique profile joins stages, rules, D3FEND, controls, mitigations, assets, response and tests, and lists gaps', () => {
  const tr = trace({ 'T1486:edr': { evidence: { enforced: 3, assets_reporting: 4 }, status: 'tested', gap: null, validation: { result: 'passed', at: '2026-11-20T00:00:00Z', fresh: true, evidence_ref: 'fixture-lab-run' } } });
  const g = buildAttackGraph({ trace: tr, alerts: [{ rule_id: 'CG-RANSOMWARE-SIGNALS-226', asset_ref: 'fixture-fs-01', hostname: 'FS-01', count: 2, last_at: '2026-11-30T00:00:00Z' }, { rule_id: 'CG-UNKNOWN-RULE', asset_ref: 'x', hostname: null, count: 1, last_at: '2026-11-30T00:00:00Z' }] });
  const p = techniqueProfile(g, 'T1486');
  assert.ok(p.stages_from_rules.includes('Impact'));
  assert.ok(['CG-RAN-005', 'CG-RANSOMWARE-SIGNALS-226'].every(r => p.detections.some(d => d.rule === r)));
  assert.ok(p.detections.every(d => d.success_tests.length && d.response && d.sensors.length));
  assert.ok(p.d3fend.detect.length && p.d3fend.respond.includes('D3-NI'));
  const edr = p.controls.find(c => c.control === 'edr');
  assert.deepEqual([edr.status, edr.enforced_on, edr.mitigations, edr.tests[0].result], ['tested', 3, ['M1040'], 'passed']);
  assert.deepEqual(p.affected_assets, [{ asset_ref: 'fixture-fs-01', label: 'FS-01', via_rule: 'CG-RANSOMWARE-SIGNALS-226', alerts: 2, last_at: '2026-11-30T00:00:00Z' }]);
  assert.deepEqual([p.gaps, p.coverage], [[], 'complete']);
  const bare = techniqueProfile(buildAttackGraph({ trace: trace() }), 'T1486');
  assert.deepEqual(bare.gaps, ['no-control-enforced', 'no-control-tested']);
  const noControl = techniqueProfile(g, 'T1110');
  assert.ok(noControl.gaps.includes('no-preventive-control-mapped'));
  assert.equal(techniqueProfile(g, 'T9999'), null);
});

test('CG-243 the domain builds the graph from live alerts and control traceability', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'EDR', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'kg-1', kind: 'endpoint.ransomware_signals', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'signals:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: JSON.parse(fs.readFileSync(new URL('./fixtures/ransomware-signals/windows.json', import.meta.url), 'utf8')) }] });
  assert.ok(s.get("SELECT COUNT(*) n FROM alerts WHERE rule_id='CG-RANSOMWARE-SIGNALS-226'").n >= 1);
  const all = d.attackKnowledgeGraph();
  assert.equal(all.integrity.valid, true); assert.ok(all.counts.techniques >= 50 && all.counts.assets >= 1);
  const top = all.techniques.find(x => x.attack_id === 'T1486'); assert.ok(top.affected_assets >= 1);
  const p = d.attackKnowledgeGraph('T1486'); assert.ok(p.affected_assets.length >= 1); assert.equal(p.attack_version, ATTACK_VERSION);
  assert.throws(() => d.attackKnowledgeGraph('T9999'), /technique_not_in_graph/);
  assert.match(all.claim_ar, /نموذج معرفة واحد/); assert.equal(all.execution_allowed, false);
});
