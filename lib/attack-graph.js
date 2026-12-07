// CG-243 Attack pattern knowledge graph. One model links, for every threat technique, the ATT&CK tactics (attack stages)
// its detection rules are mapped to, the technique with the ATT&CK version the mapping targets, the CyberGuard detection rules and their sensors, the
// D3FEND detect and respond techniques, the preventive controls and the ATT&CK mitigations behind them (CG-235), the
// verified control state, the assets on which the technique was actually alerted, the response guidance and the test
// evidence: the success test for each rule and the latest validation run for each control (CG-236). The graph is built
// from the code's own catalogs and live records, every edge is checked to point at a known node, and each technique
// reports its gaps (no detection, no preventive control, control not enforced, control untested).
import { MAPPINGS, TECHNIQUES, TACTICS, D3FEND, ATTACK_VERSION } from './attack-mapping.js';

const name = t => (typeof TECHNIQUES[t] === 'string' ? TECHNIQUES[t] : TECHNIQUES[t]?.name) || null;

// alerts: [{rule_id, asset_ref, hostname, count, last_at}]; trace: CG-235 rows.
export function buildAttackGraph({ alerts = [], trace = [] } = {}) {
  const nodes = new Map(), edges = [], node = (id, type, label, extra = {}) => { if (!nodes.has(id)) nodes.set(id, { id, type, label, ...extra }); return id; }, edge = (from, rel, to) => edges.push({ from, rel, to });
  for (const m of MAPPINGS) {
    const rule = node(`rule:${m.rule}`, 'detection-rule', m.use_case, { label_ar: m.use_case_ar, category: m.category, sensor: m.sensor, analytic: m.analytic });
    if (m.response) edge(rule, 'responds-with', node(`response:${m.rule}`, 'response', m.response));
    if (m.test) edge(node(`test:${m.test}`, 'test', m.test.split(': ').slice(1).join(': ') || m.test, { file: m.test.split(': ')[0], kind: 'success-test' }), 'verifies', rule);
    for (const k of m.sensor_kinds) edge(rule, 'reads', node(`sensor:${k}`, 'sensor', k));
    for (const t of m.techniques) {
      const tech = node(`technique:${t}`, 'technique', name(t), { attack_id: t, attack_version: t.startsWith('AML.') ? 'ATLAS' : ATTACK_VERSION });
      edge(rule, 'detects', tech);
      for (const ta of m.tactics) edge(node(`tactic:${ta}`, 'tactic', TACTICS[ta] || ta, { stage: TACTICS[ta] || ta }), 'contains', tech);
      for (const d of m.d3fend_detect) edge(node(`d3fend:${d}`, 'd3fend', D3FEND[d] || d), 'detects', tech);
      for (const d of m.d3fend_respond) edge(node(`d3fend:${d}`, 'd3fend', D3FEND[d] || d), 'responds-to', tech);
    }
  }
  for (const r of trace) {
    const tech = node(`technique:${r.technique}`, 'technique', name(r.technique), { attack_id: r.technique, attack_version: ATTACK_VERSION });
    const ctrl = node(`control:${r.control}`, 'control', r.control), mit = node(`mitigation:${r.mitigation}`, 'mitigation', r.mitigation, { source_ref: r.source_ref });
    edge(ctrl, 'prevents', tech); edge(mit, 'justifies', ctrl);
    nodes.get(ctrl).trace = [...(nodes.get(ctrl).trace || []), { technique: r.technique, status: r.status, gap: r.gap, enforced: r.evidence.enforced, assets_reporting: r.evidence.assets_reporting, owner_role: r.owner_role, remediation: r.remediation }];
    if (r.validation) edge(node(`validation:${r.control}:${r.technique}`, 'test', `${r.control} validation`, { kind: 'validation-run', result: r.validation.result, at: r.validation.at, fresh: r.validation.fresh, evidence_ref: r.validation.evidence_ref }), 'verifies', ctrl);
  }
  for (const a of alerts) {
    const m = MAPPINGS.find(x => x.rule === a.rule_id) || MAPPINGS.find(x => x.rule.endsWith('*') && a.rule_id.startsWith(x.rule.slice(0, -1)));
    if (!m) continue;
    const asset = node(`asset:${a.asset_ref}`, 'asset', a.hostname || a.asset_ref, { asset_ref: a.asset_ref });
    for (const t of m.techniques) edges.push({ from: asset, rel: 'affected-by', to: `technique:${t}`, via_rule: m.rule, alerts: a.count, last_at: a.last_at });
  }
  const dangling = edges.filter(e => !nodes.has(e.from) || !nodes.has(e.to));
  return { attack_version: ATTACK_VERSION, nodes: [...nodes.values()], edges, integrity: { nodes: nodes.size, edges: edges.length, dangling_edges: dangling.length, valid: dangling.length === 0 } };
}

export function techniqueProfile(graph, attackId) {
  const id = `technique:${attackId}`, n = graph.nodes.find(x => x.id === id); if (!n) return null;
  const get = nid => graph.nodes.find(x => x.id === nid), into = rel => graph.edges.filter(e => e.to === id && e.rel === rel);
  const rules = into('detects').map(e => get(e.from)).filter(x => x.type === 'detection-rule');
  const ruleIds = new Set(rules.map(r => r.id)), testsFor = nid => graph.edges.filter(e => e.to === nid && e.rel === 'verifies').map(e => get(e.from));
  const controls = into('prevents').map(e => { const c = get(e.from), t = (c.trace || []).find(x => x.technique === attackId); return { control: c.label, status: t?.status || null, gap: t?.gap || null, enforced_on: t?.enforced ?? 0, owner_role: t?.owner_role || null, remediation: t?.remediation || null, mitigations: graph.edges.filter(x => x.to === c.id && x.rel === 'justifies').map(x => get(x.from).label), tests: testsFor(c.id).map(x => ({ result: x.result, at: x.at, fresh: x.fresh })) }; });
  const assets = into('affected-by').map(e => ({ asset_ref: get(e.from).asset_ref, label: get(e.from).label, via_rule: e.via_rule, alerts: e.alerts, last_at: e.last_at }));
  const gaps = [...(!rules.length ? ['no-detection-rule'] : []), ...(!controls.length ? ['no-preventive-control-mapped'] : []), ...(controls.length && !controls.some(c => c.enforced_on > 0) ? ['no-control-enforced'] : []), ...(controls.length && !controls.some(c => c.status === 'tested') ? ['no-control-tested'] : []), ...(rules.some(r => !testsFor(r.id).length) ? ['rule-without-success-test'] : [])];
  return { attack_id: attackId, name: n.label, attack_version: n.attack_version,
    stages_from_rules: graph.edges.filter(e => e.to === id && e.rel === 'contains').map(e => get(e.from).stage).filter((v, i, a) => a.indexOf(v) === i),
    detections: rules.map(r => ({ rule: r.id.slice(5), use_case: r.label, use_case_ar: r.label_ar, sensors: graph.edges.filter(e => e.from === r.id && e.rel === 'reads').map(e => get(e.to).label), response: graph.edges.filter(e => e.from === r.id && e.rel === 'responds-with').map(e => get(e.to).label)[0] || null, success_tests: testsFor(r.id).map(t => t.label) })),
    d3fend: { detect: into('detects').map(e => get(e.from)).filter(x => x.type === 'd3fend').map(x => x.id.slice(7)).filter((v, i, a) => a.indexOf(v) === i), respond: into('responds-to').map(e => get(e.from).id.slice(7)).filter((v, i, a) => a.indexOf(v) === i) },
    controls, affected_assets: assets, gaps, coverage: gaps.length ? 'partial' : 'complete', rule_count: ruleIds.size };
}
