// CG-248 Sequence-driven correlation with Sigma correlation semantics. Detection rests on several events joined by
// time and by the same asset, account, address or process, not on one event. Sigma correlation rules (SigmaHQ
// "Sigma Correlation Rules Specification", version 2.1.0, release date 2025-08-02) are translated into CyberGuard
// correlation rules (CG-161) only where the CyberGuard backend has the same semantics; anything else is refused with
// the exact reason instead of being approximated. The support matrix below is checked by conformance tests that run
// the translated rule on event sets whose expected Sigma result is known.
//
// Input is the JSON form of the Sigma documents (a YAML file converted to JSON). Base rules must use
// logsource.product "cyberguard" with category = a CyberGuard evidence kind, and field names that are CyberGuard
// evidence detail paths. Supported base detections: named selections of field (optionally |contains, |startswith,
// |endswith) to a value or, without modifier, a list of values; condition "<selection>" or "<sel> and <sel> ...".
import { fail } from './common.js';

export const SIGMA_SPEC = { name: 'Sigma Correlation Rules Specification', version: '2.1.0', release_date: '2025-08-02', url: 'https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md' };
export const SUPPORT = [
  { feature: 'type: event_count (gte, gt)', status: 'supported', how: 'one stage with a minimum count per group-by value inside the timespan' },
  { feature: 'type: value_count (gte, gt) with condition.field', status: 'supported', how: 'one stage with a minimum number of distinct values of the field' },
  { feature: 'type: temporal', status: 'supported', how: 'one stage per referenced rule, any order, all inside the timespan for the same group-by value' },
  { feature: 'type: temporal_ordered', status: 'supported', how: 'as temporal, and the stages must complete in the order of the rules list' },
  { feature: 'group-by (one field)', status: 'supported', how: 'the stage key; events of different groups never combine' },
  { feature: 'aliases', status: 'supported', how: 'a per-rule field becomes that stage\'s key' },
  { feature: 'timespan s, m, h, d up to 1 day', status: 'supported', how: 'window_seconds (60 s to 86400 s)' },
  { feature: 'generate', status: 'supported', how: 'recorded; referenced base rules are never run as stand-alone alerts by this import' },
  { feature: 'group-by with several fields', status: 'not-supported', how: 'CyberGuard joins on one key per stage' },
  { feature: 'no group-by', status: 'not-supported', how: 'a correlation must join events on an asset, account, address or process' },
  { feature: 'condition lt, lte, eq, neq', status: 'not-supported', how: 'the backend only fires when a minimum is reached' },
  { feature: 'type: value_sum, value_avg, value_percentile', status: 'not-supported', how: 'no numeric aggregation in the correlation backend' },
  { feature: 'timespan above 1 day', status: 'not-supported', how: 'window limited to 86400 s' },
  { feature: 'correlation of correlations (chaining)', status: 'not-supported', how: 'referenced rules must be base detection rules' },
];

const unsupported = reason => fail(false, 400, `sigma_not_supported: ${reason}`);
const SPAN = { s: 1, m: 60, h: 3600, d: 86400 };

// One Sigma base detection rule -> { kind, conditions }.
export function translateBaseRule(rule, kinds) {
  fail(rule && typeof rule === 'object' && typeof rule.name === 'string' && rule.name.length <= 100, 400, 'sigma_rule_requires_name');
  fail(rule.logsource?.product === 'cyberguard', 400, `sigma_rule_${rule.name}_logsource_must_be_cyberguard`);
  const kind = rule.logsource.category; fail(kinds.includes(kind), 400, `sigma_rule_${rule.name}_unknown_category`);
  const det = rule.detection; fail(det && typeof det === 'object' && typeof det.condition === 'string', 400, `sigma_rule_${rule.name}_requires_detection_condition`);
  const names = det.condition.split(/\s+and\s+/).map(x => x.trim());
  if (!names.every(n => /^[A-Za-z_][\w]*$/.test(n) && det[n] && typeof det[n] === 'object' && !Array.isArray(det[n]))) unsupported(`rule ${rule.name}: only "<selection>" or "<selection> and <selection>" conditions over mapping selections`);
  const conditions = names.flatMap(n => Object.entries(det[n]).map(([key, value]) => {
    const [field, ...mods] = key.split('|'); if (mods.length > 1) unsupported(`rule ${rule.name}: chained modifiers on ${field}`);
    const op = { undefined: 'equals', contains: 'contains', startswith: 'starts-with', endswith: 'ends-with' }[mods[0]]; if (!op) unsupported(`rule ${rule.name}: modifier ${mods[0]}`);
    if (Array.isArray(value)) { if (op !== 'equals') unsupported(`rule ${rule.name}: a list with modifier ${mods[0]}`); return { field, operator: 'in', value: value.map(String) }; }
    fail(['string', 'number', 'boolean'].includes(typeof value), 400, `sigma_rule_${rule.name}_invalid_value`); return { field, operator: op, value: String(value) };
  }));
  fail(conditions.length >= 1 && conditions.length <= 10, 400, `sigma_rule_${rule.name}_requires_1_to_10_fields`);
  return { kind, conditions };
}

// A Sigma correlation rule and its referenced base rules -> a CG-161 correlation definition (without samples).
export function translateCorrelation(doc, baseRules, kinds) {
  fail(doc && typeof doc === 'object' && typeof doc.title === 'string', 400, 'sigma_correlation_requires_title');
  const c = doc.correlation; fail(c && typeof c === 'object', 400, 'sigma_correlation_section_required');
  const type = c.type; if (['value_sum', 'value_avg', 'value_percentile'].includes(type)) unsupported(`type ${type}`);
  fail(['event_count', 'value_count', 'temporal', 'temporal_ordered'].includes(type), 400, 'sigma_unknown_correlation_type');
  fail(Array.isArray(c.rules) && c.rules.length >= 1 && c.rules.length <= 5, 400, 'sigma_correlation_requires_1_to_5_rules');
  const groupBy = c['group-by']; if (!Array.isArray(groupBy) || !groupBy.length) unsupported('no group-by'); if (groupBy.length > 1) unsupported('group-by with several fields');
  const m = /^(\d{1,5})([smhd])$/.exec(String(c.timespan ?? c.timeframe ?? '')); fail(m, 400, 'sigma_invalid_timespan');
  const window_seconds = Number(m[1]) * SPAN[m[2]]; if (window_seconds > 86400) unsupported('timespan above 1 day'); fail(window_seconds >= 60, 400, 'sigma_timespan_below_60_seconds');
  const byName = new Map(baseRules.map(r => [r.name, r]));
  const refs = c.rules.map(n => { const r = byName.get(n); if (!r) unsupported(`rule ${n} is not a supplied base rule (correlation chaining is not supported)`); return { name: n, ...translateBaseRule(r, kinds) }; });
  const alias = c.aliases?.[groupBy[0]] || null, keyFor = name => alias?.[name] || groupBy[0];
  let stages, threshold = null;
  if (type === 'event_count' || type === 'value_count') {
    fail(refs.length === 1, 400, `sigma_${type}_supports_one_rule_in_cyberguard`);
    const cond = c.condition || {}, ops = Object.keys(cond).filter(k => k !== 'field');
    if (ops.some(o => ['lt', 'lte', 'eq', 'neq'].includes(o))) unsupported(`condition ${ops.join(', ')}`);
    fail(ops.length === 1 && Number.isInteger(cond[ops[0]]) && cond[ops[0]] >= 0, 400, 'sigma_condition_requires_one_gte_or_gt');
    threshold = ops[0] === 'gt' ? cond.gt + 1 : cond.gte; fail(threshold >= 1, 400, 'sigma_threshold_below_one');
    if (type === 'value_count') { fail(typeof cond.field === 'string', 400, 'sigma_value_count_requires_field'); fail(threshold >= 2, 400, 'sigma_value_count_threshold_below_two'); }
    stages = [{ name: refs[0].name, kind: refs[0].kind, key: keyFor(refs[0].name), conditions: refs[0].conditions, ...(type === 'value_count' ? { distinct_field: cond.field, min_distinct: threshold } : { min_count: threshold }) }];
  } else {
    fail(refs.length >= 2, 400, 'sigma_temporal_requires_two_or_more_rules');
    stages = refs.map(r => ({ name: r.name, kind: r.kind, key: keyFor(r.name), conditions: r.conditions, min_count: 1 }));
  }
  return { title: doc.title, title_ar: doc.title_ar || null, severity: ({ informational: 'low', low: 'low', medium: 'medium', high: 'high', critical: 'critical' })[doc.level] || 'medium', window_seconds, ordered: type === 'temporal_ordered', allow_keys: [], stages,
    technique_ids: (doc.tags || []).filter(t => /^attack\.t\d{4}(\.\d{3})?$/i.test(t)).map(t => t.slice(7).toUpperCase()),
    sigma: { spec: SIGMA_SPEC.version, type, group_by: groupBy[0], aliases: alias, timespan: m[0], generate: c.generate === true, threshold } };
}
