// CG-250 Knowledge freshness and supersession. Detection knowledge changes when ATT&CK revokes or deprecates the
// techniques a rule is mapped to, when a product a rule depends on loses vendor support, or when a new control is
// issued. Each such notice becomes a package of rule changes (remap the techniques and tactics of a rule, or retire a
// custom correlation rule) with its date, its impact (rules, recent alerts, coverage before and after) and its expected
// result. A package is applied only by a second administrator, keeps the exact previous state, and is rolled back
// newest first. Built-in rules are never retired from here: removing built-in detection logic needs a code release.
// The ATT&CK change set is produced from the official STIX bundles by scripts/attack-change-set.js.
import fs from 'node:fs';
import { fail, object, text, choice } from './common.js';
import { MAPPINGS, ATTACK_VERSION, TACTICS } from './attack-mapping.js';

export const CHANGE_SET_FILE = new URL('../docs/knowledge/attack-v16.1-to-v20.0.json', import.meta.url);
export const loadChangeSet = (file = CHANGE_SET_FILE) => JSON.parse(fs.readFileSync(file, 'utf8'));
export const NOTICE_TYPES = ['attack-release', 'product-support', 'new-control'];
const TID = /^(T1\d{3}(\.\d{3})?|AML\.T\d{4}(\.\d{3})?)$/, TA = /^TA\d{4}$/;

// Proposed remaps for every rule mapped to a technique the change set revokes or deprecates.
export function proposeFromChangeSet(cs, mappings = MAPPINGS) {
  const gone = new Map(cs.techniques.filter(t => t.status !== 'active').map(t => [t.id, t])), renamed = new Map(cs.tactics.filter(t => t.previous_name).map(t => [t.id, t]));
  const changes = [];
  for (const m of mappings) {
    const hit = m.techniques.filter(t => gone.has(t)); if (!hit.length) continue;
    const to = [...new Set(m.techniques.flatMap(t => gone.get(t)?.revoked_by ? [gone.get(t).revoked_by.id] : gone.has(t) ? [] : [t]))];
    const added = [...new Set(hit.flatMap(t => gone.get(t).revoked_by?.tactics || []))], allReplaced = m.techniques.every(t => gone.has(t));
    const tactics = [...new Set([...m.tactics.filter(x => !(allReplaced && x === 'TA0005' && added.length && !added.includes('TA0005'))), ...added])];
    changes.push({ rule: m.rule, action: 'remap', techniques_from: m.techniques, techniques_to: to, tactics_from: m.tactics, tactics_to: tactics,
      reason: hit.map(t => { const g = gone.get(t); return g.revoked_by ? `${t} ${g.name} revoked by ${g.revoked_by.id} ${g.revoked_by.name} in ATT&CK ${cs.to.version}` : `${t} ${g.name} ${g.status} in ATT&CK ${cs.to.version}`; }).join('; ') });
  }
  return { notice: { type: 'attack-release', ref: `ATT&CK Enterprise ${cs.to.version}`, published_at: cs.to.released, source: cs.to.source, sha256: cs.to.sha256,
    summary: `${cs.techniques.filter(t => t.status !== 'active').length} mapped techniques revoked or deprecated; tactics renamed or added: ${cs.tactics.map(t => `${t.id} ${t.previous_name ? `${t.previous_name} -> ` : 'new '}${t.name}`).join(', ')}` }, changes };
}

export function normalizePackage(input, { ruleIds, customRuleIds }) {
  object(input, ['notice', 'changes'], 'knowledge_package'); object(input.notice, ['type', 'ref', 'published_at', 'summary', 'source', 'sha256'], 'knowledge_notice');
  const n = input.notice, published = String(n.published_at || '');
  fail(/^\d{4}-\d{2}-\d{2}/.test(published) && Number.isFinite(Date.parse(published)), 400, 'knowledge_notice_requires_publication_date');
  const notice = { type: choice(n.type, NOTICE_TYPES, 'knowledge_notice_type'), ref: text(n.ref, 'knowledge_notice_ref', 300), published_at: published.slice(0, 10), summary: text(n.summary, 'knowledge_notice_summary', 2000), source: n.source ? text(n.source, 'knowledge_notice_source', 500) : null, sha256: n.sha256 ? text(n.sha256, 'knowledge_notice_sha256', 64) : null };
  fail(Array.isArray(input.changes) && input.changes.length >= 1 && input.changes.length <= 200, 400, 'knowledge_package_requires_1_to_200_changes');
  const seen = new Set();
  const changes = input.changes.map((c, i) => {
    object(c, ['rule', 'action', 'techniques_from', 'techniques_to', 'tactics_from', 'tactics_to', 'reason'], `knowledge_change_${i}`);
    const rule = text(c.rule, 'knowledge_change_rule', 100), action = choice(c.action, ['remap', 'retire'], 'knowledge_change_action'), reason = text(c.reason, 'knowledge_change_reason', 1000);
    fail(!seen.has(rule), 400, `knowledge_change_duplicate_rule:${rule}`); seen.add(rule);
    if (action === 'retire') { fail(customRuleIds.has(rule), 409, `builtin_rule_retirement_requires_code_release:${rule}`); return { rule, action, reason }; }
    fail(ruleIds.has(rule), 404, `knowledge_change_unknown_rule:${rule}`);
    fail(Array.isArray(c.techniques_to) && c.techniques_to.length >= 1 && c.techniques_to.length <= 20 && c.techniques_to.every(t => TID.test(t)), 400, `knowledge_change_invalid_techniques:${rule}`);
    fail(Array.isArray(c.tactics_to) && c.tactics_to.length >= 1 && c.tactics_to.length <= 10 && c.tactics_to.every(t => TA.test(t)), 400, `knowledge_change_invalid_tactics:${rule}`);
    return { rule, action, techniques_to: [...new Set(c.techniques_to)], tactics_to: [...new Set(c.tactics_to)], reason };
  });
  return { notice, changes };
}

// Effective mapping: the code catalog with applied overrides on top.
export function effectiveMappings(overrides, mappings = MAPPINGS) {
  const o = new Map(overrides.map(r => [r.rule_id, r]));
  return mappings.map(m => { const x = o.get(m.rule); return x && !x.retired ? { ...m, techniques: JSON.parse(x.techniques), tactics: JSON.parse(x.tactics), knowledge_package: x.package_id, attack_basis: 'override' } : { ...m, attack_basis: 'catalog' }; });
}

export const RULE_TACTIC_NAMES = (cs) => ({ ...TACTICS, ...Object.fromEntries(cs.tactics.map(t => [t.id, t.name])) });
export { ATTACK_VERSION };
