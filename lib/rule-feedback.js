// CG-253 Analyst feedback under governance. Every disposition (true positive, benign true positive, false positive or
// unknown) is kept with its history. Feedback teaches a rule only through a tuning proposal that cites dispositioned
// alerts and is decided by a different administrator; an approved proposal is a governed request that a detection
// engineer implements as a signed rule version or environment tuning (CG-111) or a knowledge package (CG-250). It does
// not change detection by itself. A global change needs false-positive evidence from at least two analysts on at least
// two assets; an asset-scoped change needs false-positive or benign evidence on that asset. One reply never removes a
// detection for everyone.
import { fail, object, text, choice } from './common.js';

export const GLOBAL_MIN = { false_positives: 3, analysts: 2, assets: 2 };
export const ACTIONS = ['exception-for-asset', 'threshold-review', 'logic-review', 'retirement-review'];

// rows: alert_dispositions joined with alerts (rule_id, asset_id, disposition, decided_by).
export function summarize(rows) {
  const by = new Map();
  for (const r of rows) {
    const x = by.get(r.rule_id) || { rule_id: r.rule_id, true_positive: 0, benign_true_positive: 0, false_positive: 0, unknown: 0, fp_analysts: new Set(), fp_assets: new Set(), analysts: new Set() };
    x[r.disposition.replace(/-/g, '_')]++; x.analysts.add(r.decided_by); if (r.disposition === 'false-positive') { x.fp_analysts.add(r.decided_by); if (r.asset_id) x.fp_assets.add(r.asset_id); }
    by.set(r.rule_id, x);
  }
  return [...by.values()].map(x => { const judged = x.true_positive + x.benign_true_positive + x.false_positive;
    return { rule_id: x.rule_id, true_positive: x.true_positive, benign_true_positive: x.benign_true_positive, false_positive: x.false_positive, unknown: x.unknown, analysts: x.analysts.size,
      false_positive_rate: judged ? Number((x.false_positive / judged).toFixed(3)) : null, fp_analysts: x.fp_analysts.size, fp_assets: x.fp_assets.size,
      global_change_eligible: x.false_positive >= GLOBAL_MIN.false_positives && x.fp_analysts.size >= GLOBAL_MIN.analysts && x.fp_assets.size >= GLOBAL_MIN.assets }; })
    .sort((a, b) => b.false_positive - a.false_positive || a.rule_id.localeCompare(b.rule_id));
}

// cited: dispositioned alerts the proposal cites [{alert_id, rule_id, asset_id, disposition, decided_by}].
export function assessProposal(input, cited) {
  object(input, ['rule_id', 'scope', 'asset_id', 'action', 'rationale', 'alert_ids'], 'rule_tuning');
  const p = { rule_id: text(input.rule_id, 'rule_tuning_rule', 100), scope: choice(input.scope, ['asset', 'global'], 'rule_tuning_scope'), asset_id: input.asset_id ? text(input.asset_id, 'rule_tuning_asset', 64) : null,
    action: choice(input.action, ACTIONS, 'rule_tuning_action'), rationale: text(input.rationale, 'rule_tuning_rationale', 2000) };
  fail(Array.isArray(input.alert_ids) && input.alert_ids.length >= 1 && input.alert_ids.length <= 100, 400, 'rule_tuning_requires_cited_alerts');
  fail(cited.length === new Set(input.alert_ids).size, 400, 'rule_tuning_cited_alerts_must_be_dispositioned');
  fail(cited.every(c => c.rule_id === p.rule_id), 400, 'rule_tuning_cited_alerts_must_be_of_the_rule');
  fail((p.scope === 'asset') === Boolean(p.asset_id), 400, 'rule_tuning_asset_scope_requires_asset_only');
  fail(p.scope === 'asset' || p.action !== 'exception-for-asset', 400, 'rule_tuning_exception_is_asset_scoped');
  const fps = cited.filter(c => c.disposition === 'false-positive'), benign = cited.filter(c => ['false-positive', 'benign-true-positive'].includes(c.disposition));
  const evidence = { cited: cited.length, false_positives: fps.length, benign_or_false: benign.length, analysts: new Set(fps.map(c => c.decided_by)).size, assets: new Set(fps.map(c => c.asset_id).filter(Boolean)).size, unknown: cited.filter(c => c.disposition === 'unknown').length };
  if (p.scope === 'global') fail(evidence.false_positives >= GLOBAL_MIN.false_positives && evidence.analysts >= GLOBAL_MIN.analysts && evidence.assets >= GLOBAL_MIN.assets, 409,
    `global_rule_change_needs_${GLOBAL_MIN.false_positives}_false_positives_from_${GLOBAL_MIN.analysts}_analysts_on_${GLOBAL_MIN.assets}_assets`);
  else fail(cited.every(c => c.asset_id === p.asset_id) && benign.length >= 1, 409, 'asset_rule_change_needs_benign_or_false_positive_evidence_on_that_asset');
  return { ...p, alert_ids: [...new Set(input.alert_ids)], evidence };
}
