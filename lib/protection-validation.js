import { choice, fail, integer, object, text } from './common.js';
import { assessProtectionImpact, normalizeProtectionImpact } from './protection-impact.js';

export function normalizeProtectionCheck(value, technique) {
  fail(technique === 'log-analysis',400,'protection_check_requires_log_analysis');
  const input=object(value,['control','mode','event_state','event_ref','decision','decision_ref','performance','impact'],'protection_check');
  const control=choice(input.control,['asr','cfa','ids','firewall','waf'],'protection_check_control');
  const mode=choice(input.mode,['audit','block','unknown'],'protection_check_mode');
  const event_state=choice(input.event_state,['observed','missing','unknown'],'protection_check_event_state');
  const event_ref=text(input.event_ref,'protection_event_ref',300,true);
  const decision=choice(input.decision,['blocked','allowed','unknown'],'protection_check_decision');
  const decision_ref=text(input.decision_ref,'protection_decision_ref',300,true);
  fail(event_state !== 'observed' || event_ref,400,'protection_check_event_evidence_required');
  fail(decision === 'unknown' || decision_ref,400,'protection_check_decision_evidence_required');
  fail(decision !== 'blocked' || mode === 'block',400,'protection_check_block_requires_block_mode');
  const sample=input.performance == null ? null : object(input.performance,
    ['baseline_p95_ms','during_p95_ms','sample_count','evidence_ref'],'protection_performance');
  const performance=sample ? {
    baseline_p95_ms:integer(sample.baseline_p95_ms,0,3600000,'baseline_p95_ms'),
    during_p95_ms:integer(sample.during_p95_ms,0,3600000,'during_p95_ms'),
    sample_count:integer(sample.sample_count,1,10000000,'protection_sample_count'),
    evidence_ref:text(sample.evidence_ref,'protection_performance_ref',300),
  } : null;
  return {control,mode,event_state,event_ref,decision,decision_ref,performance,
    ...(input.impact==null?{}:{impact:normalizeProtectionImpact(input.impact)})};
}

export function protectionValidationResults(plans, now) {
  const items=[];
  for(const plan of plans) {
    if(plan.tier !== 'passive' || plan.status !== 'approved' || !plan.authorization_ref || !plan.approved_by ||
      !['lab','staging'].includes(plan.environment) || plan.targets.networks.length) continue;
    for(const run of plan.runs) {
      if(run.compliance !== 'within-plan' || run.ended_at > now) continue;
      for(const result of run.results) {
        const check=result.protection_check;
        if(!check || !plan.targets.asset_refs.includes(result.target_ref)) continue;
        const p95_delta_ms=check.performance ? check.performance.during_p95_ms-check.performance.baseline_p95_ms : null;
        const {impact,...record}=check;
        items.push({...record,plan_id:plan.plan_id,run_id:run.run_id,environment:plan.environment,
          target_ref:result.target_ref,ended_at:run.ended_at,review_outcome:result.outcome,
          p95_delta_ms,impact_budget:assessProtectionImpact(impact,p95_delta_ms)});
      }
    }
  }
  return items.sort((a,b)=>b.ended_at.localeCompare(a.ended_at) || a.run_id.localeCompare(b.run_id));
}
