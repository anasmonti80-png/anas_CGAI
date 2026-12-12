import { choice, fail, integer, object, text } from './common.js';

export function normalizeProtectionImpact(value) {
  const input=object(value,['policy_ref','last_known_good_ref','reviewed_alerts','false_positives','incidents','limits','evidence_ref'],'protection_impact');
  const reviewed_alerts=integer(input.reviewed_alerts,0,10000000,'impact_reviewed_alerts');
  const false_positives=integer(input.false_positives,0,reviewed_alerts,'impact_false_positives');
  fail(Array.isArray(input.incidents)&&input.incidents.length<=200,400,'invalid_impact_incidents');
  const incidents=input.incidents.map((entry,index)=>{
    const incident=object(entry,['incident_ref','attribution','restore_minutes'],`impact_incident_${index}`);
    return {incident_ref:text(incident.incident_ref,'impact_incident_ref',200),
      attribution:choice(incident.attribution,['confirmed-policy','pending','unrelated'],'impact_attribution'),
      restore_minutes:incident.restore_minutes==null?null:integer(incident.restore_minutes,0,525600,'impact_restore_minutes')};
  });
  fail(new Set(incidents.map(incident=>incident.incident_ref)).size===incidents.length,400,'duplicate_impact_incident');
  const limits=object(input.limits,['min_reviewed_alerts','max_false_positive_percent','max_policy_incidents','max_restore_median_minutes','max_p95_delta_ms'],'protection_impact_limits');
  return {policy_ref:text(input.policy_ref,'impact_policy_ref',200),
    last_known_good_ref:text(input.last_known_good_ref,'impact_last_known_good_ref',200,true),
    evidence_ref:text(input.evidence_ref,'impact_evidence_ref',300),reviewed_alerts,false_positives,incidents,
    limits:{
      min_reviewed_alerts:integer(limits.min_reviewed_alerts,1,10000000,'impact_min_reviewed_alerts'),
      max_false_positive_percent:integer(limits.max_false_positive_percent,0,100,'impact_max_false_positive_percent'),
      max_policy_incidents:integer(limits.max_policy_incidents,0,200,'impact_max_policy_incidents'),
      max_restore_median_minutes:integer(limits.max_restore_median_minutes,0,525600,'impact_max_restore_median_minutes'),
      max_p95_delta_ms:integer(limits.max_p95_delta_ms,0,3600000,'impact_max_p95_delta_ms'),
    }};
}

export function assessProtectionImpact(observation, p95DeltaMs) {
  if(!observation)return null;
  const {reviewed_alerts,false_positives,incidents,limits}=observation;
  const confirmed=incidents.filter(incident=>incident.attribution==='confirmed-policy');
  const restore=confirmed.map(incident=>incident.restore_minutes).filter(value=>value!==null).sort((a,b)=>a-b);
  const middle=Math.floor(restore.length/2);
  const restoreMedian=!restore.length?null:restore.length%2?restore[middle]:(restore[middle-1]+restore[middle])/2;
  const falsePositivePercent=reviewed_alerts?100*false_positives/reviewed_alerts:null;
  const exceeds=[];
  const insufficient=[];
  if(reviewed_alerts<limits.min_reviewed_alerts)insufficient.push('triage-sample');
  else if(falsePositivePercent>limits.max_false_positive_percent)exceeds.push('false-positives');
  if(confirmed.length>limits.max_policy_incidents)exceeds.push('policy-incidents');
  if(restoreMedian!==null&&restoreMedian>limits.max_restore_median_minutes)exceeds.push('restore-time');
  if(restore.length<confirmed.length || incidents.some(incident=>incident.attribution==='pending'))insufficient.push('incident-review');
  if(p95DeltaMs===null)insufficient.push('latency');
  else if(p95DeltaMs>limits.max_p95_delta_ms)exceeds.push('latency');
  return {policy_ref:observation.policy_ref,evidence_ref:observation.evidence_ref,
    reviewed_alerts,false_positives,false_positive_percent:falsePositivePercent,policy_incidents:confirmed.length,
    restore_median_minutes:restoreMedian,restore_samples:restore.length,p95_delta_ms:p95DeltaMs,
    state:exceeds.length?'hold':insufficient.length?'insufficient-evidence':'within-budget',exceeds,insufficient,
    rollback_candidate_ref:exceeds.length?observation.last_known_good_ref:null,rollback_executed:false};
}
