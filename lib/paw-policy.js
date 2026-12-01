// CG-190: read-only privileged administrative workstation policy evidence.
// Source-reported policy evaluation is not a Conditional Access decision or a grant.
import { object, text, choice, fail, timestamp } from './common.js';
function ref(v,n,optional=false){const x=text(v,n,180,optional);if(x==null)return null;fail(/^[A-Za-z0-9][A-Za-z0-9._:@/-]*$/.test(x),400,'invalid_paw_evidence_reference');return x;}
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
export function normalizePawAssessment(d,target,at,now){
  object(d,['session_ref','policy_ref','environment','identity','device','outcome','outcome_evidence_ref','exception'],'paw_assessment');
  const session_ref=ref(d.session_ref,'paw_session'),policy_ref=ref(d.policy_ref,'paw_policy'),environment=ref(d.environment,'paw_environment');
  const i=object(d.identity,['admin_ref','standard_ref','separation','evidence_ref'],'paw_identity');
  const identity={admin_ref:ref(i.admin_ref,'paw_admin'),standard_ref:ref(i.standard_ref,'paw_standard',true),separation:choice(i.separation,['separate','shared','unknown'],'paw_separation'),evidence_ref:ref(i.evidence_ref,'paw_identity_evidence',true)};
  fail(identity.separation==='unknown'||identity.evidence_ref,400,'paw_identity_status_requires_evidence');
  fail(identity.separation!=='separate'||identity.standard_ref&&!same(identity.admin_ref,identity.standard_ref),400,'paw_separate_account_requires_distinct_refs');
  const a=object(d.device,['device_ref','ownership','management','dedication','hardening','evidence_ref'],'paw_device');
  const device={device_ref:ref(a.device_ref,'paw_device_ref'),ownership:choice(a.ownership,['corporate','personal','unknown'],'paw_ownership'),management:choice(a.management,['managed','unmanaged','unknown'],'paw_management'),dedication:choice(a.dedication,['dedicated','shared','unknown'],'paw_dedication'),hardening:choice(a.hardening,['hardened','noncompliant','unknown'],'paw_hardening'),evidence_ref:ref(a.evidence_ref,'paw_device_evidence',true)};
  fail([device.ownership,device.management,device.dedication,device.hardening].every(x=>x==='unknown')||device.evidence_ref,400,'paw_device_status_requires_evidence');
  const outcome=choice(d.outcome,['allowed','denied','unknown'],'paw_outcome'),outcome_evidence_ref=ref(d.outcome_evidence_ref,'paw_outcome_evidence',true);fail(outcome==='unknown'||outcome_evidence_ref,400,'paw_observed_outcome_requires_evidence');
  let exception=null;if(d.exception!=null){
    const x=object(d.exception,['mode','request_ref','reason_ref','requested_by','reviewed_by','approval_ref','valid_from','valid_until','admin_ref','device_ref','target_ref','environment','incident_ref','recovery_ref','post_review_ref'],'paw_exception');
    const mode=choice(x.mode,['planned','emergency'],'paw_exception_mode');
    exception={mode,request_ref:ref(x.request_ref,'paw_exception_request'),reason_ref:ref(x.reason_ref,'paw_exception_reason'),requested_by:ref(x.requested_by,'paw_exception_requester'),reviewed_by:ref(x.reviewed_by,'paw_exception_reviewer',true),approval_ref:ref(x.approval_ref,'paw_exception_approval',true),valid_from:timestamp(x.valid_from,'paw_exception_start',now),valid_until:timestamp(x.valid_until,'paw_exception_end',Math.min(now,Date.parse(at))+86400000),admin_ref:ref(x.admin_ref,'paw_exception_admin'),device_ref:ref(x.device_ref,'paw_exception_device'),target_ref:ref(x.target_ref,'paw_exception_target'),environment:ref(x.environment,'paw_exception_environment'),incident_ref:ref(x.incident_ref,'paw_exception_incident',true),recovery_ref:ref(x.recovery_ref,'paw_exception_recovery',true),post_review_ref:ref(x.post_review_ref,'paw_exception_post_review',true)};
    const duration=Date.parse(exception.valid_until)-Date.parse(exception.valid_from);fail(duration>0&&duration<=(mode==='emergency'?4:24)*3600000,400,'paw_exception_duration_exceeded');
  }
  return {session_ref,policy_ref,environment,target_ref:target,identity,device,outcome,outcome_evidence_ref,exception};
}
export function evaluatePawAssessment(d,at){
  const i=d.identity,a=d.device,x=d.exception,atMs=Date.parse(at),reasons=[],exception_gaps=[];
  if(i.separation==='shared')reasons.push('shared-admin-account');else if(i.separation!=='separate')reasons.push('account-separation-unverified');
  if(a.ownership==='personal')reasons.push('personal-device');else if(a.ownership!=='corporate')reasons.push('ownership-unverified');
  if(a.management==='unmanaged')reasons.push('unmanaged-device');else if(a.management!=='managed')reasons.push('management-unverified');
  if(a.dedication==='shared')reasons.push('device-not-dedicated');else if(a.dedication!=='dedicated')reasons.push('dedication-unverified');
  if(a.hardening==='noncompliant')reasons.push('hardening-noncompliant');else if(a.hardening!=='hardened')reasons.push('hardening-unverified');
  // Exceptions never relax separation, ownership or management; unknown evidence cannot be treated as compliant.
  const eligible=i.separation==='separate'&&a.ownership==='corporate'&&a.management==='managed'&&a.dedication!=='unknown'&&a.hardening!=='unknown';
  if(x){
    if(!eligible)exception_gaps.push('non-exceptionable-baseline');
    if(!x.reviewed_by||!x.approval_ref||same(x.requested_by,x.reviewed_by)||same(i.admin_ref,x.reviewed_by))exception_gaps.push('independent-approval-unverified');
    if(!same(x.admin_ref,i.admin_ref)||x.device_ref!==a.device_ref||x.target_ref!==d.target_ref||x.environment!==d.environment)exception_gaps.push('exception-scope-mismatch');
    if(!(Date.parse(x.valid_from)<=atMs&&atMs<Date.parse(x.valid_until)))exception_gaps.push('exception-outside-window');
    if(x.mode==='emergency'&&(!x.incident_ref||!x.recovery_ref))exception_gaps.push('emergency-documentation-missing');
  }
  const policy_state=!reasons.length?'reported-compliant':x&&!exception_gaps.length?'reported-scoped-exception':reasons.some(y=>y.endsWith('-unverified'))&&!reasons.some(y=>!y.endsWith('-unverified'))?'unverified':'policy-block-required';
  const would_block=['unverified','policy-block-required'].includes(policy_state);
  const observed_state=d.outcome==='allowed'&&would_block?'observed-policy-gap':d.outcome==='denied'?'reported-denied':d.outcome==='allowed'?'reported-allowed':'outcome-unverified';
  return {policy_state,reasons,exception_gaps,observed_state,exception_post_review_pending:!!x&&x.mode==='emergency'&&!x.post_review_ref,policy_would_block:would_block,provider_policy_verified:false,execution_allowed:false};
}
