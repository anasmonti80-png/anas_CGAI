import {choice,fail,integer,object,text,timestamp} from './common.js';

const checks=['isolation','alternate_management','software_review','credential_review'];

export function normalizeCleanRoom(value,observedAt) {
  object(value,['lab_vlan','management_vlan','network_ref','exercise_at','exercise_ref','checks','approval'],'clean_room');
  const observed=Date.parse(observedAt),lab_vlan=integer(value.lab_vlan,1,4094,'clean_room_vlan');
  const management_vlan=integer(value.management_vlan,1,4094,'clean_room_management_vlan');
  fail(lab_vlan!==management_vlan,400,'clean_room_requires_separate_management_vlan');
  const exercise_at=timestamp(value.exercise_at,'clean_room_exercise_at',observed);
  fail(Date.parse(exercise_at)<=observed,400,'clean_room_exercise_after_observation');
  object(value.checks,checks,'clean_room_checks');
  let approval=null;
  if(value.approval!==null){
    object(value.approval,['owner_ref','reviewer_ref','approved_at','evidence_ref'],'clean_room_approval');
    const owner_ref=text(value.approval.owner_ref,'clean_room_owner',200);
    const reviewer_ref=text(value.approval.reviewer_ref,'clean_room_reviewer',200);
    const approved_at=timestamp(value.approval.approved_at,'clean_room_approved_at',observed);
    fail(owner_ref.toLowerCase()!==reviewer_ref.toLowerCase(),400,'clean_room_independent_approval_required');
    fail(Date.parse(approved_at)>=Date.parse(exercise_at)&&Date.parse(approved_at)<=observed,400,'invalid_clean_room_approval_time');
    approval={owner_ref,reviewer_ref,approved_at,evidence_ref:text(value.approval.evidence_ref,'clean_room_approval_evidence',300)};
  }
  return {lab_vlan,management_vlan,network_ref:text(value.network_ref,'clean_room_network_ref',200),exercise_at,
    exercise_ref:text(value.exercise_ref,'clean_room_exercise_ref',300),approval,
    checks:Object.fromEntries(checks.map(key=>{
      const row=object(value.checks[key],['result','evidence_ref'],'clean_room_check');
      const result=choice(row.result,['passed','failed','not-tested'],'clean_room_check_result');
      return [key,{result,evidence_ref:text(row.evidence_ref,'clean_room_check_evidence',300,result==='not-tested')}];
    }))};
}

export function cleanRoomReview(report,reconnection,{stale=false}={}) {
  const result={state:'evidence-missing',network_change_allowed:false,reconnection_executed:false};
  if(stale)return {...result,state:'stale-or-revoked'};
  if(!report)return result;
  const values=checks.map(key=>report.checks[key].result);
  if(values.includes('failed'))return {...result,state:'check-failed'};
  if(values.includes('not-tested'))return {...result,state:'checks-incomplete'};
  if(!report.approval)return {...result,state:'approval-missing'};
  if(reconnection.started_at&&Date.parse(reconnection.started_at)<Date.parse(report.approval.approved_at))
    return {...result,state:'reconnected-before-review'};
  return {...result,state:'exercise-and-approval-reported'};
}
