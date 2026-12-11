import {timestamp,choice,fail,object,text} from './common.js';

const DAY=86400000;
const separated=['separate-account','offsite','offline','air-gapped'];

export function normalizeSurvivability(value,copies,observedAt) {
  object(value,['restores','repository_access'],'backup_survivability');
  const ids=new Set(copies.map(copy=>copy.copy_id)),seen=new Set(),observed=Date.parse(observedAt);
  fail(Array.isArray(value.restores)&&value.restores.length<=20,400,'invalid_backup_restore_links');
  const restores=value.restores.map(restore=>{
    object(restore,['copy_id','checkpoint_at','tested_at','outcome','scope','evidence_ref'],'backup_restore_link');
    const copy_id=text(restore.copy_id,'backup_restore_copy_id',200);
    fail(ids.has(copy_id)&&!seen.has(copy_id),400,'invalid_backup_restore_copy');
    seen.add(copy_id);
    const checkpoint_at=timestamp(restore.checkpoint_at,'backup_restore_checkpoint',observed);
    const tested_at=timestamp(restore.tested_at,'backup_restore_tested',observed);
    fail(Date.parse(checkpoint_at)<=Date.parse(tested_at)&&Date.parse(tested_at)<=observed,400,'invalid_backup_restore_timeline');
    return {copy_id,checkpoint_at,tested_at,outcome:choice(restore.outcome,['passed','failed'],'backup_restore_outcome'),
      scope:choice(restore.scope,['isolated-lab','recovery-exercise'],'backup_restore_scope'),
      evidence_ref:text(restore.evidence_ref,'backup_restore_evidence',300)};
  });
  const access=value.repository_access;
  let repository_access=null;
  if(access!==null) {
    object(access,['granted_at','expires_at','closed_at','approval_ref','evidence_ref'],'backup_repository_access');
    const granted_at=timestamp(access.granted_at,'backup_access_granted',observed);
    const expires_at=timestamp(access.expires_at,'backup_access_expires',Infinity);
    const closed_at=access.closed_at===null?null:timestamp(access.closed_at,'backup_access_closed',observed);
    fail(Date.parse(granted_at)<Date.parse(expires_at)&&Date.parse(granted_at)<=observed&&
      (closed_at===null||(Date.parse(closed_at)>=Date.parse(granted_at)&&Date.parse(closed_at)<=observed)),400,'invalid_backup_access_timeline');
    repository_access={granted_at,expires_at,closed_at,approval_ref:text(access.approval_ref,'backup_access_approval',300),
      evidence_ref:text(access.evidence_ref,'backup_access_evidence',300)};
  }
  return {restores,repository_access};
}

export function assessBackupSurvivability(details,{now=Date.now(),stale=false}={}) {
  const access=details.survivability?.repository_access;
  const access_state=stale?'stale-or-revoked':!access?'unknown':access.closed_at?
    Date.parse(access.closed_at)>Date.parse(access.expires_at)?'closed-late':'closed-by-expiry':
    Date.parse(access.expires_at)<=now?'expired-unconfirmed':'reported-open';
  const restores=new Map((details.survivability?.restores??[]).map(restore=>[restore.copy_id,restore]));
  const copies=details.copies.map(copy=>{
    const restore=restores.get(copy.copy_id);
    const offline=['offline','air-gapped'].includes(copy.separation);
    const protection_reported=!stale&&copy.encryption==='enabled'&&separated.includes(copy.separation)&&
      (copy.immutability_status==='enabled'||(offline&&copy.immutability_support==='unsupported'));
    const recent=restore&&now-Date.parse(restore.tested_at)<=30*DAY&&now-Date.parse(restore.checkpoint_at)<=copy.retention_days*DAY;
    const integrity_conflict=!stale&&!!restore&&!!details.data_integrity?.snapshots.some(snapshot=>
      snapshot.copy_id===copy.copy_id&&snapshot.snapshot_at===restore.checkpoint_at&&
      (snapshot.checksum==='failed'||snapshot.signature==='failed'));
    const restore_state=stale?'stale-or-revoked':!restore?'job-only':!recent?'restore-evidence-stale':
      restore.outcome==='passed'?'restore-passed-reported':'restore-failed-reported';
    return {copy_id:copy.copy_id,restore_state,protection_reported,offline:!stale&&offline,integrity_conflict,
      evidence_ref:stale?null:restore?.evidence_ref??null};
  });
  const protected_restore_reported=access_state==='closed-by-expiry'&&copies.some(copy=>{
    const tested=Date.parse(restores.get(copy.copy_id)?.tested_at);
    return copy.protection_reported&&!copy.integrity_conflict&&copy.restore_state==='restore-passed-reported'&&
      tested>=Date.parse(access.granted_at)&&tested<=Date.parse(access.closed_at);
  });
  return {copies,access_state,protected_restore_reported,recovery_validated:false};
}
