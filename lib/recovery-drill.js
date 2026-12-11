import {choice,fail,integer,object,text,timestamp} from './common.js';

const DAY=86400000;
const checks=['vm_boot','directory_restore','key_recovery'];

export function normalizeRecoveryDrill(value,executedAt) {
  object(value,['environment','snapshot_at','snapshot_bytes','backup_ref','checks'],'recovery_drill');
  fail(!!executedAt,400,'recovery_drill_requires_completed_test');
  const executed=Date.parse(executedAt),snapshot_at=timestamp(value.snapshot_at,'drill_snapshot_at',executed);
  fail(Date.parse(snapshot_at)<=executed,400,'invalid_drill_snapshot_timeline');
  object(value.checks,checks,'recovery_drill_checks');
  return {environment:choice(value.environment,['isolated-lab','recovery-exercise'],'drill_environment'),
    snapshot_at,snapshot_bytes:integer(value.snapshot_bytes,1,Number.MAX_SAFE_INTEGER,'drill_snapshot_bytes'),
    backup_ref:text(value.backup_ref,'drill_backup_reference',300),
    checks:Object.fromEntries(checks.map(key=>{
      const entry=object(value.checks[key],['status','evidence_ref'],'recovery_drill_check');
      const status=choice(entry.status,['passed','failed','not-tested','not-applicable'],'drill_check_status');
      return [key,{status,evidence_ref:text(entry.evidence_ref,'drill_check_evidence',300,status==='not-tested')}];
    }))};
}

export function assessRestoreEvidence(details,observedAt,{now=Date.now(),stale=false}={}) {
  const observed=Date.parse(observedAt);
  const executed=details.restore_tests.filter(test=>test.executed_at).sort((a,b)=>Date.parse(b.executed_at)-Date.parse(a.executed_at));
  const latest_test=executed[0]||[...details.restore_tests].sort((a,b)=>Date.parse(b.scheduled_at)-Date.parse(a.scheduled_at))[0];
  const testedAt=Date.parse(latest_test?.executed_at),recoverTo=Date.parse(latest_test?.recovered_to_time);
  const freshness=details.schedule.frequency_days*DAY;
  const evidenceTimeValid=!stale&&testedAt<=observed&&testedAt<=now&&now-testedAt<=freshness;
  const passed=evidenceTimeValid&&latest_test?.status==='passed'&&recoverTo<=testedAt;
  const integrityAt=Date.parse(details.integrity.checked_at);
  const integrityVerified=details.integrity.status==='intact'&&!!details.integrity.evidence_ref&&
    integrityAt<=observed&&integrityAt<=now&&now-integrityAt<=freshness;
  const schedule_current=Date.parse(details.schedule.next_due_at)>=now;
  const rpo_actual_minutes=passed?Math.ceil((testedAt-recoverTo)/60000):null;
  const rto_actual_minutes=passed?latest_test.duration_minutes:null;
  const drill=latest_test?.drill;
  const outcomes=Object.values(drill?.checks??{}).map(check=>check.status);
  const consistentSnapshot=!drill||Date.parse(drill.snapshot_at)<=recoverTo;
  const failed=outcomes.includes('failed')||latest_test?.status==='failed'||details.integrity.status==='failed';
  const recoverability_state=stale?'unverified':details.backup_presence==='absent'||failed?'not-ready':
    details.backup_presence==='present'&&passed&&integrityVerified&&schedule_current&&consistentSnapshot&&
    rpo_actual_minutes!==null&&rpo_actual_minutes<=details.objectives.rpo_minutes&&rto_actual_minutes!==null&&
    rto_actual_minutes<=details.objectives.rto_minutes?'ready':'unverified';
  const drill_review=stale?'stale-or-revoked':!drill?'evidence-missing':outcomes.includes('failed')?'restore-check-failed':
    recoverability_state==='ready'&&outcomes.includes('passed')&&!outcomes.includes('not-tested')?'exercise-reported':'review-required';
  return {latest_test,rpo_actual_minutes,rto_actual_minutes,schedule_current,recoverability_state,drill_review};
}
