// CG-211: minimize the documented Prowler 5.3.0 AWS OCSF 1.3.0 report.
import { createHash } from 'node:crypto';
import { fail, choice, object, integer } from './common.js';

const profile = 'prowler-5.3.0-aws-ocsf-1.3.0';
const states = ['PASS','FAIL','MANUAL'];
const hash = value => createHash('sha256').update(value).digest('hex');
function digest(value) {
  fail(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value),400,'invalid_prowler_digest');
  return value;
}
export function normalizeProwlerPosture(data) {
  object(data,['profile','scope_sha256','report_sha256','run_sha256','counts','checks'],'prowler_posture');
  fail(data.profile === profile,400,'unsupported_prowler_profile');
  object(data.counts,states,'prowler_counts');
  const counts = Object.fromEntries(states.map(s=>[s,integer(data.counts[s],0,5000,'prowler_count')]));
  fail(Array.isArray(data.checks) && data.checks.length>0 && data.checks.length<=5000,400,'invalid_prowler_checks');
  const checks=data.checks.map(c=>{
    object(c,['check_sha256','finding_sha256','region_sha256','outcome'],'prowler_check');
    return {check_sha256:digest(c.check_sha256),finding_sha256:digest(c.finding_sha256),
      region_sha256:c.region_sha256===null?null:digest(c.region_sha256),outcome:choice(c.outcome,states,'prowler_outcome')};
  });
  fail(new Set(checks.map(c=>c.finding_sha256)).size===checks.length &&
    states.every(s=>checks.filter(c=>c.outcome===s).length===counts[s]),400,'prowler_check_totals_or_duplicates');
  return {profile,scope_sha256:digest(data.scope_sha256),report_sha256:digest(data.report_sha256),run_sha256:digest(data.run_sha256),counts,checks};
}

export function importProwlerPosture(report, scope) {
  object(scope,['provider','account','run_ref'],'prowler_scope');
  fail(scope.provider==='aws' && typeof scope.account==='string' && /^[0-9]{12}$/.test(scope.account) &&
    typeof scope.run_ref==='string' && /^[A-Za-z0-9_.-]{4,120}$/.test(scope.run_ref),400,'invalid_prowler_scope');
  fail(Array.isArray(report) && report.length>0 && report.length<=5000,400,'invalid_prowler_report');
  const scope_sha256=hash('cg211/aws/'+scope.account),count={PASS:0,FAIL:0,MANUAL:0};
  const ref=(v,name)=>{
    fail(typeof v==='string' && v.length>0 && v.length<=1000,400,'invalid_prowler_'+name);
    return hash(scope_sha256+':'+name+':'+v);
  };
  const checks=report.map(row=>{
    fail(row?.class_uid===2004 && row.metadata?.version==='1.3.0' &&
      row.metadata?.product?.uid==='prowler' && row.metadata?.product?.version==='5.3.0',400,'unsupported_prowler_profile');
    fail(row.cloud?.account?.uid===scope.account && row.cloud?.provider==='aws',400,'prowler_report_scope_mismatch');
    const outcome=choice(row.status_code,states,'prowler_result');
    count[outcome]++;
    return {check_sha256:ref(row.metadata.event_code,'check'),finding_sha256:ref(row.finding_info?.uid,'finding'),
      region_sha256:row.cloud.region==null?null:ref(row.cloud.region,'region'),outcome};
  });
  // Never serialize the original report: OCSF resource metadata can contain credentials.
  return normalizeProwlerPosture({profile,scope_sha256,report_sha256:hash(JSON.stringify(report)),run_sha256:ref(scope.run_ref,'run'),counts:count,checks});
}
