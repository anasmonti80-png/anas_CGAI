import {choice,digest,fail,integer,text} from './common.js';

const version='3.2.487';
const frameworks=['terraform','cloudformation','kubernetes'];
const counts=['passed','failed','skipped','parsing_errors'];

export function evaluateCheckovReport(report,framework) {
  choice(framework,frameworks,'checkov_framework');
  fail(report?.check_type===framework && report.summary?.checkov_version===version,400,'unsupported_checkov_profile');
  const summary=Object.fromEntries(counts.map(key=>[key,integer(report.summary[key],0,50000,'checkov_'+key)]));
  const resources=integer(report.summary.resource_count,0,50000,'checkov_resource_count');
  for (const key of counts) {
    const records=report.results?.[key==='parsing_errors'?key:key+'_checks'];
    fail(Array.isArray(records)&&records.length===summary[key],400,'checkov_report_count_mismatch');
  }
  const violations=report.results.failed_checks.map(row=>{
    const check_id=text(row?.check_id,'checkov_policy',100);
    fail(/^CKV(?:2)?_[A-Z0-9_]+$/.test(check_id),400,'invalid_checkov_policy');
    const [line_start,line_end]=Array.isArray(row.file_line_range)?row.file_line_range:[];
    const validLines=Number.isInteger(line_start)&&Number.isInteger(line_end)&&line_start>0&&line_start<=line_end&&line_end<=1e7;
    return {check_id,file_sha256:digest(text(row.file_path,'checkov_path',1000)),line_start:validLines?line_start:null,line_end:validLines?line_end:null};
  });
  const incomplete=summary.parsing_errors>0||summary.skipped>0||resources===0||summary.passed+summary.failed===0;
  const decision=violations.length?'policy-violations':incomplete?'incomplete':'report-passed';
  return {framework,version,summary,resources,decision,violations,report_sha256:digest(report),
    deployment_verified:false,report_authenticity_verified:false};
}
