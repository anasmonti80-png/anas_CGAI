import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {evaluateCheckovReport} from '../lib/checkov-gate.js';

function fixture() {
  return {check_type:'terraform',summary:{checkov_version:'3.2.487',resource_count:1,passed:1,failed:0,skipped:0,parsing_errors:0},
    results:{passed_checks:[{check_id:'CKV_AWS_1'}],failed_checks:[],skipped_checks:[],parsing_errors:[]}};
}

test('CG-217 pinned report rejects mismatched, quiet and incomplete evidence before deployment',()=>{
  const report=fixture();
  assert.equal(evaluateCheckovReport(report,'terraform').decision,'report-passed');
  assert.throws(()=>evaluateCheckovReport(report,'kubernetes'),/unsupported_checkov_profile/);
  assert.throws(()=>evaluateCheckovReport({...report,results:{failed_checks:[]}},'terraform'),/count_mismatch/);
  for(const [count,key] of [['skipped','skipped_checks'],['parsing_errors','parsing_errors']]){
    const incomplete=fixture();
    incomplete.summary[count]=1;
    incomplete.results[key]=['synthetic'];
    assert.equal(evaluateCheckovReport(incomplete,'terraform').decision,'incomplete');
  }
  report.summary.resource_count=0;
  assert.equal(evaluateCheckovReport(report,'terraform').decision,'incomplete');
});

test('CG-217 CI gate blocks reported policy violations and writes no raw report fields',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg217-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const input=path.join(dir,'input.json'),output=path.join(dir,'output.json');
  const report=fixture();
  report.results.failed_checks.push({check_id:'CKV_AWS_2',file_path:'/fixture-private/path.tf',file_line_range:[2,5],
    code_block:[[3,'fixture-private']],evaluations:{var:{value:'fixture-private'}}});
  report.summary.failed=1;
  fs.writeFileSync(input,JSON.stringify(report));
  const cli=fileURLToPath(new URL('../scripts/checkov-gate.js',import.meta.url));
  const run=spawnSync(process.execPath,[cli,'terraform',input,output],{encoding:'utf8'});
  assert.equal(run.status,3,run.stderr);
  const serialized=fs.readFileSync(output,'utf8'),result=JSON.parse(serialized);
  assert.doesNotMatch(serialized,/fixture-private/);
  assert.deepEqual(result.violations.map(v=>[v.check_id,v.line_start,v.line_end]),[['CKV_AWS_2',2,5]]);
  assert.equal(result.deployment_verified,false);
  assert.equal(result.report_authenticity_verified,false);
  assert.equal(spawnSync(process.execPath,[cli,'terraform',input,output]).status,2);
  fs.writeFileSync(input,JSON.stringify(fixture()));
  assert.equal(spawnSync(process.execPath,[cli,'terraform',input,path.join(dir,'passing.json')]).status,0);
});
