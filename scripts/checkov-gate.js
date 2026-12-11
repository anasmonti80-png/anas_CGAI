// Accept a full local Checkov JSON report and emit a minimized policy decision.
import fs from 'node:fs';
import {evaluateCheckovReport} from '../lib/checkov-gate.js';

const [framework,input,output,...extra]=process.argv.slice(2);
try {
  if(!framework||!input||!output||extra.length)throw Error('checkov_arguments_required');
  const stat=fs.statSync(input);
  if(!stat.isFile()||stat.size>16*1024*1024)throw Error('checkov_input_limit');
  const report=JSON.parse(fs.readFileSync(input,'utf8').replace(/^\uFEFF/,''));
  const result=evaluateCheckovReport(report,framework);
  fs.writeFileSync(output,JSON.stringify(result,null,2)+'\n',{flag:'wx',mode:0o600});
  process.exitCode=result.decision==='report-passed'?0:result.decision==='policy-violations'?3:2;
}catch(error){
  const code=error.code??error.message;
  console.error('Checkov report refused:',/^(checkov_|invalid_checkov_|unsupported_checkov_)[a-z0-9_]+$/.test(code)?code:'invalid_input_or_output');
  process.exitCode=2;
}
