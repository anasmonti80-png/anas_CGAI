// Minimize a previously generated local Trivy report and optional SBOM.
import fs from 'node:fs';
import {summarizeTrivyEvidence} from '../lib/trivy-evidence.js';

const [input,output,sbomPath,...extra]=process.argv.slice(2);
function read(p) {
  const stat=fs.statSync(p);
  if(!stat.isFile()||stat.size>16*1024*1024)throw Error('trivy_input_limit');
  return JSON.parse(fs.readFileSync(p,'utf8').replace(/^\uFEFF/,''));
}
try {
  if(!input||!output||extra.length)throw Error('trivy_arguments_required');
  const summary=summarizeTrivyEvidence(read(input),sbomPath?read(sbomPath):null);
  fs.writeFileSync(output,JSON.stringify(summary,null,2)+'\n',{flag:'wx',mode:0o600});
}catch(error){
  const code=error.code??error.message;
  console.error('Trivy report refused:',/^(trivy_|invalid_trivy_|unsupported_trivy_)[a-z0-9_]+$/.test(code)?code:'invalid_input_or_output');
  process.exitCode=2;
}
