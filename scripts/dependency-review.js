import fs from 'node:fs';
import { reviewDependencies } from '../lib/dependency-review.js';

const [sbom,evidence,output,...extra]=process.argv.slice(2);
function read(file) {
  const stat=fs.statSync(file);
  if(!stat.isFile()||stat.size>16*1024*1024)throw Error('dependency_file_limit');
  return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''));
}
try {
  if(!sbom||!evidence||!output||extra.length)throw Error('dependency_arguments_required');
  const review=reviewDependencies(read(sbom),read(evidence));
  fs.writeFileSync(output,JSON.stringify(review,null,2)+'\n',{flag:'wx',mode:0o600});
  process.exitCode=review.decision==='review-required'?3:0;
}catch {
  console.error('Dependency review refused: invalid input or output');
  process.exitCode=2;
}
