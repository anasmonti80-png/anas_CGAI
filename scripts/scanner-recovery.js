import fs from 'node:fs';
import {reviewScannerRecovery} from '../lib/scanner-recovery.js';

const [input,output,...extra]=process.argv.slice(2);
try{
  if(!input||!output||extra.length)throw Error('invalid_arguments');
  const stat=fs.statSync(input);
  if(!stat.isFile()||stat.size>65536)throw Error('invalid_input');
  const review=reviewScannerRecovery(JSON.parse(fs.readFileSync(input,'utf8').replace(/^\uFEFF/,'')));
  fs.writeFileSync(output,JSON.stringify(review,null,2)+'\n',{mode:0o600,flag:'wx'});
  process.exitCode=review.state==='ready-for-review'?0:3;
}catch{
  console.error('Scanner recovery review refused: invalid input or output');
  process.exitCode=2;
}
