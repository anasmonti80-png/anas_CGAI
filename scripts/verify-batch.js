import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {ROOT} from './requirements.js';

const args=process.argv.slice(2),browser=args.at(-1)==='--browser';
if (browser) args.pop();
const [first,last,output]=args,start=Number(first),end=Number(last);
if (args.length!==3||!Number.isInteger(start)||!Number.isInteger(end)||start<1||end>1440||start>end||!output)
  throw Error('Usage: node scripts/verify-batch.js <start> <end> <new-output.json> [--browser]');
const destination=path.resolve(output);
if (fs.existsSync(destination)) throw Error('Choose a new audit output file.');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg-verify-batch-'));

function run(name,command,...parameters){
  const file=path.join(dir,name+'.log'),fd=fs.openSync(file,'wx',0o600);
  return new Promise(resolve=>{
    try{
      const child=spawn(process.execPath,[command,...parameters],{cwd:ROOT,windowsHide:true,stdio:['ignore',fd,fd]});
      child.once('error',()=>resolve({name,status:1,file}));
      child.once('close',status=>resolve({name,status:status??1,file}));
    }catch{
      resolve({name,status:1,file});
    }finally{fs.closeSync(fd);}
  });
}

const checks=[run('verify','scripts/verify.js'),run('smoke','scripts/smoke.js')];
if (browser) checks.push(run('browser','scripts/qa-requirement-traceability.js'));
const results=await Promise.all(checks);
if (results.every(check=>check.status===0)){
  const ledger=await run('requirements','scripts/requirements.js');
  results.push(ledger);
  if (ledger.status===0) results.push(await run('audit','scripts/audit-requirement-tests.js',first,last,destination));
}
console.log(JSON.stringify({results,passed:results.every(check=>check.status===0),output:fs.existsSync(destination)?destination:null}));
process.exitCode=results.every(check=>check.status===0)?0:1;
