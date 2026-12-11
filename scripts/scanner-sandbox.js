import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {checkovContainerArgs} from '../lib/scanner-sandbox.js';
import {evaluateCheckovReport} from '../lib/checkov-gate.js';

const [image,framework,source,output,...extra]=process.argv.slice(2);
let temporary, cleanup;
function readTemplate(file,windows){
  const limit=2*1024*1024;
  if(!fs.lstatSync(file).isFile())throw Error('scanner_input_limit');
  const fd=fs.openSync(file,fs.constants.O_RDONLY|(windows?0:fs.constants.O_NOFOLLOW));
  try{
    const stat=fs.fstatSync(fd);
    if(!stat.isFile()||stat.size>limit)throw Error('scanner_input_limit');
    const data=Buffer.alloc(limit+1);
    let at=0;
    while(at<data.length){
      const count=fs.readSync(fd,data,at,data.length-at,null);
      if(count===0)break;
      at+=count;
    }
    if(at>limit)throw Error('scanner_input_limit');
    return data.subarray(0,at);
  }finally{fs.closeSync(fd);}
}
try {
  if(!image||!framework||!source||!output||extra.length)throw Error('scanner_arguments_required');
  const windows=process.platform==='win32';
  const docker=windows?path.join(process.env.ProgramFiles||'C:/Program Files','Docker','Docker','resources','bin','docker.exe'):'/usr/bin/docker';
  if(!['win32','linux'].includes(process.platform)||!fs.existsSync(docker))throw Error('local_docker_required');
  const tempRoot=fs.realpathSync(os.tmpdir());
  temporary=fs.mkdtempSync(path.join(tempRoot,'cg222-'));
  const input=path.join(temporary,'template'), name='cg222-'+randomUUID();
  const args=checkovContainerArgs({image,framework,input,name});
  fs.writeFileSync(input,readTemplate(source,windows),{mode:0o444,flag:'wx'});
  const config=path.join(temporary,'config');
  fs.mkdirSync(config,{mode:0o700});
  const env=windows?{SystemRoot:process.env.SystemRoot||'C:\\Windows'}:{PATH:'/usr/bin:/bin'};
  const socket=windows?'npipe:////./pipe/docker_engine':'unix:///var/run/docker.sock';
  const call=(parameters,timeout)=>spawnSync(docker,['--host',socket,'--config',config,...parameters],{
    env,encoding:'utf8',windowsHide:true,timeout,maxBuffer:8*1024*1024
  });
  const inspect=call(['image','inspect','--format','{{json .Os}} {{json .Config.Volumes}}',image],5000);
  if(inspect.status!==0||!/^"linux"\s+(?:null|\{\})\s*$/.test(inspect.stdout))throw Error('approved_local_linux_image_required');
  cleanup=()=>call(['rm','--force',name],5000);
  const result=call(args,60000);
  if(result.error||![0,1].includes(result.status))throw Error('sandbox_run_incomplete');
  const judgment=evaluateCheckovReport(JSON.parse(result.stdout),framework);
  fs.writeFileSync(output,JSON.stringify(judgment,null,2)+'\n',{flag:'wx',mode:0o600});
  process.exitCode=judgment.decision==='report-passed'?0:judgment.decision==='policy-violations'?3:2;
}catch(error){
  const allowed=['scanner_arguments_required','local_docker_required','scanner_input_limit','approved_local_linux_image_required','sandbox_run_incomplete'];
  console.error('Scanner sandbox refused:',allowed.includes(error.message)?error.message:'invalid_input_or_output');
  process.exitCode=2;
}finally{
  cleanup?.();
  if(temporary)fs.rmSync(temporary,{recursive:true,force:true});
}
