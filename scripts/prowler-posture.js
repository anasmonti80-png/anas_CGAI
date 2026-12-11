import fs from 'node:fs';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { importProwlerPosture } from '../lib/prowler-posture.js';

const [input,scopePath,output,...extra]=process.argv.slice(2);
try {
  if(!input||!scopePath||!output||extra.length)throw Error('prowler_arguments_required');
  const read=(p,max)=>{
    if(fs.statSync(p).size>max)throw Error('prowler_file_too_large');
    return JSON.parse(fs.readFileSync(p,'utf8').replace(/^\uFEFF/,''));
  };
  const details=importProwlerPosture(read(input,20*1024*1024),read(scopePath,4096));
  const observed_at=new Date().toISOString(), external_id='prowler:'+details.scope_sha256;
  const event={kind:'cloud.prowler_posture',event_id:external_id+':'+details.report_sha256,observed_at,
    asset:{external_id,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details};
  const content=JSON.stringify({schema_version:'cg.telemetry/1',events:[event]});
  if(Buffer.byteLength(content)>MAX_INGEST_BYTES)throw Error('prowler_output_too_large');
  fs.writeFileSync(output,content,{mode:0o600,flag:'wx'});
} catch (e) {
  const code=e.code??e.message;
  console.error('Prowler import refused:',/^(invalid_|unknown_|unsupported_)?prowler_[a-z0-9_]+$/.test(code)?code:'invalid_input_or_output');
  process.exitCode=2;
}
