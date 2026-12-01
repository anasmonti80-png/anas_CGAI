// CG-196 metadata-only authorized emergency access report; no provider actions.
import fs from 'node:fs';
import {importEmergencyAccess,assessEmergencyAccess} from '../lib/emergency-access.js';
import {MAX_INGEST_BYTES} from '../lib/common.js';
const args=process.argv.slice(2),get=k=>{const i=args.indexOf(k);return i<0?null:args[i+1];};
try{
 const scopeRef=get('--scope-ref'),authorizationRef=get('--authorization-ref'),start=get('--start'),end=get('--end'),input=get('--input'),out=get('--output');
 if(!scopeRef||!authorizationRef||!start||!end||!input||!out)throw Error('emergency_required_scope_window_input_output');
 if(fs.statSync(input).size>10*1024*1024)throw Error('emergency_export_too_large');
 const metadata=JSON.parse(fs.readFileSync(input,'utf8').replace(/^\uFEFF/,'')),observed_at=new Date().toISOString(),details=importEmergencyAccess({scopeRef,authorizationRef,start,end,observedAt:observed_at,metadata});
 const event={event_id:'emergency:'+details.scope_sha256+':'+observed_at,kind:'identity.emergency_access',observed_at,asset:{external_id:'emergency:'+details.scope_sha256,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details},content=JSON.stringify({schema_version:'cg.telemetry/1',events:[event]});
 if(Buffer.byteLength(content)>MAX_INGEST_BYTES)throw Error('emergency_output_too_large_narrow_scope');
 fs.writeFileSync(out,content,{mode:0o600,flag:'wx'});const v=assessEmergencyAccess(details);console.log(JSON.stringify({coverage:v.coverage,accounts:v.accounts.length,activity:v.activity.length,redundant_paths_reported:v.redundant_paths_reported,execution_allowed:false}));
}catch(e){console.error('Emergency access metadata import refused:',e.code??(String(e.message).startsWith('emergency_')?e.message:'invalid_export_or_output'));process.exit(2);}
