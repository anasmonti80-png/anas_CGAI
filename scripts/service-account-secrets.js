// CG-195: metadata only; no credential retrieval or cloud API writes.
import fs from 'node:fs';
import {importServiceAccountSecrets,assessServiceAccountSecrets} from '../lib/service-account-secrets.js';
import {MAX_INGEST_BYTES} from '../lib/common.js';
const args=process.argv.slice(2),get=k=>{const i=args.indexOf(k);return i<0?null:args[i+1];};
try{
 const scopeRef=get('--scope-ref'),authorizationRef=get('--authorization-ref'),exportAt=get('--export-at'),maxLifetimeDays=Number(get('--max-lifetime-days')),input=get('--input'),out=get('--output');
 if(!scopeRef||!authorizationRef||!exportAt||!maxLifetimeDays||!input||!out)throw Error('service_secret_required_scope_export_policy_input_output');
 if(fs.statSync(input).size>10*1024*1024)throw Error('service_secret_export_too_large');
 const metadata=JSON.parse(fs.readFileSync(input,'utf8').replace(/^\uFEFF/,'')),observed_at=new Date().toISOString(),details=importServiceAccountSecrets({scopeRef,authorizationRef,exportAt,maxLifetimeDays,observedAt:observed_at,metadata});
 const event={event_id:'service-secret:'+details.scope_sha256+':'+observed_at,kind:'identity.service_account_secrets',observed_at,asset:{external_id:'service-secret:'+details.scope_sha256,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details},content=JSON.stringify({schema_version:'cg.telemetry/1',events:[event]});
 if(Buffer.byteLength(content)>MAX_INGEST_BYTES)throw Error('service_secret_output_too_large_narrow_scope');
 fs.writeFileSync(out,content,{mode:0o600,flag:'wx'});const v=assessServiceAccountSecrets(details);console.log(JSON.stringify({coverage:v.coverage,identity_count:v.identities.length,active_static_credentials:v.active_static_credentials,execution_allowed:false}));
}catch(e){console.error('Service identity metadata import refused:',e.code??(String(e.message).startsWith('service_secret_')?e.message:'invalid_export_or_output'));process.exit(2);}
