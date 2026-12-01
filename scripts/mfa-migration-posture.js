// CG-192: operator-supplied offline, read-only Graph exports; only minimized evidence is written.
import fs from 'node:fs';
import {importMfaMigration,assessMfaMigration} from '../lib/mfa-migration.js';
import {MAX_INGEST_BYTES} from '../lib/common.js';
const args=process.argv.slice(2), get=k=>{const i=args.indexOf(k);return i<0?null:args[i+1];};
try{
 const tenantId=get('--tenant-id'),authorizationRef=get('--authorization-ref'),start=get('--start'),end=get('--end'),out=get('--output');
 if(!tenantId||!authorizationRef||!start||!end||!out||!get('--registrations')&&!get('--signins')&&!get('--policies'))throw Error('mfa_required_scope_window_export_output');
 const read=k=>{const f=get(k);if(!f)return undefined;if(fs.statSync(f).size>10*1024*1024)throw Error('mfa_export_too_large');return JSON.parse(fs.readFileSync(f,'utf8').replace(/^\uFEFF/,''));};
 const observed_at=new Date().toISOString(),details=importMfaMigration({tenantId,authorizationRef,start,end,observedAt:observed_at,registrationExport:read('--registrations'),signinExport:read('--signins'),policyExport:read('--policies'),context:read('--context')??{}});
 const event={event_id:'mfa-migration:'+details.tenant_sha256+':'+observed_at,kind:'identity.mfa_migration',observed_at,asset:{external_id:'entra:'+details.tenant_sha256,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details},content=JSON.stringify({schema_version:'cg.telemetry/1',events:[event]});
 if(Buffer.byteLength(content)>MAX_INGEST_BYTES)throw Error('mfa_output_too_large_narrow_export_scope');
 fs.writeFileSync(out,content,{mode:0o600,flag:'wx'});
 const a=assessMfaMigration(details);console.log(JSON.stringify({coverage:a.coverage,registered_principals:a.registered_principals,successful_signins:a.successful_signins,legacy_successes:a.legacy_successes,weak_method_successes:a.weak_method_successes,recommendation:a.recommendation,execution_allowed:false}));
}catch(e){console.error('MFA migration import refused:',e.code??(String(e.message).startsWith('mfa_')?e.message:'invalid_export_or_output'));process.exit(2);}
