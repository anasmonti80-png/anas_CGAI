// CG-193: read-only offline Graph exports. No Entra API calls or policy changes.
import fs from 'node:fs';
import {importConditionalAccessRisk,assessConditionalAccessRisk} from '../lib/conditional-access-risk.js';
import {MAX_INGEST_BYTES} from '../lib/common.js';
const args=process.argv.slice(2),get=k=>{const i=args.indexOf(k);return i<0?null:args[i+1];};
try {
 const tenantId=get('--tenant-id'),authorizationRef=get('--authorization-ref'),start=get('--start'),end=get('--end'),out=get('--output');
 if(!tenantId||!authorizationRef||!start||!end||!out||(!get('--policies')&&!get('--signins')))throw Error('risk_required_scope_window_export_output');
 const read=k=>{const f=get(k);if(!f)return undefined;if(fs.statSync(f).size>10*1024*1024)throw Error('risk_export_too_large');return JSON.parse(fs.readFileSync(f,'utf8').replace(/^\uFEFF/,''));};
 const observed_at=new Date().toISOString(),details=importConditionalAccessRisk({tenantId,authorizationRef,start,end,observedAt:observed_at,policyExport:read('--policies'),signinExport:read('--signins'),context:read('--context')??{}});
 const event={event_id:'ca-risk:'+details.tenant_sha256+':'+observed_at,kind:'identity.conditional_access_risk',observed_at,asset:{external_id:'entra:'+details.tenant_sha256,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details},content=JSON.stringify({schema_version:'cg.telemetry/1',events:[event]});
 if(Buffer.byteLength(content)>MAX_INGEST_BYTES)throw Error('risk_output_too_large_narrow_export_scope');
 fs.writeFileSync(out,content,{mode:0o600,flag:'wx'});
 const a=assessConditionalAccessRisk(details);console.log(JSON.stringify({coverage:a.coverage,license_ready_reported:a.license_ready_reported,high_during_signin:a.high_during_signin,high_aggregated:a.high_aggregated,hidden_or_unknown:a.hidden_or_unknown,emergency_readiness:a.emergency_readiness,recommendation:a.recommendation,execution_allowed:false}));
}catch(e){console.error('Conditional Access risk import refused:',e.code??(String(e.message).startsWith('risk_')?e.message:'invalid_export_or_output'));process.exit(2);}
