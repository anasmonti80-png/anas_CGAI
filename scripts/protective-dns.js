// CG-197 import selected offline DNS policy logs only; never perform DNS queries or modify resolver.
import fs from 'node:fs';import {importProtectiveDns,assessProtectiveDns} from '../lib/protective-dns.js';import {MAX_INGEST_BYTES} from '../lib/common.js';
const args=process.argv.slice(2),get=k=>{const i=args.indexOf(k);return i<0?null:args[i+1];};
try{
 const scopeRef=get('--scope-ref'),authorizationRef=get('--authorization-ref'),start=get('--start'),end=get('--end'),input=get('--input'),out=get('--output');
 if(!scopeRef||!authorizationRef||!start||!end||!input||!out)throw Error('protective_dns_required_scope_window_input_output');
 if(fs.statSync(input).size>10*1024*1024)throw Error('protective_dns_export_too_large');
 const metadata=JSON.parse(fs.readFileSync(input,'utf8').replace(/^\uFEFF/,'')),observed_at=new Date().toISOString(),details=importProtectiveDns({scopeRef,authorizationRef,start,end,observedAt:observed_at,metadata});
 const event={event_id:'protective-dns:'+details.scope_sha256+':'+observed_at,kind:'network.protective_dns',observed_at,asset:{external_id:'protective-dns:'+details.scope_sha256,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details},content=JSON.stringify({schema_version:'cg.telemetry/1',events:[event]});
 if(Buffer.byteLength(content)>MAX_INGEST_BYTES)throw Error('protective_dns_output_too_large_narrow_scope');
 fs.writeFileSync(out,content,{mode:0o600,flag:'wx'});const v=assessProtectiveDns(details);console.log(JSON.stringify({coverage:v.coverage,decisions:v.decisions.length,observed_malicious_blocks:v.observed_malicious_blocks,infection_confirmed:false,execution_allowed:false}));
}catch(e){console.error('Protective DNS metadata import refused:',e.code??(String(e.message).startsWith('protective_dns_')?e.message:'invalid_export_or_output'));process.exit(2);}
