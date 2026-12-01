// CG-184: vendor-reported status and bounded observations, not destructive testing.
import { choice, fail, integer, object, timestamp, text, digest } from './common.js';
const platforms=['windows','macos','linux'];
const modes={windows:['enabled','disabled','unknown'],macos:['block','audit','disabled','unknown'],linux:['audit','disabled','unknown']};
const channels={windows:['defender-operational'],macos:['defender-core-sample'],linux:['portal-required']};
const categories=['sensor-stop','sensor-file-change','registry-change','exclusion-change','policy-change','unclassified'];
export function normalizeTamperResilience(d,platform,observedAt,now=Date.now()){
 object(d,['platform','mode','status','mode_source','sample','attempts','device_binding','portal_export'],'tamper_resilience');
 const p=choice(d.platform,platforms,'tamper_platform');fail(p===platform,400,'tamper_platform_mismatch');
 const mode=choice(d.mode,modes[p],'tamper_mode'),status=choice(d.status,['collected','unavailable','not-installed','unsupported','error'],'tamper_status');
 fail((status==='collected')===(mode!=='unknown'),400,'tamper_mode_status_mismatch');
 const mode_source=choice(d.mode_source,p==='windows'?['Get-MpComputerStatus.IsTamperProtected']:p==='macos'?['mdatp health --field tamper_protection']:['mdatp health --details tamper_protection'],'tamper_mode_source');
 const s=object(d.sample,['channel','status','start','end','blocked_settings','configured_changes','tagged_entries'],'tamper_sample');
 const channel=choice(s.channel,channels[p],'tamper_sample_channel'),sampleStatus=choice(s.status,['complete','bounded-sample','unavailable'],'tamper_sample_status');
 const start=s.start==null?null:timestamp(s.start,'tamper_sample_start',now),end=s.end==null?null:timestamp(s.end,'tamper_sample_end',now);
 fail((start===null)===(end===null),400,'tamper_sample_window_pair');fail(!start||(Date.parse(end)>=Date.parse(start)&&Date.parse(end)-Date.parse(start)<=8*86400000&&Date.parse(end)<=Date.parse(observedAt)+300000),400,'tamper_sample_window_invalid');
 const count=(v,n)=>v===null?null:integer(v,0,2000,n);const blocked_settings=count(s.blocked_settings,'tamper_blocked_settings'),configured_changes=count(s.configured_changes,'tamper_configured_changes'),tagged_entries=count(s.tagged_entries,'tamper_tagged_entries');
 if(p==='windows'){fail(sampleStatus!=='complete'||!!start,400,'tamper_complete_window_required');fail(tagged_entries===null&&(sampleStatus==='unavailable'?(blocked_settings===null&&configured_changes===null):(blocked_settings!==null&&configured_changes!==null&&blocked_settings+configured_changes<=2000)),400,'tamper_windows_sample_invalid');}
 if(p==='macos'){fail(sampleStatus!=='complete'&&blocked_settings===null&&configured_changes===null&&(sampleStatus==='bounded-sample'?tagged_entries!==null:tagged_entries===null),400,'tamper_macos_sample_invalid');}
 if(p==='linux')fail(sampleStatus==='unavailable'&&start===null&&blocked_settings===null&&configured_changes===null&&tagged_entries===null,400,'tamper_linux_portal_required');
 fail(Array.isArray(d.attempts)&&d.attempts.length<=2000,400,'tamper_attempts_invalid');
 const attempts=d.attempts.map(a=>{object(a,['event_ref','observed_at','category','outcome','source'],'tamper_attempt');const event_ref=text(a.event_ref,'tamper_event_ref',64);fail(/^[a-f0-9]{64}$/.test(event_ref),400,'tamper_event_ref_hash_required');const when=timestamp(a.observed_at,'tamper_attempt_time',now);fail(Date.parse(when)<=Date.parse(observedAt),400,'tamper_attempt_after_report');const outcome=choice(a.outcome,['blocked-reported','audit-reported','observed','unknown'],'tamper_attempt_outcome');fail(p!=='linux'||outcome!=='blocked-reported',400,'tamper_linux_block_unsupported');return {event_ref,observed_at:when,category:choice(a.category,categories,'tamper_attempt_category'),outcome,source:choice(a.source,['vendor-export'],'tamper_attempt_source')};});
 fail(new Set(attempts.map(a=>a.event_ref)).size===attempts.length,400,'tamper_duplicate_attempt');
 const hex=(value,n)=>{fail(typeof value==='string'&&/^[a-f0-9]{64}$/.test(value),400,'invalid_'+n);return value;};
 const binding=d.device_binding==null?null:object(d.device_binding,['method','device_sha256'],'tamper_binding');
 const device_binding=binding?{method:choice(binding.method,p==='windows'?['mde-machines-export']:['local-mdatp'],'tamper_binding_method'),device_sha256:hex(binding.device_sha256,'tamper_device_binding')}:null;
 const portal=d.portal_export==null?null:object(d.portal_export,['source','sha256','imported_at','device_sha256','records'],'tamper_portal');
 const portal_export=portal?{source:choice(portal.source,['mde-advanced-hunting-export'],'tamper_portal_source'),sha256:hex(portal.sha256,'tamper_portal_hash'),imported_at:timestamp(portal.imported_at,'tamper_portal_imported_at',now),device_sha256:hex(portal.device_sha256,'tamper_portal_device'),records:integer(portal.records,1,2000,'tamper_portal_records')}:null;
 fail(!portal_export||(device_binding&&device_binding.device_sha256===portal_export.device_sha256&&portal_export.records===attempts.length&&Date.parse(portal_export.imported_at)>=Date.parse(observedAt)),400,'tamper_portal_binding_mismatch');
 return {platform:p,mode,status,mode_source,sample:{channel,status:sampleStatus,start,end,blocked_settings,configured_changes,tagged_entries},attempts,...(device_binding?{device_binding}:{}),...(portal_export?{portal_export}:{} )};
}
export function tamperProjection(d,{stale=false}={}){
 const p=d.platform,mode=stale?'unknown':d.mode,reportedBlocking=!stale&&(p==='windows'&&mode==='enabled'||p==='macos'&&mode==='block');
 return {...d,visibility:stale?'stale':'reporting',effective_mode:mode,reported_block_mode:reportedBlocking,prevention_verified:false,blocked_setting_observations:d.sample.status==='complete'?d.sample.blocked_settings:null,configured_change_observations:d.sample.status==='complete'?d.sample.configured_changes:null,platform_limit:p==='windows'?'local-settings-events-not-full-sensor-coverage':p==='macos'?'tagged-log-sample-does-not-prove-block':'preview-audit-only-portal-required',vendor_attempt_source_reported_only:true,execution_allowed:false};
}

// Offline Advanced Hunting response. Do not classify outcomes from unspecified AdditionalFields.
export function importTamperExport(report,raw,{windowsAgent=null,now=Date.now()}={}){
 const e=report?.events?.[0];fail(report?.schema_version==='cg.telemetry/1'&&report.events.length===1&&e?.kind==='endpoint.tamper_resilience',400,'tamper_import_requires_report');
 const p=e.details.platform,at=timestamp(e.observed_at,'tamper_report_time',now);let details=normalizeTamperResilience(e.details,e.asset.os_family,at,now),binding=details.device_binding;
 if(p==='windows'&&!binding){const agent=windowsAgent?.events?.[0],wp=agent?.details?.windows_protection,portal=wp?.edr_portal_evidence;fail(windowsAgent?.schema_version==='cg.telemetry/1'&&windowsAgent.events.length===1&&agent?.kind==='agent.inventory_report'&&agent.asset.external_id===e.asset.external_id&&agent.asset.os_family==='windows'&&portal?.source==='mde-machines-export'&&portal.entra_device_sha256===wp.entra_device_sha256&&/^[a-f0-9]{64}$/.test(portal.mde_machine_sha256||'')&&now-Date.parse(portal.exported_at)<=86400000&&Date.parse(portal.exported_at)<=now+300000,400,'tamper_windows_binding_required');binding={method:'mde-machines-export',device_sha256:portal.mde_machine_sha256};}
 fail(binding,400,'tamper_device_binding_required');fail(typeof raw==='string'&&Buffer.byteLength(raw)<=20*1024*1024,400,'tamper_export_size');let parsed;try{parsed=JSON.parse(raw.replace(/^\uFEFF/,''));}catch{fail(false,400,'invalid_tamper_export');}
 const rows=parsed.Results??parsed.results;fail(Array.isArray(rows)&&rows.length<=20000,400,'invalid_tamper_export_rows');const matches=rows.filter(r=>typeof r?.DeviceId==='string'&&/^[a-f0-9]{40}$/i.test(r.DeviceId)&&digest('cg-mde-machine/v1|'+r.DeviceId.toLowerCase())===binding.device_sha256&&r.ActionType==='TamperingAttempt');
 fail(matches.length>0&&matches.length<=2000,400,'tamper_export_no_bounded_matches');const attempts=[],seen=new Set();
 for(const r of matches){const rawTime=r.Timestamp,when=timestamp(typeof rawTime==='string'?rawTime.replace(/(\.\d{3})\d{1,4}Z$/,'$1Z'):rawTime,'tamper_portal_event_time',now);fail(Date.parse(when)<=Date.parse(at)&&Date.parse(when)>=Date.parse(at)-10*86400000,400,'tamper_export_event_outside_window');fail(typeof r.DeviceName==='string'&&r.DeviceName.length>0&&r.DeviceName.length<=500&&Number.isSafeInteger(r.ReportId)&&r.ReportId>=0,400,'tamper_export_identity_required');const event_ref=digest('cg-mde-tamper/v1|'+binding.device_sha256+'|'+r.DeviceName.toLowerCase()+'|'+rawTime+'|'+r.ReportId);if(seen.has(event_ref))continue;seen.add(event_ref);attempts.push({event_ref,observed_at:when,category:'unclassified',outcome:'unknown',source:'vendor-export'});}
 const out=structuredClone(report);out.events[0].event_id='tamper-import-'+digest(e.event_id+'|'+digest(raw)).slice(0,32);out.events[0].details=normalizeTamperResilience({...details,device_binding:binding,attempts,portal_export:{source:'mde-advanced-hunting-export',sha256:digest(raw),imported_at:new Date(now).toISOString(),device_sha256:binding.device_sha256,records:attempts.length}},p,at,now);return out;
}
