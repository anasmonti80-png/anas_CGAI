import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeTamperResilience,tamperProjection,importTamperExport} from '../lib/tamper-resilience.js';
import {collectTamper,createTamperBatch} from '../scripts/agent/collect-tamper-resilience.js';
import {evaluateDetections} from '../lib/detection-rules.js';
import {digest} from '../lib/common.js';
import {Domain} from '../lib/domain.js';import {Store} from '../lib/store.js';
const now=Date.now(),at=new Date(now).toISOString(),start=new Date(now-7*86400000).toISOString();
const empty=(channel)=>({channel,status:'unavailable',start:null,end:null,blocked_settings:null,configured_changes:null,tagged_entries:null});
const source={windows:'Get-MpComputerStatus.IsTamperProtected',macos:'mdatp health --field tamper_protection',linux:'mdatp health --details tamper_protection'};
const fixture=(platform,mode)=>({platform,mode,status:mode==='unknown'?'unavailable':'collected',mode_source:source[platform],sample:empty(platform==='windows'?'defender-operational':platform==='macos'?'defender-core-sample':'portal-required'),attempts:[]});
const norm=d=>normalizeTamperResilience(d,d.platform,at,now);
test('CG-184 prevents audit from becoming verified block, across Windows/macOS/Linux',()=>{
 for(const [p,m] of [['windows','enabled'],['macos','block'],['macos','audit'],['linux','audit']]){const v=tamperProjection(norm(fixture(p,m)));assert.equal(v.reported_block_mode,m==='block'||m==='enabled');assert.equal(v.prevention_verified,false);assert.equal(v.execution_allowed,false);}
 assert.throws(()=>norm(fixture('linux','block')),/invalid_tamper_mode/);assert.throws(()=>normalizeTamperResilience(fixture('windows','enabled'),'linux',at,now),/tamper_platform_mismatch/);
 assert.equal(tamperProjection(norm(fixture('macos','block')),{stale:true}).reported_block_mode,false);
 assert.throws(()=>norm({...fixture('linux','audit'),status:'error'}),/tamper_mode_status_mismatch/);
});
test('CG-184 blocked Windows setting observations differ from config changes, macOS tagged samples and unknown missing evidence',()=>{
 const w={...fixture('windows','enabled'),sample:{...empty('defender-operational'),status:'complete',start,end:at,blocked_settings:2,configured_changes:4}};
 let v=tamperProjection(norm(w));assert.equal(v.blocked_setting_observations,2);assert.equal(v.configured_change_observations,4);assert.equal(v.prevention_verified,false);
 v=tamperProjection(norm({...w,sample:{...w.sample,status:'bounded-sample'}}));assert.equal(v.blocked_setting_observations,null);assert.equal(tamperProjection(norm(fixture('windows','unknown'))).blocked_setting_observations,null);
 assert.throws(()=>norm({...w,sample:{...w.sample,blocked_settings:2000,configured_changes:1}}),/tamper_windows_sample_invalid/);
 const mac={...fixture('macos','block'),sample:{...empty('defender-core-sample'),status:'bounded-sample',tagged_entries:3}};assert.equal(tamperProjection(norm(mac)).sample.tagged_entries,3);assert.equal(tamperProjection(norm(mac)).blocked_setting_observations,null);
 assert.throws(()=>norm({...mac,sample:{...mac.sample,status:'complete'}}),/tamper_macos_sample_invalid/);
});
test('CG-184 explicit source-reported attempt types and outcome records; no raw paths/commands or Linux block',()=>{
 const a={event_ref:'f'.repeat(64),observed_at:at,category:'sensor-file-change',outcome:'audit-reported',source:'vendor-export'},l={...fixture('linux','audit'),attempts:[a]};
 assert.equal(norm(l).attempts[0].category,'sensor-file-change');assert.equal(tamperProjection(norm(l)).vendor_attempt_source_reported_only,true);
 for(const bad of [{...a,command:'unexpected'}, {...a,event_ref:'raw private path'},{...a,outcome:'blocked-reported'}])assert.throws(()=>norm({...l,attempts:[bad]}));
 assert.throws(()=>norm({...l,attempts:[a,a]}),/tamper_duplicate_attempt/);
});
test('CG-184 collector only calls documented read commands and parses strict modes or reports unavailability',()=>{
 let calls=[];const mock=(output)=>((exe,args)=>{calls.push([exe,args]);return {status:0,stdout:output};});
 const mac=collectTamper('macos',{run:mock('"block"\n'),readLog:()=>4});assert.equal(mac.mode,'block');assert.equal(mac.sample.tagged_entries,4);assert.deepEqual(calls[0],['mdatp',['health','--field','tamper_protection']]);
 const linux=collectTamper('linux',{run:mock('tamper_protection_enforcement_level : "audit"\ntamper_protection_errors : []')});assert.equal(linux.mode,'audit');assert.deepEqual(calls[1],['mdatp',['health','--details','tamper_protection']]);assert.equal(collectTamper('linux',{run:mock('tamper_protection_enforcement_level : "block"')}).status,'unsupported');
 assert.equal(collectTamper('macos',{run:()=>({status:null,error:{code:'ENOENT'}}),readLog:()=>null}).status,'not-installed');
 const windows=collectTamper('windows',{run:mock(JSON.stringify({mode:'enabled',status:'collected',sample:empty('defender-operational')}))});assert.equal(windows.mode,'enabled');assert.equal(calls.at(-1)[0],'powershell.exe');const ps=Buffer.from(calls.at(-1)[1].at(-1),'base64').toString('utf16le');assert.match(ps,/Get-MpComputerStatus/);assert.match(ps,/Get-WinEvent/);assert.doesNotMatch(ps,/Set-MpPreference|Stop-Service|Remove-Item/);
});
test('CG-184 real SQLite ingest and current vs stale per source, and local read-only collector actual platform',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());let clock=now;const d=new Domain(s,{clock:()=>clock});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','fake','admin',at);
 const src=d.createSource('a',{name:'CG184 synthetic',stale_seconds:60});const input=createTamperBatch('macos',{now,hostname:'CG184-FIXTURE',details:fixture('macos','block')});d.ingest('a',src.id,input);
 assert.equal(d.tamperResilience({q:'CG184-FIXTURE'}).items[0].reported_block_mode,true);clock+=61000;assert.equal(d.tamperResilience().items[0].visibility,'stale');
 const current={win32:'windows',darwin:'macos',linux:'linux'}[process.platform],actual=collectTamper(current);const real=createTamperBatch(current,{now:Date.now(),details:actual});d.ingest('a',src.id,real);const v=d.tamperResilience({q:real.events[0].asset.external_id}).items[0];assert.equal(v.platform,current);assert.equal(v.prevention_verified,false);assert.equal(v.execution_allowed,false);if(process.env.GITHUB_ACTIONS==='true'){if(current==='windows')assert.notEqual(v.status,'error');console.log('CG-184 REAL tamper resilience evidence:',JSON.stringify({platform:v.platform,mode:v.effective_mode,status:v.status,sample_status:v.sample.status,blocked_settings:v.sample.blocked_settings,configuration_changes:v.sample.configured_changes,tagged_entries:v.sample.tagged_entries,platform_limit:v.platform_limit,prevention_verified:v.prevention_verified}));}
});

test('CG-184 new detection is review-only, positive reported attempts or blocked settings; config changes alone are not malicious',()=>{
 const w={...fixture('windows','enabled'),sample:{...empty('defender-operational'),status:'complete',start,end:at,blocked_settings:0,configured_changes:4}};
 assert.equal(evaluateDetections('endpoint.tamper_resilience',norm(w)).length,0);
 const hits=evaluateDetections('endpoint.tamper_resilience',norm({...w,sample:{...w.sample,blocked_settings:1}}));assert.equal(hits[0].rule.id,'CG-TAMPER-184');assert.equal(hits[0].rule.severity,'medium');
 const l={...fixture('linux','audit'),attempts:[{event_ref:'a'.repeat(64),observed_at:at,category:'sensor-stop',outcome:'audit-reported',source:'vendor-export'}]};assert.equal(evaluateDetections('endpoint.tamper_resilience',norm(l)).length,1);
});

test('CG-184 authorized offline Advanced Hunting export binds exact device, minimizes identifiers, deduplicates and never guesses outcome',()=>{
 const id='a'.repeat(40),h=digest('cg-mde-machine/v1|'+id),details={...fixture('linux','audit'),device_binding:{method:'local-mdatp',device_sha256:h}},report=createTamperBatch('linux',{now,hostname:'CG184-FIXTURE',details});
 const record={DeviceId:id,DeviceName:'private-vendor-device',Timestamp:at,ReportId:1,ActionType:'TamperingAttempt',AdditionalFields:'private-path-or-command'};const raw=JSON.stringify({Results:[record,record,{...record,DeviceId:'b'.repeat(40)},{...record,ActionType:'Other'}]});
 const out=importTamperExport(report,raw,{now}),d=out.events[0].details;assert.equal(d.attempts.length,1);assert.equal(d.attempts[0].category,'unclassified');assert.equal(d.attempts[0].outcome,'unknown');assert.equal(d.portal_export.records,1);assert.equal(d.portal_export.sha256,digest(raw));assert.notEqual(out.events[0].event_id,report.events[0].event_id);assert.ok(!JSON.stringify(out).includes('private-vendor-device'));assert.ok(!JSON.stringify(out).includes('private-path-or-command'));
 assert.throws(()=>importTamperExport(report,JSON.stringify({Results:[{...record,DeviceId:'b'.repeat(40)}]}),{now}),/tamper_export_no_bounded_matches/);
 const win=createTamperBatch('windows',{now,hostname:'CG184-FIXTURE',details:fixture('windows','enabled')});assert.throws(()=>importTamperExport(win,raw,{now}),/tamper_windows_binding_required/);
 const wp={entra_device_sha256:'e'.repeat(64),edr_portal_evidence:{source:'mde-machines-export',entra_device_sha256:'e'.repeat(64),mde_machine_sha256:h,exported_at:at}};const agent={schema_version:'cg.telemetry/1',events:[{kind:'agent.inventory_report',asset:win.events[0].asset,details:{windows_protection:wp}}]};assert.equal(importTamperExport(win,raw,{windowsAgent:agent,now}).events[0].details.device_binding.method,'mde-machines-export');
 const b=collectTamper('linux',{run:(exe,args)=>({status:0,stdout:args.includes('edr_device_id')?'"'+id+'"':'tamper_protection_enforcement_level : "audit"'}),collectBinding:true});assert.equal(b.device_binding.device_sha256,h);
});
