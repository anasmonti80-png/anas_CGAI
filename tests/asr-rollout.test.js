import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeAsr,asrCoverage,buildAsrProposal,AsrRollout} from '../lib/asr-rollout.js';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';
const guid='26190899-1602-49e8-8b27-eb1d0a1ce869',now=Date.now(),at=new Date(now).toISOString(),start=new Date(now-7*86400000).toISOString();
const policy={rule_status:'collected',rules:[{id:guid,mode:'audit'}],global_exclusion_status:'collected',global_exclusions:[{name:'example.exe',path_sha256:'a'.repeat(64)}],per_rule_exclusion_status:'collected',per_rule_exclusions:[{rule_id:guid,name:'process.exe',path_sha256:'b'.repeat(64)}],audit_window:{status:'collected',start,end:at,events:[{rule_id:guid,audit:4,block:0}],unassigned_count:0}};
const row=(p=policy)=>({asset_id:'A',event_id:'EV-1',visibility:'reporting',asr:asrCoverage({windows_protection:{asr_policy:normalizeAsr(p)}})});
const proposal={asset_ids:['A'],rule_id:guid,target_mode:'block',pilot_group_ref:'authorized-pilot',authorization_ref:'LAB-TICKET',business_review_ref:'BUSINESS-REVIEW',business_impact:'reviewed-acceptable'};
test('CG-182 reports exact ASR rule mode and minimized exception names with audit counts, never execution',()=>{
 const a=row().asr;assert.equal(a.rules[0].audit_hits,4);assert.equal(a.rules[0].block_hits,0);assert.equal(a.rules[0].proposal,'review-business-impact');assert.equal(a.global_exclusions[0].name,'example.exe');assert.equal(a.execution_allowed,false);
 assert.equal(asrCoverage({windows_protection:{asr_policy:policy}},{stale:true}).visibility,'stale-agent');
 assert.equal(row({...policy,audit_window:{...policy.audit_window,status:'incomplete'}}).asr.rules[0].audit_hits,null);
 assert.equal(row({...policy,audit_window:{...policy.audit_window,events:[]}}).asr.rules[0].audit_hits,0);
});
test('CG-182 schema rejects duplicate IDs, full exclusion paths and inflated event samples',()=>{
 assert.throws(()=>normalizeAsr({...policy,rules:[...policy.rules,...policy.rules]}),/duplicate_asr_rule/);
 assert.throws(()=>normalizeAsr({...policy,global_exclusions:[{name:'C:\\Users\\private\\file.exe',path_sha256:'a'.repeat(64)}]}),/asr_exclusion_name_must_not_be_full_path/);
 assert.throws(()=>normalizeAsr({...policy,audit_window:{...policy.audit_window,events:[{rule_id:guid,audit:2000,block:1}]}}),/asr_event_limit/);
});
test('CG-182 audit first and block requires complete 7-day evidence, current audit, exclusions and reviewed business impact',()=>{
 assert.equal(buildAsrProposal(proposal,[row()],now).execution_allowed,false);
 assert.throws(()=>buildAsrProposal({...proposal,business_impact:'pending'},[row()],now),/asr_business_review_required/);
 for(const p of [{...policy,rules:[{id:guid,mode:'disabled'}]},{...policy,audit_window:{...policy.audit_window,status:'incomplete'}},{...policy,audit_window:{...policy.audit_window,start:new Date(now-86400000).toISOString()}},{...policy,audit_window:{...policy.audit_window,unassigned_count:1}}])
  assert.throws(()=>buildAsrProposal(proposal,[row(p)],now),/asr_measured_audit_required/);
 assert.throws(()=>buildAsrProposal(proposal,[row({...policy,per_rule_exclusion_status:'unavailable'})],now),/asr_exclusions_review_incomplete/);
 assert.throws(()=>buildAsrProposal(proposal,[row()],now+2*86400000),/asr_measured_audit_required/);
 const r=row({...policy,rules:[{id:guid,mode:'not-configured'}]});
 assert.equal(buildAsrProposal({...proposal,target_mode:'audit',business_impact:'pending',business_review_ref:null},[r],now).evidence[0].previous_mode,'not-configured');
 assert.throws(()=>buildAsrProposal({...proposal,asset_ids:['A','missing']},[row()],now),/asr_current_device_evidence_required/);
});
test('CG-182 actual sqlite domain ingest, independent review and evidence-change rejection; no writes or self-approval',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());let clock=now;const domain=new Domain(s,{clock:()=>clock});
 for(const id of ['a','b'])s.run('INSERT INTO users VALUES (?,?,?,?,?)',id,id,'test-hash','admin',at);
 const source=domain.createSource('a',{name:'Synthetic ASR fixture',stale_seconds:3600});
 const wd={av_service:true,av_enabled:true,av_mode:'Normal',realtime:true,signatures_age_days:0,maps_reporting:2,edr_sense_service:'running',edr_onboarding_state:1,firewall_profiles:{Domain:true,Private:true,Public:true},exploit_mitigations:{DEP:'on',CFG:'on',BottomUpASLR:'on',HighEntropyASLR:'on',SEHOP:'on',HeapIntegrity:'on'},asr_policy:policy};
 const report={agent_id:'ASR-SYNTH',agent_version:'1',platform:'windows',enrollment:{mode:'optional',enrolled_by_ref:'test',report_interval_minutes:60},channels:[{channel:'windows-system',status:'collected',events_last_hour:0,last_event_at:null,reason:null}],services:{total:0,running:0,items:[]},processes:{total:0,items:[]},protection:[],windows_protection:wd};
 const ingest=id=>domain.ingest('a',source.id,{schema_version:'cg.telemetry/1',events:[{event_id:id,kind:'agent.inventory_report',observed_at:new Date(clock).toISOString(),asset:{external_id:'ASR-SYNTH',hostname:'ASR-SYNTH',os_family:'windows',device_type:'workstation',addresses:[]},details:report}]});
 ingest('synthetic-1');const current=domain.windowsProtection().items[0];assert.equal(current.asr.rules[0].audit_hits,4);
 const manager=new AsrRollout(s,domain,{clock:()=>clock}),input={...proposal,asset_ids:[current.asset_id]};
 const p=manager.request('a',input);assert.equal(p.status,'pending');assert.throws(()=>manager.decide('a',p.id,'approve'),/asr_independent_reviewer_required/);const accepted=manager.decide('b',p.id,'approve');assert.equal(accepted.status,'reviewed');assert.equal(accepted.execution_allowed,false);
 const changed=manager.request('a',input);clock+=1000;ingest('synthetic-2');assert.throws(()=>manager.decide('b',changed.id,'approve'),/asr_evidence_changed/);assert.equal(manager.decide('b',changed.id,'reject').status,'rejected');assert.equal(s.verifyAudit().valid,true);
});
