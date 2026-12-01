import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeCfa,cfaCoverage,cfaPlan,CfaPolicy} from '../lib/cfa-policy.js';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';
const now=Date.now(),at=new Date(now).toISOString(),start=new Date(now-7*86400000).toISOString(),hash='a'.repeat(64);
const p={mode:'audit',folders_status:'collected',protected_folders:[{name:'DATA',path_sha256:'b'.repeat(64)}],apps_status:'collected',allowed_apps:[{name:'fixture.exe',path_sha256:hash}],audit_window:{status:'collected',start,end:at,audit:3,block:0}};
const row=(x=p)=>({asset_id:'A',event_id:'EV',cfa:cfaCoverage({windows_protection:{cfa_policy:normalizeCfa(x)}})});
const proposal={asset_id:'A',target_mode:'block',management_ref:'Enterprise-Test',authorization_ref:'TICKET',exception_review:[{path_sha256:hash,decision:'retain',reason_ref:'BUSINESS-APP'}],business_review_ref:'BUSINESS',backup_readiness_ref:'BACKUP'};
test('CG-183 CFA inventory distinguishes custom/default folders, partial events, and disk-only modes; backup never replaced',()=>{
 const c=row().cfa;assert.equal(c.audit_hits,3);assert.equal(c.backup_replacement,false);assert.equal(c.default_folders_not_enumerated,true);
 assert.equal(row({...p,mode:'audit-disk-only'}).cfa.mode,'audit-disk-only');
 assert.equal(row({...p,audit_window:{...p.audit_window,status:'incomplete'}}).cfa.audit_hits,null);
 assert.equal(cfaCoverage({windows_protection:{cfa_policy:p}},{stale:true}).mode,'unknown');
 assert.throws(()=>normalizeCfa({...p,allowed_apps:[{name:'C:\\Users\\private\\file.exe',path_sha256:hash}]}),/cfa_name_only/);
});
test('CG-183 block requires full audit, all exception reviews and business/backup evidence; no direct execution',()=>{
 const r=cfaPlan(proposal,[row()],now);assert.equal(r.execution_allowed,false);assert.equal(r.requires_separate_enterprise_write_grant,true);
 assert.throws(()=>cfaPlan({...proposal,exception_review:[]},[row()],now),/cfa_exception_review_incomplete/);
 assert.throws(()=>cfaPlan({...proposal,exception_review:[{...proposal.exception_review[0],decision:'needs-review'}]},[row()],now),/cfa_exception_review_incomplete/);
 assert.throws(()=>cfaPlan({...proposal,backup_readiness_ref:null},[row()],now),/cfa_business_and_backup_review_required/);
 assert.throws(()=>cfaPlan(proposal,[row({...p,mode:'audit-disk-only'})],now),/cfa_measured_audit_required/);
 assert.throws(()=>cfaPlan(proposal,[row()],now+2*86400000),/cfa_measured_audit_required/);
 assert.equal(cfaPlan({...proposal,target_mode:'audit',exception_review:[],business_review_ref:null,backup_readiness_ref:null},[row({...p,mode:'disabled'})],now).previous_mode,'disabled');
});
test('CG-183 actual domain projection and SQLite independent review, changed evidence fails closed',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());let clock=now;const d=new Domain(s,{clock:()=>clock});
 for(const id of ['a','b'])s.run('INSERT INTO users VALUES (?,?,?,?,?)',id,id,'fake-hash','admin',at);
 const src=d.createSource('a',{name:'Synthetic CFA',stale_seconds:3600});
 const wp={av_service:true,av_enabled:true,av_mode:'Normal',realtime:true,signatures_age_days:0,maps_reporting:2,edr_sense_service:'running',edr_onboarding_state:1,firewall_profiles:{Domain:true,Private:true,Public:true},exploit_mitigations:{DEP:'on',CFG:'on',BottomUpASLR:'on',HighEntropyASLR:'on',SEHOP:'on',HeapIntegrity:'on'},cfa_policy:p};
 const details={agent_id:'CFA-SYNTH',agent_version:'1',platform:'windows',enrollment:{mode:'optional',enrolled_by_ref:'test',report_interval_minutes:60},channels:[{channel:'windows-system',status:'collected',events_last_hour:0,last_event_at:null,reason:null}],services:{total:0,running:0,items:[]},processes:{total:0,items:[]},protection:[],windows_protection:wp};
 const ingest=id=>d.ingest('a',src.id,{schema_version:'cg.telemetry/1',events:[{event_id:id,kind:'agent.inventory_report',observed_at:new Date(clock).toISOString(),asset:{external_id:'CFA-SYNTH',hostname:'CFA-SYNTH',os_family:'windows',device_type:'workstation',addresses:[]},details}]});
 ingest('cfa-1');const current=d.windowsProtection().items[0],manager=new CfaPolicy(s,d,{clock:()=>clock}),input={...proposal,asset_id:current.asset_id};assert.equal(current.cfa.audit_hits,3);
 const proposed=manager.request('a',input);assert.throws(()=>manager.decide('a',proposed.id,'approve'),/cfa_independent_reviewer_required/);assert.equal(manager.decide('b',proposed.id,'approve').execution_allowed,false);
 const stale=manager.request('a',input);clock+=1000;ingest('cfa-2');assert.throws(()=>manager.decide('b',stale.id,'approve'),/cfa_evidence_changed/);assert.equal(manager.decide('b',stale.id,'reject').status,'rejected');assert.equal(s.verifyAudit().valid,true);
});
