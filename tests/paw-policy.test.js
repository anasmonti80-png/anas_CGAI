import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizePawAssessment, evaluatePawAssessment } from '../lib/paw-policy.js';
const now=Date.now(),at=new Date(now).toISOString(),target='TARGET',stamp=ms=>new Date(now+ms).toISOString();
const identity={admin_ref:'ADMIN-01',standard_ref:'USER-01',separation:'separate',evidence_ref:'ID-EVIDENCE'};
const device={device_ref:'PAW-01',ownership:'corporate',management:'managed',dedication:'dedicated',hardening:'hardened',evidence_ref:'DEVICE-EVIDENCE'};
const assessment=(override={})=>({session_ref:'SESSION',policy_ref:'POLICY',environment:'ENV',identity,device,outcome:'allowed',outcome_evidence_ref:'SIGNIN',exception:null,...override});
const exception=(override={})=>({mode:'planned',request_ref:'REQ',reason_ref:'REASON',requested_by:'REQUESTER',reviewed_by:'REVIEWER',approval_ref:'APPROVAL',valid_from:stamp(-3600000),valid_until:stamp(3600000),admin_ref:'ADMIN-01',device_ref:'PAW-01',target_ref:target,environment:'ENV',incident_ref:null,recovery_ref:null,post_review_ref:null,...override});
const check=(d,when=at)=>evaluatePawAssessment(normalizePawAssessment(d,target,when,now),when);
test('CG-190 verified reported separate account plus corporate managed dedicated hardened device is compliant; evidence is not provider authorization',()=>{
 const d=check(assessment());assert.equal(d.policy_state,'reported-compliant');assert.equal(d.observed_state,'reported-allowed');assert.equal(d.provider_policy_verified,false);assert.equal(d.execution_allowed,false);
 assert.equal(check(assessment({outcome:'unknown',outcome_evidence_ref:null})).observed_state,'outcome-unverified');
 assert.throws(()=>check(assessment({identity:{...identity,standard_ref:'admin-01'}})),/paw_separate_account_requires_distinct_refs/);
 assert.throws(()=>check(assessment({device:{...device,evidence_ref:null}})),/paw_device_status_requires_evidence/);
 assert.throws(()=>check(assessment({outcome_evidence_ref:null})),/paw_observed_outcome_requires_evidence/);
 assert.throws(()=>check(assessment({identity:{...identity,password:'fixture'}})),/unknown_paw_identity_field/);
});
test('CG-190 personal, unmanaged, shared identity, unknown evidence and denied outcomes remain distinct and cannot be exempted',()=>{
 const personal={...device,ownership:'personal',management:'unmanaged'};
 const r=check(assessment({device:personal,exception:exception()}));assert.equal(r.policy_state,'policy-block-required');assert.equal(r.observed_state,'observed-policy-gap');assert.ok(r.exception_gaps.includes('non-exceptionable-baseline'));
 const denied=check(assessment({device:personal,outcome:'denied'}));assert.equal(denied.observed_state,'reported-denied');
 const shared=check(assessment({identity:{...identity,separation:'shared'},exception:exception()}));assert.ok(shared.policy_would_block);
 const unknown=check(assessment({device:{...device,hardening:'unknown'}}));assert.equal(unknown.policy_state,'unverified');assert.equal(unknown.observed_state,'observed-policy-gap');
});
test('CG-190 bounded planned and emergency exceptions require exact scope and independent review; emergency needs incident/recovery and post-review',()=>{
 const weaker={...device,hardening:'noncompliant',dedication:'shared'};
 const planned=check(assessment({device:weaker,exception:exception()}));assert.equal(planned.policy_state,'reported-scoped-exception');assert.equal(planned.provider_policy_verified,false);
 for(const [override,reason] of [[{reviewed_by:'requester'},'independent-approval-unverified'],[{reviewed_by:'ADMIN-01'},'independent-approval-unverified'],[{target_ref:'OTHER'},'exception-scope-mismatch'],[{device_ref:'OTHER'},'exception-scope-mismatch'],[{environment:'OTHER'},'exception-scope-mismatch'],[{valid_from:stamp(-7200000),valid_until:stamp(-3600000)},'exception-outside-window']]){
  const r=check(assessment({device:weaker,exception:exception(override)}));assert.equal(r.policy_state,'policy-block-required');assert.ok(r.exception_gaps.includes(reason));
 }
 const missing=check(assessment({device:weaker,exception:exception({mode:'emergency'})}));assert.ok(missing.exception_gaps.includes('emergency-documentation-missing'));
 const emergency=check(assessment({device:weaker,exception:exception({mode:'emergency',incident_ref:'INC',recovery_ref:'REC'})}));assert.equal(emergency.policy_state,'reported-scoped-exception');assert.equal(emergency.exception_post_review_pending,true);
 assert.throws(()=>check(assessment({device:weaker,exception:exception({mode:'emergency',valid_until:stamp(5*3600000)})})),/paw_exception_duration_exceeded/);
});
test('CG-190 actual SQLite ingests scoped source-reported sign-ins, alerts a real distinction and never alters control-plane gate',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());const d=new Domain(s,{clock:()=>now});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','fixture','admin',at);
 const src=d.createSource('a',{name:'Synthetic PAW fixture',stale_seconds:3600}),asset={external_id:target,hostname:target,os_family:'windows',device_type:'server',addresses:[]};
 const ev=(id,kind,details)=>({event_id:id,kind,observed_at:at,asset,details});
 const put=(...events)=>d.ingest('a',src.id,{schema_version:'cg.telemetry/1',events});
 put(ev('cp','identity.control_plane',{classification_ref:'CP',roles:['pam'],environment:'ENV',evidence_ref:'EVIDENCE',paths:[]}));
 const personal={...device,ownership:'personal',management:'unmanaged'};
 put(ev('denied','identity.paw_assessment',assessment({session_ref:'DENIED',device:personal,outcome:'denied'})),ev('allowed','identity.paw_assessment',assessment({session_ref:'ALLOWED',device:personal})),ev('good','identity.paw_assessment',assessment({session_ref:'GOOD'})));
 assert.equal(d.pawAssessments().total,3);assert.equal(d.pawAssessments({q:'ALLOWED'}).items.find(r=>r.session_ref==='ALLOWED').observed_state,'observed-policy-gap');assert.equal(d.pawAssessments().items.find(r=>r.session_ref==='GOOD').policy_state,'reported-compliant');
 const alerts=s.all("SELECT rule_id FROM alerts WHERE rule_id='CG-PAW-POLICY-190'");assert.equal(alerts.length,1);
 const assetId=s.get('SELECT id FROM assets WHERE external_id=?',target).id;assert.throws(()=>d.requireControlPlaneWriteBoundary(assetId),/control_plane_requires_separate_verified_access_path/);assert.equal(s.verifyAudit().valid,true);
});
