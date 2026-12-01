import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';
import {methodClass,importMfaMigration,normalizeMfaMigration,assessMfaMigration} from '../lib/mfa-migration.js';
const now=Date.now(),day=86400000,stamp=(d=0)=>new Date(now+d*day).toISOString(),at=stamp(),tenantId='00000000-0000-0000-0000-000000000192';
const refs=k=>k.repeat(64),step=(method,detail='MFA successfully completed',succeeded=true)=>({authenticationMethod:method,authenticationStepResultDetail:detail,succeeded});
const si=(id,method,opts={})=>({id,userId:'u1',appId:'a1',createdDateTime:stamp(-1),clientAppUsed:'Browser',status:{errorCode:0},authenticationDetails:[step(method)],...opts});
const reg={value:[{id:'u1',isAdmin:true,userPrincipalName:'private@fixture.invalid',methodsRegistered:['passKeyDeviceBound','mobilePhone','softwareOneTimePasscode','x509Certificate','passKeyFutureUnknown']},{id:'u2',isAdmin:true,methodsRegistered:['mobilePhone']}]};
const signins={value:[si('s1','FIDO2'),si('s2','SMS'),si('s3','OATH verification code'),si('s4','SMS',{status:{errorCode:1}}),si('s5','FIDO2',{authenticationDetails:[step('FIDO2','MFA satisfied by claim in the token')]}),si('s6','Password',{clientAppUsed:'IMAP4'}),si('s7','SMS',{status:{}}),si('s8','fido2',{authenticationDetails:[step('FIDO2','')]}),si('s9','fido2',{clientAppUsed:'unrecognized'})]};
const policy=(id,operator='AND',builtInControls=[],allowedCombinations=['fido2','windowsHelloForBusiness'])=>({id,state:'enabled',conditions:{users:{includeUsers:['All'],excludeUsers:['emergency']},applications:{includeApplications:['All']},clientAppTypes:['all']},grantControls:{operator,builtInControls,authenticationStrength:{displayName:'Phishing-resistant MFA',allowedCombinations}}});
const pol={value:[policy('p1'),policy('p2','OR',['mfa']),policy('p3','OR',[],[]),policy('p4','AND',[],['x509CertificateSingleFactor'])]};
const base={tenantId,authorizationRef:'AUTH-192-SYNTHETIC',registrationExport:reg,signinExport:signins,policyExport:pol,start:stamp(-7),end:at,observedAt:at};
const imp=(overrides={})=>importMfaMigration({...base,...overrides}),assess=(overrides={})=>assessMfaMigration(imp(overrides),{now});
test('CG-192 strict method capability matrix does not treat arbitrary passkey names, certificate or push as phishing-resistant MFA',()=>{
 assert.deepEqual(['passKeyDeviceBound','passKeySynced','FIDO2','x509Certificate','x509CertificateMultiFactor','microsoftAuthenticatorPush','softwareOneTimePasscode','mobilePhone','passKeyFake'].map(methodClass),['device-bound-passkey','synced-passkey','fido2','certificate-unspecified','certificate-mfa','push','otp','sms-voice','unknown']);
 const x=assess();assert.equal(x.matrix.find(r=>r.method==='device-bound-passkey').registered_principals,1);assert.equal(x.matrix.find(r=>r.method==='device-bound-passkey').successful_signins_observed,0);assert.equal(x.matrix.find(r=>r.method==='fido2').successful_signins_observed,2);assert.equal(x.privileged_without_registered_pr.length,1);assert.equal(x.aal3_verified,false);
});
test('CG-192 observed uses require explicit successful step and final success; token claims, failures, unknown and legacy client distinct',()=>{
 const x=assess();assert.equal(x.successful_signins,7);assert.equal(x.weak_method_successes,2);assert.equal(x.legacy_successes,1);assert.equal(x.successful_without_observed_method,2);assert.equal(x.usage_gaps.length,3);
 assert.equal(x.matrix.find(r=>r.method==='sms-voice').successful_signins_observed,1);assert.equal(x.matrix.find(r=>r.method==='otp').successful_signins_observed,1);assert.equal(x.provider_enforcement_verified,false);
 const d=imp({signinExport:undefined});assert.equal(assessMfaMigration(d,{now}).matrix.find(r=>r.method==='fido2').successful_signins_observed,null);
});
test('CG-192 conditional policy name or OR alternative cannot prove required resistant method; partial export not rollout-ready',()=>{
 const x=assess();assert.deepEqual(x.policies.map(p=>p.strength),['required-pr-strength','alternative-or-unverified','alternative-or-unverified','alternative-or-unverified']);assert.equal(x.policies[0].exclusions,true);assert.equal(x.policies[0].conditions_limited,true);
 const partial=assess({registrationExport:{...reg,'@odata.nextLink':'PRIVATE-NEXTLINK'}});assert.equal(partial.coverage.registrations,'partial');assert.equal(partial.recommendation,'complete-inventory-and-recovery-review');
 assert.throws(()=>imp({signinExport:{value:[{...signins.value[0],userId:null}]}}),/mfa_missing_export_id/);
});
test('CG-192 pilot proposal gated by independent tested emergency accounts and owner-reviewed legacy transition, never executes',()=>{
 const d=imp(),app=d.signins.find(s=>s.client==='legacy').app_sha256;
 const emergency_accounts=['a','b'].map(k=>({principal_sha256:refs(k),method:'device-bound-passkey',independent:true,monitored:true,tested_at:stamp(-1),evidence_sha256:refs('c')}));
 const legacy_exceptions=[{app_sha256:app,owner_sha256:refs('a'),control_sha256:refs('b'),migration_sha256:refs('c'),review_by:stamp(7),path:'upgrade'}];
 const ready=assess({context:{emergency_accounts,legacy_exceptions}});assert.equal(ready.recommendation,'review-privileged-pilot');assert.equal(ready.execution_allowed,false);assert.equal(ready.phases.length,5);
 for(const context of [{emergency_accounts:emergency_accounts.slice(0,1),legacy_exceptions},{emergency_accounts,legacy_exceptions:[]},{emergency_accounts,legacy_exceptions:[{...legacy_exceptions[0],review_by:stamp(-1)}]},{emergency_accounts:emergency_accounts.map(x=>({...x,method:'synced-passkey'})),legacy_exceptions}])assert.equal(assess({context}).recommendation,'complete-inventory-and-recovery-review');
 assert.throws(()=>imp({context:{emergency_accounts,legacy_exceptions:[{...legacy_exceptions[0],review_by:stamp(91)}]}}),/mfa_/);
});
test('CG-192 actual CLI and SQLite ingestion preserve only minimized evidence, source identity and freshness',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg192-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const write=(name,obj)=>{const f=path.join(dir,name);fs.writeFileSync(f,JSON.stringify(obj));return f;},out=path.join(dir,'out.json');
 const r=spawnSync(process.execPath,['scripts/mfa-migration-posture.js','--tenant-id',tenantId,'--authorization-ref','AUTH-192-SYNTHETIC','--start',stamp(-7),'--end',at,'--registrations',write('reg.json',reg),'--signins',write('sig.json',signins),'--policies',write('pol.json',pol),'--output',out],{encoding:'utf8'});assert.equal(r.status,0,r.stderr);
 const raw=fs.readFileSync(out,'utf8');for(const secret of ['private@fixture.invalid','AUTH-192-SYNTHETIC','MFA successfully completed','Phishing-resistant MFA'])assert.ok(!raw.includes(secret),secret);
 const batch=JSON.parse(raw),event=batch.events[0];let clock=Date.now();const s=new Store(':memory:');t.after(()=>s.close());const d=new Domain(s,{clock:()=>clock});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','fixture','admin',new Date(clock).toISOString());const a=d.createSource('a',{name:'CG192 test',stale_seconds:60}),b=d.createSource('a',{name:'CG192 second',stale_seconds:60});d.ingest('a',a.id,batch);d.ingest('a',b.id,batch);assert.equal(d.mfaMigration().total,2);
 const invalid=structuredClone(event);invalid.event_id+='-bad';invalid.details.signins[0].token='DO-NOT-PERSIST-CG192';assert.throws(()=>d.ingest('a',a.id,{schema_version:'cg.telemetry/1',events:[invalid]}),/unknown_mfa_signin_field/);
 assert.equal(s.all("SELECT payload FROM events WHERE payload LIKE '%DO-NOT-PERSIST-CG192%'").length,0);
 d.revokeSource('a',a.id);assert.equal(d.mfaMigration().items.find(x=>x.source_id===a.id).visibility,'stale-or-revoked');clock+=121000;assert.equal(d.mfaMigration().items.find(x=>x.source_id===b.id).visibility,'stale-or-revoked');assert.equal(s.verifyAudit().valid,true);
 assert.throws(()=>normalizeMfaMigration({...event.details,raw_password:'fixture'},event.observed_at,clock),/unknown_mfa_migration_field/);
});
