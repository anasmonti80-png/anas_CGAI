import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';

const now=Date.now(),day=86400000,stamp=d=>new Date(now+d*day).toISOString(),at=stamp(0);
const tenantId='00000000-0000-0000-0000-000000000193',hash=v=>createHash('sha256').update(v).digest('hex');
const principal=id=>hash(hash(tenantId)+':principal:'+id), ref=x=>x.repeat(64);
const policy=(id,opts={})=>({id,displayName:'private policy name',state:'enabled',conditions:{users:{includeUsers:['All'],excludeUsers:['break1','break2']},applications:{includeApplications:['All']},clientAppTypes:['all'],signInRiskLevels:['medium','high'],userRiskLevels:[]},grantControls:{operator:'OR',builtInControls:['block']},...opts});
const sign=(id,opts={})=>({id,userId:'u1',appId:'app1',createdDateTime:stamp(-1),userPrincipalName:'private@fixture.invalid',ipAddress:'192.0.2.12',riskLevelDuringSignIn:'high',riskLevelAggregated:'medium',riskState:'atRisk',conditionalAccessStatus:'failure',status:{errorCode:53003},appliedConditionalAccessPolicies:[{id:'p1',result:'failure'}],...opts});
const emergency_accounts=['break1','break2'].map((id,i)=>({principal_sha256:principal(id),cloud_only:true,global_admin:true,independent:true,monitored:true,tested_at:stamp(-1),evidence_sha256:ref(i?'b':'a')}));
const license={tier:'p2',coverage:'all-in-scope',evidence_sha256:ref('c')};
const base={tenantId,authorizationRef:'CG193-SYNTHETIC',start:stamp(-7),end:at,observedAt:at,policyExport:{value:[policy('p1')]},signinExport:{value:[sign('s1')]},context:{license,emergency_accounts}};
async function setup(overrides={}){const m=await import('../lib/conditional-access-risk.js');const report=m.importConditionalAccessRisk({...base,...overrides});return {m,report,view:m.assessConditionalAccessRisk(report,{now})};}
test('CG-193 preserves hidden risk and omitted policy evaluation as unknown, not a safe sign-in',async()=>{
 const {view,report}=await setup({signinExport:{value:[sign('s1'),sign('s2',{riskLevelDuringSignIn:'hidden',riskLevelAggregated:'hidden',riskState:'unknownFutureValue',appliedConditionalAccessPolicies:undefined}),sign('s3',{riskLevelDuringSignIn:'none',riskLevelAggregated:'high',conditionalAccessStatus:'success',status:{errorCode:0},appliedConditionalAccessPolicies:[]})]}});
 assert.equal(view.signins.length,3);assert.equal(view.high_during_signin,1);assert.equal(view.high_aggregated,1);assert.equal(view.hidden_or_unknown,1);
 assert.equal(view.signins[1].risk_during,'hidden');assert.equal(view.signins[1].evaluation_visibility,'unavailable');assert.equal(view.signins[2].evaluation_visibility,'reported');
 assert.equal(view.signins[0].evaluations[0].result,'failure');assert.equal(view.provider_enforcement_verified,false);
 assert.doesNotMatch(JSON.stringify(report),/private@fixture|192\.0\.2\.12|private policy name/);
});
test('CG-193 distinguishes risk policy types, disabled/report-only and unrecognized controls; detects mixed risk conditions',async()=>{
 const conditions=policy('p1').conditions;
 const {view}=await setup({policyExport:{value:[policy('p1'),policy('p2',{state:'enabledForReportingButNotEnforced',conditions:{...conditions,signInRiskLevels:[],userRiskLevels:['high']},grantControls:{operator:'AND',builtInControls:['mfa','passwordChange']}}),policy('p3',{conditions:{...conditions,userRiskLevels:['high']},grantControls:{operator:'OR',builtInControls:['futureControl']}}),policy('p4',{state:'disabled'})]}});
 assert.deepEqual(view.policies.map(p=>p.risk_type),['sign-in','user','mixed','sign-in']);assert.deepEqual(view.policies.map(p=>p.state),['enabled','report-only','enabled','disabled']);
 assert.ok(view.policies[2].warnings.includes('mixed-risk-conditions'));assert.ok(view.policies[2].warnings.includes('unrecognized-grant-controls'));
 assert.equal(view.policies[1].controls.includes('password-change'),true);
});
test('CG-193 broad blocks never execute and emergency exclusion requires two separately tested direct accounts and license evidence',async()=>{
 const good=await setup();assert.equal(good.view.emergency_readiness,'two-reported-tested-independent-accounts');assert.equal(good.view.policies[0].emergency_exclusion,'direct-exclusion-reported');assert.equal(good.view.recommendation,'review-report-only-pilot');assert.equal(good.view.execution_allowed,false);
 for(const context of [{license,emergency_accounts:emergency_accounts.slice(0,1)},{license:{...license,tier:'p1'},emergency_accounts},{license:{...license,coverage:'partial'},emergency_accounts},{license,emergency_accounts:emergency_accounts.map(x=>({...x,tested_at:stamp(-100)}))}]){
  const {view}=await setup({context});assert.equal(view.recommendation,'resolve-visibility-license-or-lockout-gaps');assert.equal(view.execution_allowed,false);
 }
 const {view}=await setup({policyExport:{value:[policy('p1',{conditions:{...policy('p1').conditions,users:{includeUsers:['All'],excludeUsers:['break1'],excludeGroups:['some-group']}}})]}});
 assert.equal(view.policies[0].emergency_exclusion,'unverified');assert.ok(view.policies[0].warnings.includes('administrator-lockout-risk'));assert.equal(view.recommendation,'resolve-visibility-license-or-lockout-gaps');
});
test('CG-193 incomplete and stale inputs cannot support a rollout review; duplicate records and raw normalized fields are rejected',async()=>{
 const {m,report,view}=await setup({signinExport:{value:[sign('s1')],'@odata.nextLink':'PRIVATE-PAGE-LINK'}});
 assert.equal(view.coverage.signins,'partial');assert.equal(view.recommendation,'resolve-visibility-license-or-lockout-gaps');assert.doesNotMatch(JSON.stringify(report),/PRIVATE-PAGE-LINK/);
 assert.equal(m.assessConditionalAccessRisk(report,{now,stale:true}).recommendation,'resolve-visibility-license-or-lockout-gaps');
 await assert.rejects(setup({signinExport:{value:[sign('s1'),sign('s1')]}}),/duplicate/);
 await assert.rejects(setup({signinExport:{value:[sign('s1',{createdDateTime:stamp(-8)})]}}),/outside_window/);
 assert.throws(()=>m.normalizeConditionalAccessRisk({...report,password:'never-collect'},at,now),/unknown/);
});
test('CG-193 missing risk definition, hidden signal or unknown evaluation cannot be treated as complete',async()=>{
 const c=policy('p1').conditions;
 const absent=await setup({policyExport:{value:[policy('p1'),policy('p2',{conditions:{users:c.users,applications:c.applications,clientAppTypes:c.clientAppTypes}})]}});
 assert.ok(absent.view.policies[1].warnings.includes('risk-conditions-not-reported'));assert.equal(absent.view.recommendation,'resolve-visibility-license-or-lockout-gaps');
 const hidden=await setup({signinExport:{value:[sign('s1'),sign('s2',{riskLevelDuringSignIn:'hidden'})]}});assert.equal(hidden.view.recommendation,'resolve-visibility-license-or-lockout-gaps');
 const unknown=await setup({signinExport:{value:[sign('s1',{appliedConditionalAccessPolicies:[{id:'p1',result:'unknownFutureValue'}]})]}});assert.equal(unknown.view.recommendation,'resolve-visibility-license-or-lockout-gaps');
});
test('CG-193 real CLI and SQLite preserve minimized tenant-bound evidence and fail closed after source revocation',async t=>{
 const {report}=await setup();const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg193-test-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true,maxRetries:10,retryDelay:100}));
 const files={policies:base.policyExport,signins:base.signinExport,context:base.context};const args=[];
 for(const [k,v] of Object.entries(files)){const p=path.join(dir,k+'.json');fs.writeFileSync(p,JSON.stringify(v));args.push('--'+k,p);}const output=path.join(dir,'out.json');
 const cli=spawnSync(process.execPath,['scripts/conditional-access-risk.js','--tenant-id',tenantId,'--authorization-ref',base.authorizationRef,'--start',base.start,'--end',base.end,...args,'--output',output],{encoding:'utf8'});assert.equal(cli.status,0,cli.stderr);
 const doc=JSON.parse(fs.readFileSync(output,'utf8'));assert.equal(doc.events[0].details.tenant_sha256,report.tenant_sha256);assert.doesNotMatch(JSON.stringify(doc),/private@fixture|192\.0\.2\.12|private policy name/);
 const s=new Store(':memory:');t.after(()=>s.close());const d=new Domain(s,{clock:()=>now});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','x','admin',at);const src=d.createSource('a',{name:'Risk evidence',stale_seconds:3600});d.ingest('a',src.id,doc);
 const v=d.conditionalAccessRisk().items[0];assert.equal(v.high_during_signin,1);assert.equal(v.execution_allowed,false);
 s.run('UPDATE sources SET revoked=1 WHERE id=?',src.id);const stale=d.conditionalAccessRisk().items[0];assert.equal(stale.visibility,'stale-or-revoked');assert.equal(stale.signins.length,0);
});
