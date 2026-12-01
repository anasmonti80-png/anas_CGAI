import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import {spawnSync} from 'node:child_process';
import {Store} from '../lib/store.js';import {Domain,validateEvent} from '../lib/domain.js';
const now=Date.now(),day=86400000,stamp=n=>new Date(now+n*day).toISOString(),at=stamp(0),start=stamp(-7),scope='CG194-SYNTHETIC-SCOPE',issuer='https://issuer.fixture.invalid/tenant',ref=c=>c.repeat(64);
const controls={issuer:'reported-enforced',audience:'reported-enforced',expiry:'reported-enforced',signature:'reported-enforced',algorithm_allowlist:'reported-enforced'};
const metadata={coverage:{issuers:'collected',bindings:'collected',signals:'collected'},issuers:[{issuer,provider:'entra',keys_coverage:'collected',evidence_sha256:ref('a'),checks:controls,keys:[{kid:'private-fixture-kid',kty:'RSA',alg:'RS256',state:'active',expires_at:stamp(40),evidence_sha256:ref('b')},{kid:'retired-key',kty:'EC',alg:'ES256',state:'retired',expires_at:stamp(-2),evidence_sha256:ref('c')}]}],
 bindings:[{issuer,app_id:'fixture-app',surface:'api',audience_coverage:'collected',audiences:['https://resource.fixture.invalid/API'],evidence_sha256:ref('d'),lifetimes:[{kind:'access-token',ttl_seconds:3600,source:'reported-config',expiry_enforcement:'reported-enforced'},{kind:'refresh-token',ttl_seconds:null,source:'unknown',expiry_enforcement:'unknown'}],revocations:[{kind:'refresh-token',capability:'provider-revocation',outcome:'provider-ack-only',checked_at:stamp(-1),evidence_sha256:ref('e')},{kind:'access-token',capability:'continuous-evaluation',outcome:'denied-on-recheck',checked_at:stamp(-1),evidence_sha256:ref('f')},{kind:'app-session',capability:'application-session-end',outcome:'still-active',checked_at:stamp(-1),evidence_sha256:ref('1')}]}],
 signals:[{issuer,app_id:'fixture-app',surface:'api',event_id:'fixture-reuse',at:stamp(-1),kind:'refresh-token-reuse',result:'reported-detected',evidence_sha256:ref('2')},{issuer,app_id:'fixture-app',surface:'api',event_id:'fixture-duplicate',at:stamp(-1),kind:'duplicate-use',result:'reported-observed',evidence_sha256:ref('3')}]};
async function setup(x=metadata,opts={}){const m=await import('../lib/oauth-lifecycle.js');const d=m.importOAuthLifecycle({scopeRef:scope,authorizationRef:'CG194-AUTH',start,end:at,observedAt:at,metadata:x});return {m,d,v:m.assessOAuthLifecycle(d,{now,...opts})};}
test('CG-194 issuer, audience and key inventory is minimized with exact case-sensitive identities and expiry checks',async()=>{
 const {d,v}=await setup();assert.equal(d.issuers.length,1);assert.equal(v.issuers[0].keys.length,2);assert.equal(v.issuers[0].keys[1].expiry_state,'expired');assert.equal(v.bindings[0].audiences.length,1);assert.equal(v.bindings[0].lifetimes[0].ttl_seconds,3600);assert.equal(v.bindings[0].lifetimes[1].ttl_seconds,null);
 assert.doesNotMatch(JSON.stringify(d),/issuer\.fixture|resource\.fixture|private-fixture-kid|fixture-app|fixture-reuse/);
 const x=structuredClone(metadata);x.bindings[0].issuer=issuer.toUpperCase();await assert.rejects(setup(x),/unbound_issuer|invalid_issuer/);
});
test('CG-194 revocation acknowledgment and access denial never imply active application, SSO or support sessions ended',async()=>{
 const {v}=await setup();const r=v.bindings[0].revocation_matrix;assert.equal(r.find(x=>x.kind==='refresh-token').state,'acknowledgment-only');assert.equal(r.find(x=>x.kind==='access-token').state,'reported-denied-on-recheck');assert.equal(r.find(x=>x.kind==='app-session').state,'reported-still-active');assert.equal(r.find(x=>x.kind==='sso-session').state,'unknown');assert.equal(r.find(x=>x.kind==='support-session').state,'unknown');assert.equal(v.bindings[0].all_sessions_terminated,false);assert.equal(v.execution_allowed,false);assert.equal(v.provider_enforcement_verified,false);
});
test('CG-194 replay signal is provider-reported, duplicates are not confirmed compromise and missing signal coverage is not zero',async()=>{
 const {v}=await setup();assert.equal(v.replay_reported,1);assert.equal(v.duplicate_observed,1);assert.equal(v.compromise_confirmed,false);
 const x=structuredClone(metadata);x.coverage.signals='unavailable';x.signals=[];const s=await setup(x);assert.equal(s.v.replay_reported,null);assert.equal(s.v.duplicate_observed,null);
 const stale=await setup(metadata,{stale:true});assert.equal(stale.v.visibility,'stale-or-revoked');assert.equal(stale.v.replay_reported,null);assert.equal(stale.v.bindings.length,0);
});
test('CG-194 unknown, unsupported and out-of-window revocation evidence never becomes verified; mismatched mechanisms fail closed',async()=>{
 const x=structuredClone(metadata);x.bindings[0].revocations[1]={kind:'access-token',capability:'none-reported',outcome:'denied-on-recheck',checked_at:stamp(-1),evidence_sha256:ref('f')};await assert.rejects(setup(x),/revocation_outcome/);
 const y=structuredClone(metadata);y.bindings[0].revocations[0].checked_at=stamp(-10);await assert.rejects(setup(y),/outside_window/);
 const z=structuredClone(metadata);z.bindings[0].revocations[0].capability='application-session-end';await assert.rejects(setup(z),/revocation_capability/);
});
test('CG-194 rejects raw credentials, raw keys, duplicate records and cross-issuer signals at import and ingest',async()=>{
 for(const [section,field,value] of [['issuers','access_token','secret'],['issuers','private_key','secret'],['bindings','refresh_token','secret'],['signals','cookie','secret']]){const x=structuredClone(metadata);x[section][0][field]=value;await assert.rejects(setup(x),/unknown/);}
 const k=structuredClone(metadata);k.issuers[0].keys[0].d='secret';await assert.rejects(setup(k),/unknown/);
 const x=structuredClone(metadata);x.signals.push(x.signals[0]);await assert.rejects(setup(x),/duplicate/);
 const y=structuredClone(metadata);y.signals[0].app_id='different-app';await assert.rejects(setup(y),/unbound_binding/);
 const {m,d}=await setup();assert.throws(()=>m.normalizeOAuthLifecycle({...d,token:'secret'},at,now),/unknown/);
});
test('CG-194 binds each signal to its exact app surface and refuses stale observation windows',async()=>{
 const {v,d,m}=await setup();assert.equal(v.signals[0].surface,'api');
 const x=structuredClone(metadata);x.signals[0].surface='support';await assert.rejects(setup(x),/unbound_binding/);
 const stale=m.assessOAuthLifecycle(d,{now:now+8*day});assert.equal(stale.visibility,'stale-or-revoked');assert.equal(stale.bindings.length,0);
});
test('CG-194 real offline CLI and SQLite preserve only metadata, exact source binding and source revocation',async t=>{
 const {d}=await setup();const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg194-test-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true,maxRetries:10,retryDelay:100}));const input=path.join(dir,'in.json'),output=path.join(dir,'out.json');fs.writeFileSync(input,JSON.stringify(metadata));
 const cli=spawnSync(process.execPath,['scripts/oauth-lifecycle.js','--scope-ref',scope,'--authorization-ref','CG194-AUTH','--start',start,'--end',at,'--input',input,'--output',output],{encoding:'utf8'});assert.equal(cli.status,0,cli.stderr);const doc=JSON.parse(fs.readFileSync(output,'utf8'));assert.equal(doc.events[0].details.scope_sha256,d.scope_sha256);assert.doesNotMatch(JSON.stringify(doc),/fixture-app|issuer\.fixture|private-fixture-kid/);
 const store=new Store(':memory:');t.after(()=>store.close());const domain=new Domain(store,{clock:()=>now});store.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','x','admin',at);const src=domain.createSource('a',{name:'CG194 fixture',stale_seconds:3600});domain.ingest('a',src.id,doc);assert.equal(domain.oauthLifecycle().items[0].replay_reported,1);store.run('UPDATE sources SET revoked=1 WHERE id=?',src.id);assert.equal(domain.oauthLifecycle().items[0].visibility,'stale-or-revoked');
});

test('CG-194 telemetry asset is bound to the minimized scope and cannot carry host identities or addresses',async()=>{
 const {d}=await setup();const event={event_id:'synthetic',kind:'identity.oauth_lifecycle',observed_at:at,asset:{external_id:'oauth:'+d.scope_sha256,hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]},details:d};
 assert.doesNotThrow(()=>validateEvent(event,now));
 for(const asset of [{external_id:'different-scope'},{hostname:'private-host'},{addresses:['192.0.2.1']},{os_family:'linux'}])assert.throws(()=>validateEvent({...event,asset:{...event.asset,...asset}},now),/oauth_asset_scope/);
});
