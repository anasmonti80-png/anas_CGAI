import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeLapsHygiene,lapsHygieneCoverage,normalizeLapsAuthority,lapsAuthorityCoverage} from '../lib/laps-hygiene.js';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';
const NOW=Date.now(), DAY=86400000, stamp=(days=0)=>new Date(NOW+days*DAY).toISOString(), at=stamp();
const asset={external_id:'CG191-DEVICE',hostname:'CG191-DEVICE',os_family:'windows',device_type:'workstation',addresses:[]};
const e=(id,days,count=1)=>({id,count,latest_at:stamp(days)});
const make=(p={},events=[e(10018,-1),e(10020,-1),e(10004,-1)],status='collected')=>({policy:{status:'collected',source:'gpo',backup_target:'ad',age_days:30,...p},event_window:{status,start:stamp(-90),end:at,events}});
const projection=(d,opts={})=>lapsHygieneCoverage({windows_protection:{laps_hygiene:normalizeLapsHygiene(d,at,NOW)}},{now:NOW,...opts});
const entry=(permission,assignment='active',principal='a')=>({principal_sha256:principal.repeat(64),permission,assignment,reviewed_at:stamp(-1),evidence_sha256:'d'.repeat(64)});
const auth=(entries=[],opts={})=>({target:'entra',scope_sha256:'e'.repeat(64),export_sha256:'f'.repeat(64),authorization_sha256:'b'.repeat(64),inventory_status:'partial',entries,...opts});
const normalizeAuth=d=>normalizeLapsAuthority(d,asset,at,NOW);

test('CG-191 native AD/Entra policy and observed rotation/backup are separate from directory escrow or expiry',()=>{
 const ad=projection(make());assert.equal(ad.deployment_state,'native-configured');assert.equal(ad.rotation_state,'rotation-observed-within-policy');assert.equal(ad.backup_state,'target-backup-success-observed');assert.equal(ad.cycle_state,'success-observed');assert.equal(ad.rotation_age_days,1);
 for(const k of ['directory_escrow_verified','directory_retrieval_verified','credential_material_collected','exact_expiry_verified','cycle_link_verified','retention_complete','execution_allowed'])assert.equal(ad[k],false);
 const entra=projection(make({source:'csp',backup_target:'entra',age_days:7},[e(10020,-8),e(10029,-8),e(10005,-1),e(10004,-8)]));assert.equal(entra.rotation_state,'observed-age-exceeds-current-policy');assert.equal(entra.cycle_state,'failure-observed');assert.equal(entra.backup_state,'target-backup-success-observed');
 assert.equal(projection(make({},[e(10018,-5),e(10029,-1)])).backup_state,'different-target-success-observed');
 assert.equal(projection(make({},[])).backup_state,'unknown');
});
test('CG-191 unconfigured, disabled, legacy, inaccessible, capped and stale evidence never means native healthy',()=>{
 for(const [policy,state] of [[{status:'not-configured',source:'none',backup_target:'unknown',age_days:null},'no-native-policy-reported'],[{status:'legacy-only',source:'legacy',backup_target:'unknown',age_days:null},'legacy-only'],[{status:'unavailable',source:'unknown',backup_target:'unknown',age_days:null},'unknown'],[{status:'collected',source:'local',backup_target:'disabled',age_days:null},'native-disabled']])assert.equal(projection(make(policy,[])).deployment_state,state);
 const partial=projection(make({},[e(10018,-1,1000),e(10020,-1,1000)],'incomplete'));assert.equal(partial.rotation_state,'rotation-observed-in-incomplete-window');assert.equal(partial.backup_state,'target-backup-observed-in-incomplete-window');
 const stale=projection(make(),{stale:true});assert.equal(stale.visibility,'stale-agent');assert.equal(stale.policy,null);assert.equal(stale.rotation_state,'unknown');
 assert.equal(lapsHygieneCoverage({}).visibility,'missing-evidence');
});
test('CG-191 strict contract rejects secret fields, malformed metadata and contradictory or over-cap claims',()=>{
 for(const d of [
  {...make(),password:'FIXTURE-SHOULD-NEVER-BE-STORED'},
  make({backup_target:'entra',age_days:1}),
  make({status:'unavailable'}),
  make({},[{...e(10020,-1),Message:'secret'}]),
  make({},[e(10020,-91)]),
  make({},[e(10020,-1),e(10020,-2)]),
  make({},[e(10020,-1,2000)]),
  make({},[e(10020,-1)],'unavailable'),
 ])assert.throws(()=>normalizeLapsHygiene(d,at,NOW),/laps_/);
});
test('CG-191 Entra metadata-only, active recovery and eligible assignment are not conflated; AD rights separately reported',()=>{
 const x=lapsAuthorityCoverage(normalizeAuth(auth([entry('metadata-read','active','a'),entry('recovery-read','eligible','a'),entry('metadata-read','active','c'),entry('recovery-read','active','c')])));
 assert.equal(x.metadata_only_reported,1);assert.equal(x.active_recovery_reported,1);assert.equal(x.effective_access_verified,false);
 const ad=lapsAuthorityCoverage(normalizeAuth(auth([entry('ad-read-extended-right-candidate'),entry('ad-decrypt-authority-reported','active','c')],{target:'ad'})));
 assert.equal(ad.ad_extended_right_candidates,1);assert.equal(ad.ad_decrypt_authorities,1);assert.equal(ad.active_recovery_reported,0);
 for(const bad of [auth([entry('ad-read-extended-right-candidate')]),auth([{...entry('metadata-read'),principal_sha256:'real-name'}]),auth([{...entry('recovery-read'),credential:'NO'}]),auth([entry('recovery-read'),entry('recovery-read')]),auth([entry('metadata-read')],{inventory_status:'unavailable'})])assert.throws(()=>normalizeAuth(bad),/laps_/);
 assert.equal(lapsAuthorityCoverage(normalizeAuth(auth([entry('recovery-read')])),{stale:true}).entries.length,0);
});

test('CG-191 actual SQLite source-scoped snapshots, missing/stale/revoked state and rejected secret values never persisted',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());let now=NOW;const d=new Domain(s,{clock:()=>now});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','fixture','admin',at);const src=d.createSource('a',{name:'CG191 sanitized source',stale_seconds:60}),src2=d.createSource('a',{name:'CG191 alternate source',stale_seconds:60});
 const sample={av_service:true,av_enabled:true,av_mode:'Normal',realtime:true,signatures_age_days:1,maps_reporting:0,edr_sense_service:'stopped',edr_onboarding_state:0,firewall_profiles:{Domain:true,Private:true,Public:true},exploit_mitigations:{DEP:'on',CFG:'on',BottomUpASLR:'on',HighEntropyASLR:'on',SEHOP:'on',HeapIntegrity:'on'},laps_hygiene:make()};
 const report={agent_id:'CG191',agent_version:'1',platform:'windows',enrollment:{mode:'optional',enrolled_by_ref:'fixture',report_interval_minutes:1},channels:[{channel:'windows-system',status:'collected',events_last_hour:0,last_event_at:null,reason:null}],services:{total:0,running:0,items:[]},processes:{total:0,items:[]},protection:[],windows_protection:sample};
 const event=(id,kind,details)=>({event_id:id,kind,observed_at:new Date(now).toISOString(),asset,details});
 const put=(source,...events)=>d.ingest('a',source.id,{schema_version:'cg.telemetry/1',events});
 put(src,event('policy','agent.inventory_report',report),event('authority','identity.laps_retrieval_authority',auth([entry('recovery-read')])));
 put(src2,event('other-source','identity.laps_retrieval_authority',auth([entry('metadata-read')])));
 assert.equal(d.windowsProtection().items.find(r=>r.source_id===src.id).laps_hygiene.deployment_state,'native-configured');assert.equal(d.lapsRetrievalAuthority().total,2);assert.equal(d.lapsRetrievalAuthority({limit:1,offset:1}).items.length,1);
 now+=1000;put(src,event('new-authority','identity.laps_retrieval_authority',auth([],{inventory_status:'reported-complete'})));
 assert.equal(d.lapsRetrievalAuthority().items.find(r=>r.source_id===src.id).active_recovery_reported,0);assert.equal(d.lapsRetrievalAuthority().total,2);
 const secret='DO-NOT-PERSIST-CG191-FIXTURE';assert.throws(()=>put(src,event('bad','identity.laps_retrieval_authority',{...auth([]),password:secret})),/unknown_laps_authority_field/);
 assert.equal(s.all("SELECT payload FROM events WHERE payload LIKE ?",'%'+secret+'%').length,0);
 d.revokeSource('a',src.id);assert.equal(d.windowsProtection().items.find(r=>r.source_id===src.id).laps_hygiene.visibility,'stale-agent');assert.equal(d.lapsRetrievalAuthority().items.find(r=>r.source_id===src.id).inventory_status,'stale-or-revoked');
 now+=121000;assert.equal(d.lapsRetrievalAuthority().items.find(r=>r.source_id===src2.id).inventory_status,'stale-or-revoked');assert.equal(s.verifyAudit().valid,true);
});
