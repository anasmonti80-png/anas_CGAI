import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeControlPlane, projectControlPlane, controlPlaneRoles } from '../lib/control-plane.js';
import { ResponsePreflight } from '../lib/response-preflight.js';
import { digest } from '../lib/common.js';
import { grantDeclaredCapabilities } from './helpers/write-grant.js';
const now=Date.now(),at=new Date(now).toISOString();
const path=(override={})=>({path_ref:'PATH',identity_ref:'env-a/admin',identity_kind:'dedicated-environment-admin',identity_environment:'ENV-A',device_ref:'PAW-A',device_posture:'compliant',dedicated_device:true,target_role:'domain-controller',privilege_ref:'DC-ROLE',approval_ref:'AUTH-A',expires_at:new Date(now+3600000).toISOString(),evidence_ref:'PATH-EVIDENCE',...override});
const classification=(override={})=>({classification_ref:'CLASS',roles:controlPlaneRoles,environment:'ENV-A',evidence_ref:'CLASS-EVIDENCE',paths:[path()],...override});
const row=(override={})=>({observed_at:at,stale_seconds:3600,source_revoked:false,...normalizeControlPlane(classification(override),at,now)});
test('CG-189 classifies all five explicit roles and distinguishes source-reported paths from authorization',()=>{
 const [r]=projectControlPlane([row()],now);assert.equal(r.plane,'control-plane');assert.equal(r.roles.length,5);assert.equal(r.paths[0].state,'source-reported-scoped-path');assert.equal(r.provider_authorized,false);assert.equal(r.general_admin_permitted,false);assert.equal(r.execution_allowed,false);
 assert.throws(()=>normalizeControlPlane(classification({roles:['unknown']}),at,now),/invalid_control_plane_role/);
 assert.throws(()=>normalizeControlPlane(classification({paths:[path({token:'secret'})]}),at,now),/unknown_control_plane_path_field/);
 assert.throws(()=>normalizeControlPlane(classification({paths:[path({target_role:'unknown'})]}),at,now),/invalid_control_plane_target_role/);
 assert.throws(()=>normalizeControlPlane(classification({paths:[path({expires_at:new Date(now+25*3600000).toISOString()})]}),at,now));
});
test('CG-189 general or cross-environment identity, untrusted workstation, missing or stale approval never appear as scoped',()=>{
 const a=row({paths:[path({identity_kind:'general-admin',dedicated_device:false,approval_ref:null,device_posture:'unknown'})]});
 const b=row({environment:'ENV-B',paths:[path({identity_ref:'ENV-A/ADMIN',identity_environment:'ENV-A'})]});
 const [first,second]=projectControlPlane([a,b],now);assert.ok(first.paths[0].reasons.includes('identity-not-dedicated'));assert.ok(first.paths[0].reasons.includes('identity-cross-environment'));assert.ok(first.paths[0].reasons.includes('device-not-dedicated-compliant'));assert.ok(first.paths[0].reasons.includes('approval-missing-or-expired'));assert.ok(second.paths[0].reasons.includes('environment-mismatch'));
 assert.equal(projectControlPlane([{...row(),source_revoked:true}],now)[0].paths[0].state,'blocked-or-unverified');assert.equal(projectControlPlane([row({paths:[]})],now)[0].path_state,'unverified');
});
test('CG-189 real SQLite rejects generic response across source aliases at preview, later approval, and queue handout; unrelated assets unaffected',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());const d=new Domain(s,{clock:()=>now});
 for(const id of ['a','b']){s.run('INSERT INTO users VALUES (?,?,?,?,?)',id,id,'fixture','admin',at);s.run('INSERT INTO mfa_assertions VALUES (?,?,?,?,?,?,?)',id+'mfa',id,'session-'+id,'totp',at,new Date(now+600000).toISOString(),digest(id));}
 const src=d.createSource('a',{name:'Synthetic inventory',stale_seconds:3600}),cp=d.createSource('a',{name:'Synthetic control-plane',stale_seconds:3600}),edr=d.createSource('a',{name:'Synthetic connector',stale_seconds:3600,source_type:'response-connector'});
 const asset=x=>({external_id:x,hostname:x,os_family:'windows',device_type:'workstation',addresses:[]});
 const ev=(id,kind,details,x)=>({event_id:id,kind,observed_at:at,asset:asset(x),details});
 const put=(src,...events)=>d.ingest('a',src.id,{schema_version:'cg.telemetry/1',events});
 const refs=['CP-queued','CP-pending','CP-ordinary'];
 put(src,...refs.map((x,i)=>ev('observed'+i,'asset.observed',{},x)));
 put(edr,ev('cap','response.capability',{connector_id:'EDR',owner_system:'cyberguard-connector',capabilities:['endpoint.isolate-device'],target_asset_refs:refs,tested_at:at,evidence_ref:'FIXTURE',status:'active'},refs[0]),...refs.map((x,i)=>ev('pf'+i,'response.management_preflight',{connector_id:'EDR',action_type:'endpoint.isolate-device',target_hash:digest({device_ref:x}),protected_role:'none',management_channel_impact:'none',alternate_management:{status:'not-applicable',evidence_ref:null},captured_at:at,evidence_ref:'FIXTURE'},x)));
 grantDeclaredCapabilities(s,{clock:()=>now});
 const id=x=>s.get('SELECT id FROM assets WHERE source_id=? AND external_id=?',src.id,x).id;
 const request=x=>d.previewAction('a',{type:'endpoint.isolate-device',asset_id:id(x),target:{device_ref:x},connector_id:'EDR',authorization_ref:'FIXTURE',reason:'synthetic review',ttl_seconds:600});
 const first=request(refs[0]);d.approveAction('b',first.id);d.executeAction('a',first.id);assert.equal(d.responseJobs(edr.id).items.length,1);
 const pending=request(refs[1]);put(cp,ev('cp1','identity.control_plane',classification(),refs[0]),ev('cp2','identity.control_plane',classification(),refs[1]));
 assert.equal(d.controlPlane().total,2);assert.ok(d.controlPlane().items.every(x=>x.execution_allowed===false));assert.ok(d.isControlPlaneAsset(id(refs[0])));
 assert.throws(()=>request(refs[1]),/control_plane_requires_separate_verified_access_path/);
 assert.throws(()=>d.approveAction('b',pending.id),/control_plane_requires_separate_verified_access_path/);
 assert.equal(d.responseJobs(edr.id).items.length,0);assert.ok(request(refs[2]).id);
 const pre=new ResponsePreflight(s,{domain:d,clock:()=>now}).run({identifiers:{asset_id:id(refs[0])},action_type:'endpoint.isolate-device'});assert.ok(pre.blocking.includes('control-plane-boundary'));
 assert.equal(d.reconciliation().summary.control_plane_held,1);
 s.run("DELETE FROM events WHERE kind='identity.control_plane'");assert.ok(d.isControlPlaneAsset(id(refs[0])));assert.equal(d.controlPlane().items[0].event_id,null);assert.equal(d.responseJobs(edr.id).items.length,0);assert.throws(()=>request(refs[1]),/control_plane_requires_separate_verified_access_path/);
 assert.equal(s.verifyAudit().valid,true);
});
