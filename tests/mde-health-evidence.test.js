import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {entraBinding, importMdeHealth} from '../lib/mde-health-evidence.js';
import {normalizeWindowsProtection, protectionCoverage} from '../lib/windows-protection.js';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';
const id='12345678-1234-4234-8234-123456789abc', other='87654321-1234-4234-8234-123456789abc';
const binding=entraBinding(id), now=Date.now(), at=new Date(now).toISOString(), old=new Date(now-25*3600000).toISOString();
const sample={av_service:true,av_enabled:true,av_mode:'Normal',realtime:true,signatures_age_days:0,maps_reporting:2,cloud_connectivity:'validated',edr_sense_service:'running',edr_onboarding_state:1,entra_device_sha256:binding,firewall_profiles:{Domain:true,Private:true,Public:true},exploit_mitigations:{DEP:'on',CFG:'on',BottomUpASLR:'on',HighEntropyASLR:'on',SEHOP:'on',HeapIntegrity:'on'}};
const agent={schema_version:'cg.telemetry/1',events:[{event_id:'MDE-SYNTH-1',kind:'agent.inventory_report',observed_at:at,asset:{external_id:'SYNTHETIC',hostname:'SYNTHETIC',os_family:'windows',device_type:'workstation',addresses:[]},details:{agent_id:'MDE-SYNTH',agent_version:'1',platform:'windows',enrollment:{mode:'optional',enrolled_by_ref:'synthetic-test',report_interval_minutes:60},channels:[{channel:'windows-system',status:'collected',events_last_hour:0,last_event_at:null,reason:null}],services:{total:0,running:0,items:[]},processes:{total:0,items:[]},protection:[],windows_protection:sample}}]};
const machine={id:'a'.repeat(40),aadDeviceId:id,computerDnsName:'Private-portal-host.example.test',osPlatform:'Windows11',healthStatus:'Active',onboardingStatus:'Onboarded',lastSeen:at,lastIpAddress:'192.0.2.11',unrelated:'never copy'};
const raw=(...m)=>JSON.stringify({value:m});
const portalOf=a=>a.events[0].details.windows_protection;
test('CG-181 portal evidence binds unique exact Entra device ID and never copies raw portal identifiers',()=>{
 const out=importMdeHealth(agent,raw(machine),at,now);
 assert.equal(portalOf(out).edr_portal_evidence.entra_device_sha256,binding);
 assert.equal(entraBinding(id.toUpperCase()),binding);
 assert.equal(sample.edr_portal_evidence,undefined);
 const p=portalOf(out).edr_portal_evidence;
 for(const forbidden of [id,machine.id,machine.computerDnsName,machine.lastIpAddress,machine.unrelated])assert.ok(!JSON.stringify(p).includes(forbidden));
 const coverage=protectionCoverage({windows_protection:normalizeWindowsProtection(portalOf(out))},{now});
 assert.equal(coverage.edr.detail.portal_health,'portal-reported-active');
 assert.equal(coverage.edr_sensor_locally_and_portal_reported_active,true);
 assert.equal(coverage.edr_portal_verified,false);assert.equal(coverage.prevention_verified,false);
});
test('CG-181 mismatched/no Entra identity, duplicate records, incomplete pages and unsafe vendor data fail closed',()=>{
 assert.throws(()=>importMdeHealth(agent,raw({...machine,aadDeviceId:other,computerDnsName:'SYNTHETIC'}),at,now),/mde_no_matching_device/);
 assert.throws(()=>importMdeHealth(agent,raw(machine,{...machine,id:'b'.repeat(40)}),at,now),/mde_ambiguous_device_binding/);
 assert.throws(()=>importMdeHealth(agent,JSON.stringify({value:[machine],'@odata.nextLink':'https://example.test/next'}),at,now),/mde_export_incomplete/);
 assert.throws(()=>importMdeHealth(agent,raw({...machine,osPlatform:'Linux'}),at,now),/mde_not_windows_machine/);
 assert.throws(()=>importMdeHealth(agent,raw({...machine,healthStatus:'OK'}),at,now),/invalid_mde_health_status/);
 const missing=structuredClone(agent);delete portalOf(missing).entra_device_sha256;
 assert.throws(()=>importMdeHealth(missing,raw(machine),at,now),/mde_requires_entra_device_binding/);
 const forged=portalOf(importMdeHealth(agent,raw(machine),at,now));forged.edr_portal_evidence.entra_device_sha256=entraBinding(other);
 assert.throws(()=>normalizeWindowsProtection(forged),/mde_device_binding_mismatch/);
});
test('CG-181 stale, incomplete and conflicting portal evidence never becomes a positive local+portal health claim',()=>{
 for(const [m,expected] of [[{...machine,lastSeen:old},'portal-report-stale'],[{...machine,healthStatus:'ImpairedCommunication'},'portal-reported-gap'],[{...machine,healthStatus:'Unknown'},'portal-report-unknown'],[{...machine,onboardingStatus:'CanBeOnboarded'},'portal-reported-gap']]){
  const c=protectionCoverage({windows_protection:normalizeWindowsProtection(portalOf(importMdeHealth(agent,raw(m),at,now)))},{now});assert.equal(c.edr.detail.portal_health,expected);assert.equal(c.edr_sensor_locally_and_portal_reported_active,false);assert.equal(c.compromise_proven,false);
 }
 const p=portalOf(importMdeHealth(agent,raw(machine),at,now));
 assert.equal(protectionCoverage({windows_protection:p},{now,stale:true}).edr_sensor_locally_and_portal_reported_active,false);
 assert.equal(protectionCoverage({windows_protection:{...p,edr_sense_service:'stopped'}},{now}).edr_sensor_locally_and_portal_reported_active,false);
 assert.equal(protectionCoverage({windows_protection:p},{now:now+25*3600000}).edr.detail.portal_health,'portal-report-stale');
});
test('CG-181 offline CLI creates one private enriched file and actual ingest exposes linked portal report',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg181-mde-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const a=path.join(dir,'agent.json'),m=path.join(dir,'mde.json'),o=path.join(dir,'enriched.json');
 fs.writeFileSync(a,JSON.stringify(agent));fs.writeFileSync(m,raw(machine));
 const run=()=>spawnSync(process.execPath,['scripts/import-mde-health.js',a,m,at,o],{encoding:'utf8'});
 assert.equal(run().status,0);assert.equal(run().status,1);
 if(process.platform!=='win32')assert.equal(fs.statSync(o).mode&0o777,0o600);
 const s=new Store(':memory:');t.after(()=>s.close());const d=new Domain(s,{clock:()=>now});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','not-a-password','admin',at);
 const origin=d.createSource('a',{name:'Synthetic portal export fixture',stale_seconds:3600});
 d.ingest('a',origin.id,JSON.parse(fs.readFileSync(o,'utf8')));
 const result=d.windowsProtection().items[0];assert.equal(result.edr.detail.portal_health,'portal-reported-active');assert.equal(result.edr_portal_verified,false);assert.ok(result.event_id);assert.equal(result.source_id,origin.id);
});

test('CG-181 portal evidence uses the same injected clock as Windows telemetry validation', () => {
 const verifiedAt = Date.UTC(2026, 0, 12, 10);
 const observedAt = new Date(verifiedAt).toISOString();
 const portal = portalOf(importMdeHealth(agent, raw({...machine, lastSeen: observedAt}), observedAt, verifiedAt));
 assert.equal(normalizeWindowsProtection(portal, observedAt, verifiedAt).edr_portal_evidence.exported_at, observedAt);
 const later = new Date(verifiedAt + 300001).toISOString();
 assert.throws(() => normalizeWindowsProtection({
   ...portal, edr_portal_evidence: {...portal.edr_portal_evidence, exported_at: later}
 }, observedAt, verifiedAt), /invalid_mde_exported_at/);
});
