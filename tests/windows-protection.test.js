import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeWindowsProtection, protectionCoverage } from '../lib/windows-protection.js';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
const sample={av_service:true,av_enabled:true,av_mode:'Normal',realtime:true,signatures_age_days:1,maps_reporting:2,edr_sense_service:'running',edr_onboarding_state:1,firewall_profiles:{Domain:true,Private:false,Public:null},exploit_mitigations:{DEP:'on',CFG:'off',BottomUpASLR:'default',HighEntropyASLR:null,SEHOP:'on',HeapIntegrity:'on'}};
test('CG-181 device settings and local sensor never imply protection guarantee or vendor portal health',()=>{
 const d=protectionCoverage({windows_protection:normalizeWindowsProtection(sample)});
 assert.equal(d.antivirus.state,'reported-on');assert.equal(d.realtime.state,'reported-on');assert.equal(d.signatures.state,'reported-current');assert.equal(d.cloud.state,'configured');assert.equal(d.edr.state,'local-sensor-running');assert.equal(d.edr.detail.portal_health,'not-verified');
 assert.equal(d.firewall.Private.state,'reported-off');assert.equal(d.firewall.Public.state,'unknown');assert.equal(d.exploit.BottomUpASLR.state,'default-unverified');
 for(const k of ['product_presence_proves_protection','compromise_proven','prevention_verified','cloud_connectivity_verified','edr_portal_verified'])assert.equal(d[k],false);
});
test('CG-181 off, passive, unknown, stale and installed-only evidence are distinct',()=>{
 const d=protectionCoverage({windows_protection:normalizeWindowsProtection({...sample,av_mode:'Passive',realtime:false,signatures_age_days:8,maps_reporting:0,edr_sense_service:'stopped',edr_onboarding_state:0})});
 assert.equal(d.antivirus.state,'mode-unverified');assert.equal(d.realtime.state,'reported-off');assert.equal(d.signatures.state,'reported-stale');assert.equal(d.cloud.state,'reported-off');assert.equal(d.edr.state,'not-onboarded');
 for(const v of [protectionCoverage({protection:[{type:'av',state:'on'}]}),protectionCoverage({windows_protection:sample},{stale:true})]){for(const k of ['antivirus','realtime','signatures','cloud','edr'])assert.equal(v[k].state,'unknown');assert.equal(v.compromise_proven,false);}
 assert.throws(()=>normalizeWindowsProtection({...sample,realtime:'true'}),/invalid_realtime/);
 assert.throws(()=>normalizeWindowsProtection({...sample,edr_onboarding_state:2}),/invalid_edr_onboarding/);
 assert.throws(()=>normalizeWindowsProtection({...sample,firewall_profiles:{...sample.firewall_profiles,Forged:true}}),/unknown_windows_firewall_profiles_field/);
});
test('CG-181 Windows assets join current source event; stale and missing reports remain unknown with paging',t=>{
 const s=new Store(':memory:');t.after(()=>s.close());let now=Date.now();const d=new Domain(s,{clock:()=>now});s.run('INSERT INTO users VALUES (?,?,?,?,?)','a','a','not-a-password','admin',new Date(now).toISOString());const source=d.createSource('a',{name:'Synthetic CG-181 tests',stale_seconds:60});
 const report={agent_id:'TEST-AGENT',agent_version:'1',platform:'windows',enrollment:{mode:'optional',enrolled_by_ref:'fixture',report_interval_minutes:1},channels:[{channel:'windows-system',status:'collected',events_last_hour:1,last_event_at:null,reason:null}],services:{total:0,running:0,items:[]},processes:{total:0,items:[]},protection:[],windows_protection:sample};
 const evt=(id,host,kind,details,os='windows')=>({event_id:id,kind,observed_at:new Date(now).toISOString(),asset:{external_id:host,hostname:host,os_family:os,device_type:'workstation',addresses:[]},details});
 const ingest=(...events)=>d.ingest('a',source.id,{schema_version:'cg.telemetry/1',events});
 ingest(evt('w1','A','agent.inventory_report',report),evt('w2','B','asset.observed',{}),evt('l1','C','asset.observed',{},'linux'));
 const first=d.windowsProtection({limit:1});assert.equal(first.total,2);const a=first.items[0];assert.equal(a.hostname,'A');assert.equal(a.visibility,'reporting');assert.equal(a.source_id,source.id);assert.ok(a.event_id);
 assert.equal(d.windowsProtection({limit:1,offset:1}).items[0].visibility,'missing-evidence');assert.equal(d.windowsProtection({q:'B'}).total,1);
 now+=121000;assert.equal(d.windowsProtection().items[0].visibility,'stale-agent');assert.equal(d.windowsProtection().items[0].antivirus.state,'unknown');
 ingest(evt('w3','A','agent.inventory_report',{...report,windows_protection:{...sample,av_enabled:false}}));
 assert.equal(d.windowsProtection().items[0].antivirus.state,'reported-off');assert.notEqual(d.windowsProtection().items[0].event_id,a.event_id);
});

test('CG-181 opt-in cloud connectivity is verified only by successful current test and enabled MAPS',()=>{
 for(const [state,expected] of [['validated','connectivity-validated'],['failed','connection-test-failed'],['timeout','connection-test-timeout'],['unavailable','configured']]){
  const report={windows_protection:normalizeWindowsProtection({...sample,cloud_connectivity:state})};
  const x=protectionCoverage(report);assert.equal(x.cloud.state,expected);assert.equal(x.cloud_connectivity_verified,state==='validated');assert.equal(x.prevention_verified,false);
  assert.equal(protectionCoverage(report,{stale:true}).cloud_connectivity_verified,false);
 }
 assert.equal(protectionCoverage({windows_protection:normalizeWindowsProtection({...sample,maps_reporting:0,cloud_connectivity:'validated'})}).cloud_connectivity_verified,false);
});
