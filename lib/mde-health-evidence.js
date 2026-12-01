// CG-181 — minimized, offline evidence from Microsoft Defender for Endpoint Machines API.
// Imported exports are source reports, never an independently authenticated live API response.
import { createHash } from 'node:crypto';
import { fail, object, choice, timestamp } from './common.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const hash=(value,name)=>{fail(typeof value==='string'&&/^[a-f0-9]{64}$/.test(value),400,'invalid_'+name);return value;};
const guid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const MDE_MAX_AGE_MS=24*60*60*1000;
const health=['Active','Inactive','ImpairedCommunication','NoSensorData','NoSensorDataImpairedCommunication','Unknown'];
const onboarding=['onboarded','canbeonboarded','unsupported','insufficientinfo'];
export function entraBinding(id){
  fail(typeof id==='string'&&guid.test(id)&&id.toLowerCase()!=='00000000-0000-0000-0000-000000000000',400,'invalid_mde_entra_device_id');
  return digest('cg-mde-entra/v1|'+id.toLowerCase());
}
export function normalizeMdeHealth(input,binding,now=Date.now()){
  object(input,['source','entra_device_sha256','mde_machine_sha256','export_sha256','health_status','onboarding_status','last_seen','exported_at'],'mde_portal_evidence');
  fail(input.source==='mde-machines-export',400,'invalid_mde_portal_source');
  fail(binding&&hash(input.entra_device_sha256,'mde_entra_binding')===binding,400,'mde_device_binding_mismatch');
  const last_seen=timestamp(input.last_seen,'mde_last_seen',now), exported_at=timestamp(input.exported_at,'mde_exported_at',now);
  fail(Date.parse(last_seen)<=Date.parse(exported_at)+300000,400,'mde_last_seen_after_export');
  return {source:input.source,entra_device_sha256:binding,mde_machine_sha256:hash(input.mde_machine_sha256,'mde_machine_hash'),export_sha256:hash(input.export_sha256,'mde_export_hash'),health_status:choice(input.health_status,health,'mde_health_status'),onboarding_status:choice(input.onboarding_status,onboarding,'mde_onboarding_status'),last_seen,exported_at};
}
export function optionalEntraBinding(value){return value==null?null:hash(value,'mde_entra_binding');}
export function importMdeHealth(agent,rawExport,exportedAt,now=Date.now()){
  fail(agent?.schema_version==='cg.telemetry/1'&&Array.isArray(agent.events)&&agent.events.length===1,400,'mde_requires_single_agent_report');
  const e=agent.events[0], p=e?.details?.windows_protection;
  fail(e?.kind==='agent.inventory_report'&&e.details.platform==='windows'&&e.asset?.os_family==='windows'&&p,400,'mde_requires_windows_report');
  const binding=optionalEntraBinding(p.entra_device_sha256);
  fail(binding,400,'mde_requires_entra_device_binding');
  fail(!p.edr_portal_evidence,400,'mde_report_already_enriched');
  fail(typeof rawExport==='string'&&Buffer.byteLength(rawExport)<=40*1024*1024,400,'mde_export_size');
  let exportData;try{exportData=JSON.parse(rawExport.replace(/^\uFEFF/,''));}catch{fail(false,400,'invalid_mde_export_json');}
  fail(Array.isArray(exportData?.value)&&exportData.value.length<=10000,400,'invalid_mde_machines_export');
  // Partial/paginated exports could hide conflicting identity records. Fail closed.
  fail(!exportData['@odata.nextLink'],400,'mde_export_incomplete_pagination');
  const matches=exportData.value.filter(m=>typeof m?.aadDeviceId==='string'&&guid.test(m.aadDeviceId)&&m.aadDeviceId.toLowerCase()!=='00000000-0000-0000-0000-000000000000'&&entraBinding(m.aadDeviceId)===binding);
  fail(matches.length===1,400,matches.length?'mde_ambiguous_device_binding':'mde_no_matching_device');
  const m=matches[0];
  fail(typeof m.id==='string'&&/^[a-f0-9]{40}$/i.test(m.id),400,'invalid_mde_machine_id');
  fail(typeof m.osPlatform==='string'&&/^windows(?:10|11|7|8(?:\.1)?|server(?:20\d{2}(?:r2)?)?)$/i.test(m.osPlatform),400,'mde_not_windows_machine');
  // MDE returns UTC with up to seven fractional second digits; retain millisecond precision.
  const lastSeen=typeof m.lastSeen==='string'?m.lastSeen.replace(/(\.\d{3})\d{1,4}Z$/,'$1Z'):m.lastSeen;
  const portal=normalizeMdeHealth({source:'mde-machines-export',entra_device_sha256:binding,mde_machine_sha256:digest('cg-mde-machine/v1|'+m.id.toLowerCase()),export_sha256:digest(rawExport),health_status:m.healthStatus,onboarding_status:typeof m.onboardingStatus==='string'?m.onboardingStatus.toLowerCase():null,last_seen:lastSeen,exported_at:exportedAt},binding,now);
  const out=structuredClone(agent);out.events[0].details.windows_protection.edr_portal_evidence=portal;
  return out;
}
export function mdeHealthStatus(coverage,now=Date.now()){
  const p=coverage?.edr_portal_evidence;
  if(!p)return {status:'not-verified',health_status:null,onboarding_status:null,last_seen:null,exported_at:null,binding:null};
  const fresh=[p.last_seen,p.exported_at].every(v=>Number.isFinite(Date.parse(v))&&now-Date.parse(v)<=MDE_MAX_AGE_MS&&Date.parse(v)<=now+300000);
  return {status:!fresh?'portal-report-stale':p.health_status==='Active'&&p.onboarding_status==='onboarded'?'portal-reported-active':p.health_status==='Unknown'?'portal-report-unknown':'portal-reported-gap',health_status:p.health_status,onboarding_status:p.onboarding_status,last_seen:p.last_seen,exported_at:p.exported_at,binding:'entra-device-sha256'};
}
