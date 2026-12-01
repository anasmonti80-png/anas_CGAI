// CG-191: native Windows policy and bounded event IDs/timestamps only. No credential API.
import {choice,fail,integer,object,timestamp} from './common.js';
const DAY=86400000, ids=[10003,10004,10005,10018,10020,10021,10022,10023,10029];
const sources=['csp','gpo','local','legacy','none','unknown'],targets=['disabled','ad','entra','unknown'];
const digestRef=(v,n)=>{fail(typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),400,'invalid_'+n);return v;};
export function normalizeLapsHygiene(d,observedAt=new Date().toISOString(),now=Date.now()){
 object(d,['policy','event_window'],'laps_hygiene');
 const p=object(d.policy,['status','source','backup_target','age_days'],'laps_native_policy'),status=choice(p.status,['collected','not-configured','legacy-only','unavailable','incomplete'],'laps_policy_status'),source=choice(p.source,sources,'laps_policy_source'),backup_target=choice(p.backup_target,targets,'laps_backup_target'),age_days=p.age_days===null?null:integer(p.age_days,1,365,'laps_age_days');
 const native=['csp','gpo','local'].includes(source);
 fail(status!=='collected'||native&&backup_target!=='unknown'&&(backup_target==='disabled'?age_days===null:age_days!==null&&(backup_target!=='entra'||age_days>=7)),400,'laps_collected_policy_inconsistent');
 fail(status!=='legacy-only'||source==='legacy'&&backup_target==='unknown'&&age_days===null,400,'laps_legacy_policy_inconsistent');
 fail(status!=='not-configured'||source==='none'&&backup_target==='unknown'&&age_days===null,400,'laps_absent_policy_inconsistent');
 fail(status!=='unavailable'||source==='unknown'&&backup_target==='unknown'&&age_days===null,400,'laps_unavailable_policy_inconsistent');
 fail(status!=='incomplete'||native&&backup_target==='unknown'&&age_days===null,400,'laps_incomplete_policy_inconsistent');
 const w=object(d.event_window,['status','start','end','events'],'laps_event_window'),ws=choice(w.status,['collected','incomplete','unavailable'],'laps_window_status'),start=timestamp(w.start,'laps_window_start',now),end=timestamp(w.end,'laps_window_end',now);
 fail(Date.parse(end)>Date.parse(start)&&Date.parse(end)-Date.parse(start)<=90*DAY&&Date.parse(end)<=Date.parse(observedAt)+300000&&Date.parse(end)>=Date.parse(observedAt)-300000,400,'laps_window_invalid');
 fail(Array.isArray(w.events)&&w.events.length<=ids.length,400,'laps_invalid_event_summary');
 const seen=new Set(),events=w.events.map(e=>{object(e,['id','count','latest_at'],'laps_event_summary');const id=choice(e.id,ids,'laps_event_id'),count=integer(e.count,1,2000,'laps_event_count'),latest_at=timestamp(e.latest_at,'laps_event_latest',now);fail(!seen.has(id)&&latest_at>=start&&latest_at<=end,400,'laps_event_duplicate_or_outside_window');seen.add(id);return {id,count,latest_at};});
 const count=events.reduce((s,e)=>s+e.count,0);fail(count<=2000&&(ws!=='collected'||count<2000)&&(ws!=='unavailable'||count===0),400,'laps_event_bound_inconsistent');
 return {policy:{status,source,backup_target,age_days},event_window:{status:ws,start,end,events}};
}
export function lapsHygieneCoverage(report,{stale=false,now=Date.now()}={}){
 const d=stale?null:report?.windows_protection?.laps_hygiene,p=d?.policy,w=d?.event_window;
 const latest=id=>w?.events.find(e=>e.id===id)?.latest_at??null;
 const rotation_at=latest(10020),ad_backup_at=latest(10018),entra_backup_at=latest(10029),cycle_failed_at=latest(10005),cycle_succeeded_at=latest(10004);
 const target=p?.backup_target,backup_at=target==='ad'?ad_backup_at:target==='entra'?entra_backup_at:null,other=target==='ad'?entra_backup_at:target==='entra'?ad_backup_at:null;
 const native=p?.status==='collected',enabled=native&&['ad','entra'].includes(target),age=rotation_at?Math.max(0,(now-Date.parse(rotation_at))/DAY):null;
 const complete=w?.status==='collected';
 const deployment_state=native?(enabled?'native-configured':'native-disabled'):p?.status==='legacy-only'?'legacy-only':p?.status==='not-configured'?'no-native-policy-reported':'unknown';
 let rotation_state='unknown';if(enabled&&rotation_at)rotation_state=age>p.age_days?'observed-age-exceeds-current-policy':complete?'rotation-observed-within-policy':'rotation-observed-in-incomplete-window';
 let backup_state='unknown';if(enabled&&backup_at)backup_state=complete?'target-backup-success-observed':'target-backup-observed-in-incomplete-window';
 if(enabled&&other&&(!backup_at||other>backup_at))backup_state='different-target-success-observed';
 const cycle_state=cycle_failed_at&&(!cycle_succeeded_at||cycle_failed_at>=cycle_succeeded_at)?'failure-observed':cycle_succeeded_at?'success-observed':'unknown';
 return {visibility:stale?'stale-agent':d?'reporting':'missing-evidence',policy:p??null,event_window:w??null,deployment_state,rotation_state,backup_state,cycle_state,rotation_at,ad_backup_at,entra_backup_at,cycle_failed_at,cycle_succeeded_at,rotation_age_days:age===null?null:Math.floor(age),retention_complete:false,exact_expiry_verified:false,cycle_link_verified:false,directory_escrow_verified:false,directory_retrieval_verified:false,credential_material_collected:false,execution_allowed:false};
}
// Explicit, sanitized, operator-authorized directory export. SHA-256 references only, no names, ACL blobs or credentials.
export function normalizeLapsAuthority(d,asset,observedAt,now=Date.now()){
 object(d,['target','scope_sha256','export_sha256','authorization_sha256','inventory_status','entries'],'laps_authority');
 fail(asset.os_family==='windows',400,'laps_authority_windows_asset_required');
 const target=choice(d.target,['ad','entra'],'laps_authority_target'),scope_sha256=digestRef(d.scope_sha256,'laps_scope'),export_sha256=digestRef(d.export_sha256,'laps_export'),authorization_sha256=digestRef(d.authorization_sha256,'laps_authorization'),inventory_status=choice(d.inventory_status,['reported-complete','partial','unavailable'],'laps_inventory_status');
 fail(Array.isArray(d.entries)&&d.entries.length<=1000&&(inventory_status!=='unavailable'||!d.entries.length),400,'laps_authority_entries');
 const seen=new Set(),entries=d.entries.map(e=>{
  object(e,['principal_sha256','permission','assignment','reviewed_at','evidence_sha256'],'laps_authority_entry');
  const principal_sha256=digestRef(e.principal_sha256,'laps_principal'),permission=choice(e.permission,target==='entra'?['metadata-read','recovery-read','unknown']:['ad-read-extended-right-candidate','ad-decrypt-authority-reported','unknown'],'laps_permission'),assignment=choice(e.assignment,['active','eligible','unknown','removed'],'laps_assignment'),reviewed_at=e.reviewed_at===null?null:timestamp(e.reviewed_at,'laps_review',now),evidence_sha256=digestRef(e.evidence_sha256,'laps_evidence');
  fail(reviewed_at===null||reviewed_at<=observedAt,400,'laps_review_after_observation');const key=principal_sha256+':'+permission;fail(!seen.has(key),400,'laps_duplicate_authority');seen.add(key);
  return {principal_sha256,permission,assignment,reviewed_at,evidence_sha256};
 });
 return {target,scope_sha256,export_sha256,authorization_sha256,inventory_status,entries};
}
export function lapsAuthorityCoverage(d,{stale=false}={}){
 const entries=stale?[]:d.entries;
 return {...d,entries,inventory_status:stale?'stale-or-revoked':d.inventory_status,active_recovery_reported:entries.filter(e=>e.assignment==='active'&&e.permission==='recovery-read').length,metadata_only_reported:entries.filter(e=>e.assignment==='active'&&e.permission==='metadata-read'&&!entries.some(x=>x.principal_sha256===e.principal_sha256&&x.assignment==='active'&&x.permission==='recovery-read')).length,ad_decrypt_authorities:entries.filter(e=>e.assignment==='active'&&e.permission==='ad-decrypt-authority-reported').length,ad_extended_right_candidates:entries.filter(e=>e.assignment==='active'&&e.permission==='ad-read-extended-right-candidate').length,effective_access_verified:false,credential_material_collected:false,execution_allowed:false};
}
