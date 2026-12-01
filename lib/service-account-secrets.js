// CG-195: bounded metadata-only service identity inventory. No secrets, retrieval, or mutations.
import {choice,fail,integer,object,timestamp,digest} from './common.js';
const DAY=86400000,coverage=['collected','partial','unavailable'],providers=['entra','aws','gcp','ad','kubernetes','other','unknown'];
const staticKinds=['client-secret','access-key','password','api-key','private-key','certificate'],credKinds=[...staticKinds,'federated','managed','unknown'];
const ref=(v,n)=>{fail(typeof v==='string'&&/^[0-9a-f]{64}$/.test(v),400,'invalid_service_secret_'+n);return v;};
const arr=(v,n,max)=>{fail(Array.isArray(v)&&v.length<=max,400,'invalid_service_secret_'+n);return v;};
const unique=(a,key,n)=>{fail(new Set(a.map(key)).size===a.length,400,'duplicate_service_secret_'+n);return a;};
const id=(v,n)=>{fail(typeof v==='string'&&v.length>0&&v.length<=500&&v===v.trim()&&!/[\x00-\x20\x7f]/.test(v)&&!/^-----BEGIN/.test(v)&&!/^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/.test(v),400,'invalid_service_secret_'+n);return v;};
const optional=(v,n,now)=>v===null?null:timestamp(v,'service_secret_'+n,now);
const alternative=(v,n)=>{object(v,['support','evidence_sha256'],'service_secret_'+n);const support=choice(v.support,['supported','not-supported','unknown'],'service_secret_support');const evidence_sha256=v.evidence_sha256===null?null:ref(v.evidence_sha256,'alternative_evidence');fail(support==='unknown'||evidence_sha256!==null,400,'service_secret_alternative_evidence_required');return {support,evidence_sha256};};
export function normalizeServiceAccountSecrets(d,observedAt,now=Date.now()){
 object(d,['scope_sha256','authorization_sha256','export_sha256','export_at','max_lifetime_days','coverage','identities'],'service_secret_inventory');
 const scope_sha256=ref(d.scope_sha256,'scope'),authorization_sha256=ref(d.authorization_sha256,'authorization'),export_sha256=ref(d.export_sha256,'export'),export_at=timestamp(d.export_at,'service_secret_export_at',now),max_lifetime_days=integer(d.max_lifetime_days,1,3650,'service_secret_max_lifetime');fail(export_at<=observedAt,400,'service_secret_export_after_observation');
 const inventoryCoverage=choice(d.coverage,coverage,'service_secret_coverage');
 const identities=unique(arr(d.identities,'identities',200).map(i=>{
  object(i,['provider','identity_sha256','kind','credential_coverage','role_coverage','evidence_sha256','credentials','roles','alternatives'],'service_secret_identity');
  const provider=choice(i.provider,providers,'service_secret_provider'),identity_sha256=ref(i.identity_sha256,'identity'),kind=choice(i.kind,['application','service-account','service-principal','managed-identity','workload-role','unknown'],'service_secret_identity_kind'),credential_coverage=choice(i.credential_coverage,coverage,'service_secret_credential_coverage'),role_coverage=choice(i.role_coverage,coverage,'service_secret_role_coverage');
  const credentials=unique(arr(i.credentials,'credentials',100).map(c=>{
   object(c,['credential_sha256','kind','state','created_at','expiry_mode','expires_at','last_used_at','evidence_sha256'],'service_secret_credential');
   const kind=choice(c.kind,credKinds,'service_secret_credential_kind'),state=choice(c.state,['active','disabled','revoked','unknown'],'service_secret_state'),expiry_mode=choice(c.expiry_mode,['fixed','non-expiring','unknown','provider-managed'],'service_secret_expiry_mode'),created_at=optional(c.created_at,'created_at',Date.parse(export_at)),last_used_at=optional(c.last_used_at,'last_used_at',Date.parse(export_at)),expires_at=optional(c.expires_at,'expires_at',Date.UTC(9999,0,1));
   fail((expiry_mode==='fixed')===(expires_at!==null)&&(!created_at||!expires_at||created_at<expires_at)&&(!created_at||created_at<=export_at)&&(!last_used_at||last_used_at<=export_at)&&(!created_at||!last_used_at||created_at<=last_used_at),400,'invalid_service_secret_expiry_dates');
   fail(expiry_mode!=='provider-managed'||['managed','federated'].includes(kind),400,'invalid_service_secret_expiry_mode');
   return {credential_sha256:ref(c.credential_sha256,'credential'),kind,state,created_at,expiry_mode,expires_at,last_used_at,evidence_sha256:ref(c.evidence_sha256,'credential_evidence')};
  }),c=>c.credential_sha256,'credential');
  const roles=unique(arr(i.roles,'roles',150).map(r=>{
   object(r,['assignment_sha256','role_sha256','scope_sha256','scope_kind','privilege','wildcard','state','grant_type','evidence_sha256'],'service_secret_role');
   return {assignment_sha256:ref(r.assignment_sha256,'assignment'),role_sha256:ref(r.role_sha256,'role'),scope_sha256:ref(r.scope_sha256,'role_scope'),scope_kind:choice(r.scope_kind,['organization','tenant','account','subscription','project','resource-group','resource','unknown'],'service_secret_scope_kind'),privilege:choice(r.privilege,['owner','admin','write','read','custom','unknown'],'service_secret_privilege'),wildcard:choice(r.wildcard,['reported-present','reported-absent','unknown'],'service_secret_wildcard'),state:choice(r.state,['active','inactive','unknown'],'service_secret_role_state'),grant_type:choice(r.grant_type,['direct','inherited','unknown'],'service_secret_grant'),evidence_sha256:ref(r.evidence_sha256,'role_evidence')};
  }),r=>r.assignment_sha256,'assignment');
  fail((credential_coverage!=='unavailable'||!credentials.length)&&(role_coverage!=='unavailable'||!roles.length),400,'service_secret_unavailable_has_records');
  const a=object(i.alternatives,['managed_identity','workload_federation'],'service_secret_alternatives');
  return {provider,identity_sha256,kind,credential_coverage,role_coverage,evidence_sha256:ref(i.evidence_sha256,'identity_evidence'),credentials,roles,alternatives:{managed_identity:alternative(a.managed_identity,'managed_identity'),workload_federation:alternative(a.workload_federation,'workload_federation')}};
 }),i=>i.provider+':'+i.identity_sha256,'identity');
 fail(inventoryCoverage!=='unavailable'||!identities.length,400,'service_secret_unavailable_has_records');
 return {scope_sha256,authorization_sha256,export_sha256,export_at,max_lifetime_days,coverage:inventoryCoverage,identities};
}
export function importServiceAccountSecrets({scopeRef,authorizationRef,observedAt=new Date().toISOString(),exportAt,maxLifetimeDays,metadata:m}){
 const scope_sha256=digest(id(scopeRef,'scope_ref')),authorization_sha256=digest(id(authorizationRef,'authorization_ref')),hash=(k,v)=>digest(scope_sha256+':'+k+':'+id(v,k));
 object(m,['coverage','identities'],'service_secret_export');const identities=arr(m.identities,'identities',200).map(i=>{
  object(i,['provider','identity_id','kind','credential_coverage','role_coverage','evidence_sha256','credentials','roles','alternatives'],'service_secret_export_identity');const identity_sha256=hash('identity:'+i.provider,i.identity_id),{identity_id,...rest}=i;
  return {...rest,identity_sha256,credentials:arr(i.credentials,'credentials',100).map(c=>{object(c,['credential_id','kind','state','created_at','expiry_mode','expires_at','last_used_at','evidence_sha256'],'service_secret_export_credential');const {credential_id,...r}=c;return {...r,credential_sha256:hash('credential:'+identity_sha256,credential_id)};}),roles:arr(i.roles,'roles',150).map(r=>{object(r,['assignment_id','role_id','scope_id','scope_kind','privilege','wildcard','state','grant_type','evidence_sha256'],'service_secret_export_role');const {assignment_id,role_id,scope_id,...x}=r;return {...x,assignment_sha256:hash('assignment:'+identity_sha256,assignment_id),role_sha256:hash('role:'+i.provider,role_id),scope_sha256:hash('role-scope:'+i.provider,scope_id)};})};
 });
 return normalizeServiceAccountSecrets({scope_sha256,authorization_sha256,export_sha256:digest(m),export_at:exportAt,max_lifetime_days:maxLifetimeDays,coverage:m.coverage,identities},observedAt,Date.parse(observedAt));
}
export function assessServiceAccountSecrets(d,{now=Date.now(),stale=false}={}){
 stale=stale||now-Date.parse(d.export_at)>7*DAY;
 const identities=(stale?[]:d.identities).map(i=>{
  const credentials=i.credentials.map(c=>{const lifetime_days=c.created_at&&c.expires_at?Math.ceil((Date.parse(c.expires_at)-Date.parse(c.created_at))/DAY):null,expiry_state=c.expires_at?Date.parse(c.expires_at)<=now?'expired':Date.parse(c.expires_at)-now<=30*DAY?'expiring-soon':'not-expired':c.expiry_mode,lifetime_state=c.expiry_mode==='non-expiring'?'non-expiring':lifetime_days===null?'unknown':lifetime_days>d.max_lifetime_days?'over-policy':'within-policy';return {...c,lifetime_days,expiry_state,lifetime_state,reported_use_after_expiry:!!(c.last_used_at&&c.expires_at&&c.last_used_at>c.expires_at)};});
  const roles=i.roles.map(r=>{const breadth=r.state==='inactive'?'inactive':r.state==='unknown'?'unknown':r.wildcard==='reported-present'||['owner','admin'].includes(r.privilege)||['organization','tenant','account','subscription','project'].includes(r.scope_kind)?'broad-reported':r.wildcard==='unknown'||r.privilege==='unknown'||r.privilege==='custom'||r.scope_kind==='unknown'||r.grant_type==='unknown'?'unknown':'resource-scoped-reported';return {...r,breadth};});
  const staticActive=credentials.filter(c=>staticKinds.includes(c.kind)&&c.state==='active').length,uncertain=credentials.some(c=>c.state==='unknown'||c.kind==='unknown'),role_review_required=i.role_coverage!=='collected'||roles.some(r=>['unknown','broad-reported'].includes(r.breadth));
  const recommendation=i.credential_coverage!=='collected'||uncertain?'complete-inventory':staticActive===0?'review-reported-inventory':i.alternatives.managed_identity.support==='supported'?'review-managed-identity':i.alternatives.workload_federation.support==='supported'?'review-workload-federation':'review-secret-lifetime-and-alternatives';
  return {...i,credentials,roles,reported_active_static_credentials:i.credential_coverage==='unavailable'?null:staticActive,active_static_credentials:i.credential_coverage==='collected'&&!uncertain?staticActive:null,role_review_required,recommendation,least_privilege_verified:false,migration_verified:false};
 });
 const counts_complete=!stale&&d.coverage==='collected'&&identities.every(i=>i.active_static_credentials!==null),active_static_credentials=counts_complete?identities.reduce((s,i)=>s+i.active_static_credentials,0):null,reported_active_static_credentials=stale||d.coverage==='unavailable'||identities.some(i=>i.reported_active_static_credentials===null)?null:identities.reduce((s,i)=>s+i.reported_active_static_credentials,0);
 return {visibility:stale?'stale-or-revoked':'source-reported',coverage:d.coverage,export_at:d.export_at,max_lifetime_days:d.max_lifetime_days,identities,active_static_credentials,reported_active_static_credentials,counts_complete,credential_material_collected:false,provider_enforcement_verified:false,execution_allowed:false};
}
