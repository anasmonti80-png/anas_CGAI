// CG-193: offline, read-only Entra risk evidence. Never evaluates or writes provider policy.
import {choice,fail,object,timestamp,digest} from './common.js';
const DAY=86400000, levels=['none','low','medium','high','hidden','unknown'], cover=['collected','partial','unavailable'];
const riskStates=['none','confirmed-safe','remediated','dismissed','at-risk','confirmed-compromised','unknown'];
const policyStates=['enabled','report-only','disabled','unknown'], resultStates=['success','failure','not-applied','not-enabled','report-only-success','report-only-failure','report-only-not-applied','report-only-interrupted','unknown'];
const controlTypes=['block','mfa','password-change','authentication-strength','risk-remediation','identity-verification','compliant-device','domain-joined-device','approved-application','compliant-application','unknown'];
const ref=(x,n)=>{fail(typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),400,'invalid_'+n);return x;};
const array=(x,n,max)=>{fail(Array.isArray(x)&&x.length<=max,400,'invalid_'+n);return x;};
const unique=(x,n)=>{fail(new Set(x).size===x.length,400,'duplicate_'+n);return x;};
const bool=(x,n)=>{fail(typeof x==='boolean',400,'invalid_'+n);return x;};
const normalized=(x,values)=>values.includes(x)?x:'unknown';
const mapValue=(x,table)=>typeof x==='string'&&Object.hasOwn(table,x)?table[x]:'unknown';
const date=(x,n,now)=>timestamp(x,n,now);
const distinct=(records,key)=>{unique(records.map(x=>x[key]),key);return records;};
export function normalizeConditionalAccessRisk(d,observedAt,now=Date.now()){
 object(d,['tenant_sha256','export_sha256','authorization_sha256','coverage','window','license','emergency_accounts','policies','signins'],'conditional_access_risk');
 const tenant_sha256=ref(d.tenant_sha256,'risk_tenant'),export_sha256=ref(d.export_sha256,'risk_export'),authorization_sha256=ref(d.authorization_sha256,'risk_authorization');
 const c=object(d.coverage,['policies','signins'],'risk_coverage'),coverage={policies:choice(c.policies,cover,'risk_policy_coverage'),signins:choice(c.signins,cover,'risk_signin_coverage')};
 const w=object(d.window,['start','end'],'risk_window'),start=date(w.start,'risk_window_start',now),end=date(w.end,'risk_window_end',now);
 fail(start<end&&Date.parse(end)-Date.parse(start)<=90*DAY&&end<=observedAt,400,'invalid_risk_window');
 const l=object(d.license,['tier','coverage','evidence_sha256'],'risk_license'),license={tier:choice(l.tier,['p2','entra-suite','p1','free','unknown'],'risk_license_tier'),coverage:choice(l.coverage,['all-in-scope','partial','unknown'],'risk_license_coverage'),evidence_sha256:l.evidence_sha256===null?null:ref(l.evidence_sha256,'risk_license_evidence')};
 const emergency_accounts=distinct(array(d.emergency_accounts,'risk_emergency_accounts',20).map(r=>{
  object(r,['principal_sha256','cloud_only','global_admin','independent','monitored','tested_at','evidence_sha256'],'risk_emergency_account');
  const tested_at=r.tested_at===null?null:date(r.tested_at,'risk_emergency_test',now);fail(tested_at===null||tested_at<=observedAt,400,'risk_emergency_future_test');
  return {principal_sha256:ref(r.principal_sha256,'risk_emergency_principal'),cloud_only:bool(r.cloud_only,'risk_cloud_only'),global_admin:bool(r.global_admin,'risk_global_admin'),independent:bool(r.independent,'risk_emergency_independent'),monitored:bool(r.monitored,'risk_emergency_monitored'),tested_at,evidence_sha256:ref(r.evidence_sha256,'risk_emergency_evidence')};
 }),'principal_sha256');
 const policies=distinct(array(d.policies,'risk_policies',200).map(p=>{
  object(p,['policy_sha256','state','scope','risk_conditions_known','sign_in_risks','user_risks','controls','operator','direct_user_exclusions','other_exclusions','conditions_limited'],'risk_policy');
  return {policy_sha256:ref(p.policy_sha256,'risk_policy_ref'),state:choice(p.state,policyStates,'risk_policy_state'),scope:choice(p.scope,['all-users','roles','targeted','unknown'],'risk_policy_scope'),risk_conditions_known:bool(p.risk_conditions_known,'risk_conditions_known'),
   sign_in_risks:unique(array(p.sign_in_risks,'signin_risks',6).map(x=>choice(x,levels,'signin_risk')),'signin_risk'),user_risks:unique(array(p.user_risks,'user_risks',6).map(x=>choice(x,levels,'user_risk')),'user_risk'),
   controls:unique(array(p.controls,'risk_controls',controlTypes.length).map(x=>choice(x,controlTypes,'risk_control')),'risk_control'),operator:choice(p.operator,['AND','OR','unknown'],'risk_operator'),
   direct_user_exclusions:unique(array(p.direct_user_exclusions,'risk_direct_exclusions',250).map(x=>ref(x,'risk_excluded_principal')),'risk_excluded_principal'),other_exclusions:bool(p.other_exclusions,'risk_other_exclusions'),conditions_limited:bool(p.conditions_limited,'risk_limited_conditions')};
 }),'policy_sha256');
 const signins=distinct(array(d.signins,'risk_signins',500).map(s=>{
  object(s,['event_sha256','principal_sha256','app_sha256','at','risk_during','risk_aggregated','risk_state','signin_result','ca_status','evaluation_visibility','evaluations'],'risk_signin');
  const at=date(s.at,'risk_signin_at',now);fail(at>=start&&at<=end,400,'risk_signin_outside_window');
  const evaluations=distinct(array(s.evaluations,'risk_evaluations',200).map(e=>{object(e,['policy_sha256','result'],'risk_evaluation');return {policy_sha256:ref(e.policy_sha256,'risk_evaluation_ref'),result:choice(e.result,resultStates,'risk_evaluation_result')};}),'policy_sha256');
  const evaluation_visibility=choice(s.evaluation_visibility,['reported','unavailable'],'risk_evaluation_visibility');fail(evaluation_visibility!=='unavailable'||!evaluations.length,400,'risk_evaluation_unavailable_has_records');
  return {event_sha256:ref(s.event_sha256,'risk_event'),principal_sha256:ref(s.principal_sha256,'risk_principal'),app_sha256:ref(s.app_sha256,'risk_app'),at,risk_during:choice(s.risk_during,levels,'risk_during'),risk_aggregated:choice(s.risk_aggregated,levels,'risk_aggregated'),risk_state:choice(s.risk_state,riskStates,'risk_state'),signin_result:choice(s.signin_result,['success','failure','unknown'],'risk_signin_result'),ca_status:choice(s.ca_status,['success','failure','not-applied','unknown'],'risk_ca_status'),evaluation_visibility,evaluations};
 }),'event_sha256');
 fail(coverage.signins!=='unavailable'||!signins.length,400,'risk_signins_unavailable_has_records');fail(coverage.policies!=='unavailable'||!policies.length,400,'risk_policies_unavailable_has_records');
 return {tenant_sha256,export_sha256,authorization_sha256,coverage,window:{start,end},license,emergency_accounts,policies,signins};
}
export function assessConditionalAccessRisk(d,{now=Date.now(),stale=false}={}){
 const emergency_accounts=stale?[]:d.emergency_accounts.map(x=>({...x,reported_ready:x.cloud_only&&x.global_admin&&x.independent&&x.monitored&&!!x.tested_at&&now>=Date.parse(x.tested_at)&&now-Date.parse(x.tested_at)<=90*DAY}));
 const ready=emergency_accounts.filter(x=>x.reported_ready),emergency_ready=ready.length>=2&&new Set(ready.map(x=>x.evidence_sha256)).size>=2;
 const license_ready=!stale&&['p2','entra-suite'].includes(d.license.tier)&&d.license.coverage==='all-in-scope'&&!!d.license.evidence_sha256;
 const policies=(stale?[]:d.policies).map(p=>{
  const risk_type=!p.risk_conditions_known?'unknown':p.sign_in_risks.length&&p.user_risks.length?'mixed':p.sign_in_risks.length?'sign-in':p.user_risks.length?'user':'not-risk-based';
  const direct=emergency_ready&&ready.every(x=>p.direct_user_exclusions.includes(x.principal_sha256));
  const emergency_exclusion=direct?'direct-exclusion-reported':'unverified',active=p.state!=='disabled'&&risk_type!=='not-risk-based',warnings=[];
  if(!p.risk_conditions_known)warnings.push('risk-conditions-not-reported');
  if(risk_type==='mixed')warnings.push('mixed-risk-conditions');
  if(p.controls.includes('unknown')||!p.controls.length||p.operator==='unknown')warnings.push('unrecognized-grant-controls');
  if([...p.sign_in_risks,...p.user_risks].some(x=>x==='unknown'||x==='hidden'))warnings.push('unverified-risk-condition');
  if(active&&!direct)warnings.push('administrator-lockout-risk');
  if(active&&(p.scope==='unknown'||p.state==='unknown'))warnings.push('unverified-policy-scope-or-state');
  if(active&&p.controls.includes('block')&&['all-users','roles','unknown'].includes(p.scope))warnings.push('broad-block-review-only');
  return {...p,risk_type,emergency_exclusion,warnings};
 });
 const signins=stale?[]:d.signins,signalsVisible=signins.some(s=>!['hidden','unknown'].includes(s.risk_during)&&!['hidden','unknown'].includes(s.risk_aggregated));
 const fresh=!stale&&now>=Date.parse(d.window.end)&&now-Date.parse(d.window.end)<=7*DAY;
 const canReview=fresh&&license_ready&&emergency_ready&&d.coverage.policies==='collected'&&d.coverage.signins==='collected'&&signalsVisible&&signins.every(s=>s.evaluation_visibility==='reported'&&!['hidden','unknown'].includes(s.risk_during)&&!['hidden','unknown'].includes(s.risk_aggregated)&&s.evaluations.every(e=>e.result!=='unknown'))&&policies.some(p=>p.risk_type!=='not-risk-based'&&['enabled','report-only'].includes(p.state))&&!policies.some(p=>p.state!=='disabled'&&p.risk_type!=='not-risk-based'&&p.warnings.some(w=>w!=='broad-block-review-only'));
 const count=fn=>stale||d.coverage.signins==='unavailable'?null:signins.filter(fn).length;
 return {visibility:stale?'stale-or-revoked':'source-reported',coverage:d.coverage,window:d.window,license:d.license,license_ready_reported:license_ready,license_required:'Microsoft Entra ID P2 or Entra Suite; entitlement and per-user coverage are not independently verified',emergency_accounts,emergency_readiness:emergency_ready?'two-reported-tested-independent-accounts':'unverified',policies,signins,high_during_signin:count(s=>s.risk_during==='high'),high_aggregated:count(s=>s.risk_aggregated==='high'),hidden_or_unknown:count(s=>[s.risk_during,s.risk_aggregated].some(x=>x==='hidden'||x==='unknown')),recommendation:canReview?'review-report-only-pilot':'resolve-visibility-license-or-lockout-gaps',provider_enforcement_verified:false,credential_material_collected:false,execution_allowed:false};
}
const riskStateMap={none:'none',confirmedSafe:'confirmed-safe',remediated:'remediated',dismissed:'dismissed',atRisk:'at-risk',confirmedCompromised:'confirmed-compromised'};
const policyStateMap={enabled:'enabled',enabledForReportingButNotEnforced:'report-only',disabled:'disabled'};
const caMap={success:'success',failure:'failure',notApplied:'not-applied',notEnabled:'not-enabled',reportOnlySuccess:'report-only-success',reportOnlyFailure:'report-only-failure',reportOnlyNotApplied:'report-only-not-applied',reportOnlyInterrupted:'report-only-interrupted'};
const controlMap={block:'block',mfa:'mfa',passwordChange:'password-change',riskRemediation:'risk-remediation',identityVerification:'identity-verification',compliantDevice:'compliant-device',domainJoinedDevice:'domain-joined-device',approvedApplication:'approved-application',compliantApplication:'compliant-application'};
export function importConditionalAccessRisk({tenantId,authorizationRef,policyExport,signinExport,context={},start,end,observedAt=new Date().toISOString()}){
 fail(typeof tenantId==='string'&&/^[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/i.test(tenantId)&&typeof authorizationRef==='string'&&authorizationRef.trim().length>0&&authorizationRef.length<=500,400,'risk_import_scope_required');
 const tenant_sha256=digest(tenantId.toLowerCase());const hash=(kind,x)=>{fail(typeof x==='string'&&x.trim().length>0&&x.length<=500,400,'risk_missing_export_id');return digest(tenant_sha256+':'+kind+':'+x.toLowerCase());};
 const pages=(x,max)=>{if(x==null)return {rows:[],status:'unavailable'};fail(Array.isArray(x.value)&&x.value.length<=max,400,'risk_export_limit_or_invalid');return {rows:x.value,status:x['@odata.nextLink']?'partial':'collected'};};
 const policies=pages(policyExport,200),signins=pages(signinExport,500),arr=x=>Array.isArray(x)?x:[],vals=x=>[...new Set(arr(x).map(x=>normalized(x,levels)))];
 const pol=policies.rows.map(r=>{const c=r.conditions??{},u=c.users??{},a=c.applications??{},g=r.grantControls??{};const controls=arr(g.builtInControls).map(x=>mapValue(x,controlMap));if(g.authenticationStrength?.id||arr(g.authenticationStrength?.allowedCombinations).length)controls.push('authentication-strength');else if(g.authenticationStrength)controls.push('unknown');if(arr(g.customAuthenticationFactors).length||arr(g.termsOfUse).length)controls.push('unknown');
  return {policy_sha256:hash('policy',r.id),state:mapValue(r.state,policyStateMap),scope:arr(u.includeUsers).includes('All')?'all-users':arr(u.includeRoles).length?'roles':arr(u.includeUsers).length||arr(u.includeGroups).length?'targeted':'unknown',risk_conditions_known:Array.isArray(c.signInRiskLevels)&&Array.isArray(c.userRiskLevels),sign_in_risks:vals(c.signInRiskLevels),user_risks:vals(c.userRiskLevels),controls:[...new Set(controls)],operator:normalized(g.operator,['AND','OR']),direct_user_exclusions:[...new Set(arr(u.excludeUsers).map(x=>hash('principal',x)))],other_exclusions:!!(arr(u.excludeGroups).length||arr(u.excludeRoles).length||u.excludeGuestsOrExternalUsers||arr(a.excludeApplications).length),conditions_limited:!arr(a.includeApplications).includes('All')||!arr(c.clientAppTypes).includes('all')||Object.keys(c).some(k=>!['users','applications','clientAppTypes','signInRiskLevels','userRiskLevels','@odata.type'].includes(k)&&c[k]!=null)};
 });
 const sig=signins.rows.map(r=>({event_sha256:hash('signin',r.id),principal_sha256:hash('principal',r.userId),app_sha256:hash('app',r.appId),at:r.createdDateTime,risk_during:normalized(r.riskLevelDuringSignIn,levels),risk_aggregated:normalized(r.riskLevelAggregated,levels),risk_state:mapValue(r.riskState,riskStateMap),signin_result:Number.isInteger(r.status?.errorCode)?r.status.errorCode===0?'success':'failure':'unknown',ca_status:normalized(mapValue(r.conditionalAccessStatus,caMap),['success','failure','not-applied']),evaluation_visibility:Array.isArray(r.appliedConditionalAccessPolicies)?'reported':'unavailable',evaluations:arr(r.appliedConditionalAccessPolicies).map(e=>({policy_sha256:hash('policy',e.id),result:mapValue(e.result,caMap)}))}));
 object(context,['license','emergency_accounts'],'risk_context');
 return normalizeConditionalAccessRisk({tenant_sha256,export_sha256:digest({policies:policyExport??null,signins:signinExport??null,context}),authorization_sha256:digest(authorizationRef),coverage:{policies:policies.status,signins:signins.status},window:{start,end},license:context.license??{tier:'unknown',coverage:'unknown',evidence_sha256:null},emergency_accounts:context.emergency_accounts??[],policies:pol,signins:sig},observedAt,Date.parse(observedAt));
}
