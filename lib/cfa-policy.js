// CG-183 — read-only CFA evidence and review-only enterprise management intent.
import { fail, object, choice, integer, text, timestamp, digest } from './common.js';
import { randomUUID } from 'node:crypto';
const states=['collected','incomplete','unavailable'],modes=['disabled','block','audit','block-disk-only','audit-disk-only','unknown'];
const hex=v=>{fail(typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),400,'invalid_cfa_path_hash');return v;};
const array=(v,max,n)=>{fail(Array.isArray(v)&&v.length<=max,400,'invalid_'+n);return v;};
function entries(v,n){const result=array(v,512,n).map(x=>{object(x,['name','path_sha256'],'cfa_path');const name=text(x.name,'cfa_name',255);fail(!/[\\/:]/.test(name),400,'cfa_name_only');return {name,path_sha256:hex(x.path_sha256)};});fail(new Set(result.map(x=>x.path_sha256)).size===result.length,400,'duplicate_cfa_path');return result;}
export function normalizeCfa(d){
 object(d,['mode','folders_status','protected_folders','apps_status','allowed_apps','audit_window'],'cfa_policy');
 const w=object(d.audit_window,['status','start','end','audit','block'],'cfa_audit_window');const start=timestamp(w.start,'cfa_start'),end=timestamp(w.end,'cfa_end');
 fail(Date.parse(end)>Date.parse(start)&&Date.parse(end)-Date.parse(start)<=8*86400000,400,'invalid_cfa_window');
 const audit=integer(w.audit,0,2000,'cfa_audit_events'),block=integer(w.block,0,2000,'cfa_block_events');fail(audit+block<=2000,400,'cfa_event_limit');
 return {mode:choice(d.mode,modes,'cfa_mode'),folders_status:choice(d.folders_status,states,'cfa_folder_status'),protected_folders:entries(d.protected_folders,'cfa_protected_folders'),apps_status:choice(d.apps_status,states,'cfa_app_status'),allowed_apps:entries(d.allowed_apps,'cfa_allowed_apps'),audit_window:{status:choice(w.status,states,'cfa_audit_status'),start,end,audit,block}};
}
export function cfaCoverage(report,{stale=false}={}){
 const p=report?.windows_protection?.cfa_policy;
 const current=p&&!stale?p:null;
 return {visibility:stale?'stale-agent':!current?'missing-evidence':'reporting',mode:current?.mode??'unknown',folders_status:current?.folders_status??'unavailable',protected_folders:current?.protected_folders??[],apps_status:current?.apps_status??'unavailable',allowed_apps:current?.allowed_apps??[],audit_window:current?.audit_window??null,audit_hits:current?.audit_window.status==='collected'?current.audit_window.audit:null,block_hits:current?.audit_window.status==='collected'?current.audit_window.block:null,default_folders_not_enumerated:true,backup_replacement:false,execution_allowed:false};
}
export function cfaPlan(input,rows,now=Date.now()){
 object(input,['asset_id','target_mode','management_ref','authorization_ref','exception_review','business_review_ref','backup_readiness_ref'],'cfa_proposal');
 const asset_id=text(input.asset_id,'cfa_asset',100),target_mode=choice(input.target_mode,['audit','block'],'cfa_target'),management_ref=text(input.management_ref,'cfa_management_ref',200),authorization_ref=text(input.authorization_ref,'cfa_authorization',200),business_review_ref=text(input.business_review_ref,'cfa_business_review',200,true),backup_readiness_ref=text(input.backup_readiness_ref,'cfa_backup_ref',200,true);
 const row=rows.find(r=>r.asset_id===asset_id),c=row?.cfa;fail(row?.event_id&&c?.visibility==='reporting'&&c.mode!=='unknown',409,'cfa_current_evidence_required');
 const exception_review=array(input.exception_review,512,'cfa_exception_review').map(x=>{object(x,['path_sha256','decision','reason_ref'],'cfa_exception_decision');return {path_sha256:hex(x.path_sha256),decision:choice(x.decision,['retain','remove','needs-review'],'cfa_exception_choice'),reason_ref:text(x.reason_ref,'cfa_exception_reason',200)};});
 fail(new Set(exception_review.map(x=>x.path_sha256)).size===exception_review.length,400,'duplicate_cfa_exception_review');
 fail(exception_review.every(x=>c.allowed_apps.some(a=>a.path_sha256===x.path_sha256)),400,'cfa_unknown_exception');
 if(target_mode==='audit')fail(['disabled','audit-disk-only','block-disk-only'].includes(c.mode),409,'cfa_audit_first_requires_non_full_mode');
 else {const w=c.audit_window;fail(c.mode==='audit'&&w?.status==='collected'&&Date.parse(w.end)-Date.parse(w.start)>=7*86400000-60000&&now-Date.parse(w.end)<=86400000&&Date.parse(w.end)<=now+300000,409,'cfa_measured_audit_required');
  fail(c.folders_status==='collected'&&c.apps_status==='collected'&&exception_review.length===c.allowed_apps.length&&exception_review.every(x=>x.decision!=='needs-review'),409,'cfa_exception_review_incomplete');
  fail(business_review_ref&&backup_readiness_ref,409,'cfa_business_and_backup_review_required');}
 return {asset_id,target_mode,management_ref,authorization_ref,exception_review,business_review_ref,backup_readiness_ref,source_event_id:row.event_id,previous_mode:c.mode,audit_hits:c.audit_hits,block_hits:c.block_hits,execution_allowed:false,requires_separate_enterprise_write_grant:true,backup_replacement:false};
}
export class CfaPolicy {
 constructor(s,domain,{clock=()=>Date.now()}={}){Object.assign(this,{s,domain,clock});}
 rows(){return this.domain.windowsProtection({limit:100000}).items;}
 now(){return new Date(this.clock()).toISOString();}
 view(r){return {...JSON.parse(r.proposal_json),id:r.id,status:r.status,requested_by:r.requested_by,requested_at:r.requested_at,reviewed_by:r.reviewed_by,reviewed_at:r.reviewed_at,execution_allowed:false};}
 list(){return {items:this.s.all('SELECT * FROM cfa_policy_reviews ORDER BY requested_at DESC,id DESC LIMIT 100').map(r=>this.view(r)),execution_allowed:false};}
 request(actor,input){const p=cfaPlan(input,this.rows(),this.clock()),id=randomUUID(),at=this.now();this.domain.assertNoEndpointPolicyConflict([p.asset_id],'cfa');return this.s.transaction(()=>{this.s.run('INSERT INTO cfa_policy_reviews(id,proposal_json,requested_by,requested_at,status) VALUES (?,?,?,?,?)',id,JSON.stringify(p),actor,at,'pending');this.s.audit(actor,'cfa.proposal.request',id,{asset_id:p.asset_id,target_mode:p.target_mode},at);return this.view(this.s.get('SELECT * FROM cfa_policy_reviews WHERE id=?',id));});}
 decide(actor,id,decision){choice(decision,['approve','reject'],'cfa_decision');return this.s.transaction(()=>{const row=this.s.get('SELECT * FROM cfa_policy_reviews WHERE id=?',id);fail(row,404,'cfa_proposal_not_found');fail(row.status==='pending',409,'cfa_proposal_not_pending');fail(row.requested_by!==actor,403,'cfa_independent_reviewer_required');const p=JSON.parse(row.proposal_json);if(decision==='approve'){this.domain.assertNoEndpointPolicyConflict([p.asset_id],'cfa');const {asset_id,target_mode,management_ref,authorization_ref,exception_review,business_review_ref,backup_readiness_ref}=p;const current=cfaPlan({asset_id,target_mode,management_ref,authorization_ref,exception_review,business_review_ref,backup_readiness_ref},this.rows(),this.clock());fail(digest(current)===digest(p),409,'cfa_evidence_changed');}const at=this.now();this.s.run('UPDATE cfa_policy_reviews SET status=?,reviewed_by=?,reviewed_at=? WHERE id=?',decision==='approve'?'reviewed':'rejected',actor,at,id);this.s.audit(actor,'cfa.proposal.'+decision,id,{execution_allowed:false},at);return this.view(this.s.get('SELECT * FROM cfa_policy_reviews WHERE id=?',id));});}
}
