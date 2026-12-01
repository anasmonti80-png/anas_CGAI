// CG-182 — device-reported ASR inventory and review-only staged rollout. No endpoint writes.
import { fail, object, choice, integer, text, timestamp, digest } from './common.js';
import { randomUUID } from 'node:crypto';
const guidPattern=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ruleId=v=>{fail(typeof v==='string'&&guidPattern.test(v),400,'invalid_asr_rule_id');return v.toLowerCase();};
const states=['collected','unavailable','incomplete'], modes=['disabled','block','audit','warn','not-configured','unknown'];
function list(value,max,name){fail(Array.isArray(value)&&value.length<=max,400,'invalid_'+name);return value;}
function unique(arr,key,name){fail(new Set(arr.map(key)).size===arr.length,400,'duplicate_'+name);return arr;}
export function normalizeAsr(input){
 object(input,['rule_status','rules','global_exclusion_status','global_exclusions','per_rule_exclusion_status','per_rule_exclusions','audit_window'],'asr');
 const rule_status=choice(input.rule_status,states,'asr_rule_status'),global_exclusion_status=choice(input.global_exclusion_status,states,'asr_global_exclusion_status'),per_rule_exclusion_status=choice(input.per_rule_exclusion_status,states,'asr_rule_exclusion_status');
 const rules=unique(list(input.rules,256,'asr_rules').map(r=>{object(r,['id','mode'],'asr_rule');return {id:ruleId(r.id),mode:choice(r.mode,modes,'asr_mode')};}),r=>r.id,'asr_rule');
 const exclusion=(x,per=false)=>{object(x,per?['rule_id','name','path_sha256']:['name','path_sha256'],'asr_exclusion');fail(typeof x.path_sha256==='string'&&/^[0-9a-f]{64}$/.test(x.path_sha256),400,'invalid_asr_exclusion_hash');const name=text(x.name,'asr_exclusion_name',255);fail(!/[\\/:]/.test(name),400,'asr_exclusion_name_must_not_be_full_path');return {...(per?{rule_id:ruleId(x.rule_id)}:{}),name,path_sha256:x.path_sha256};};
 const global_exclusions=unique(list(input.global_exclusions,512,'asr_global_exclusions').map(x=>exclusion(x)),x=>x.path_sha256,'asr_exclusion');
 const per_rule_exclusions=unique(list(input.per_rule_exclusions,512,'asr_rule_exclusions').map(x=>exclusion(x,true)),x=>x.rule_id+':'+x.path_sha256,'asr_rule_exclusion');
 const w=object(input.audit_window,['status','start','end','events','unassigned_count'],'asr_audit_window');const status=choice(w.status,states,'asr_audit_status');
 const start=timestamp(w.start,'asr_window_start'),end=timestamp(w.end,'asr_window_end');fail(Date.parse(end)>Date.parse(start)&&Date.parse(end)-Date.parse(start)<=8*86400000,400,'invalid_asr_window');
 const events=unique(list(w.events,256,'asr_events').map(e=>{object(e,['rule_id','audit','block'],'asr_event');return {rule_id:ruleId(e.rule_id),audit:integer(e.audit,0,2000,'asr_audit_count'),block:integer(e.block,0,2000,'asr_block_count')};}),e=>e.rule_id,'asr_event_rule');
 const unassigned_count=integer(w.unassigned_count,0,2000,'asr_unassigned');
 fail(events.reduce((sum,e)=>sum+e.audit+e.block,unassigned_count)<=2000,400,'asr_event_limit');
 return {rule_status,rules,global_exclusion_status,global_exclusions,per_rule_exclusion_status,per_rule_exclusions,audit_window:{status,start,end,events,unassigned_count}};
}
export function asrCoverage(report,{stale=false}={}){
 const a=report?.windows_protection?.asr_policy;if(!a||stale)return {visibility:stale?'stale-agent':'missing-evidence',rules:[],global_exclusions:[],per_rule_exclusions:[],rule_status:'unavailable',global_exclusion_status:'unavailable',per_rule_exclusion_status:'unavailable',audit_window:null,execution_allowed:false};
 const complete=a.audit_window.status==='collected'&&a.audit_window.unassigned_count===0;
 return {...a,visibility:'reporting',rules:a.rules.map(r=>{const hit=a.audit_window.events.find(e=>e.rule_id===r.id);return {...r,audit_hits:complete?(hit?.audit??0):null,block_hits:complete?(hit?.block??0):null,proposal:r.mode==='audit'?'review-business-impact':r.mode==='block'?'review-pilot-outcome':'propose-audit-first'};}),execution_allowed:false};
}
const proposalModes=['audit','block'];
export function buildAsrProposal(input,rows,now=Date.now()){
 object(input,['asset_ids','rule_id','target_mode','pilot_group_ref','authorization_ref','business_review_ref','business_impact'],'asr_proposal');
 const asset_ids=unique(list(input.asset_ids,50,'asr_pilot_assets').map(v=>text(v,'asr_asset_id',100)),v=>v,'asr_pilot_asset');
 fail(asset_ids.length>0,400,'asr_requires_pilot_assets');
 const rule_id=ruleId(input.rule_id),target_mode=choice(input.target_mode,proposalModes,'asr_target_mode');
 const pilot_group_ref=text(input.pilot_group_ref,'asr_pilot_group',200),authorization_ref=text(input.authorization_ref,'asr_authorization',200),business_review_ref=text(input.business_review_ref,'asr_business_review',200,true);
 const business_impact=choice(input.business_impact,['pending','reviewed-acceptable','reviewed-unacceptable'],'asr_business_impact');
 const evidence=asset_ids.map(id=>{const row=rows.find(r=>r.asset_id===id);fail(row?.visibility==='reporting'&&row.event_id&&row.asr?.visibility==='reporting'&&row.asr.rule_status==='collected',409,'asr_current_device_evidence_required');
  const rule=row.asr.rules.find(r=>r.id===rule_id);fail(rule&&rule.mode!=='unknown',409,'asr_known_rule_required');
  if(target_mode==='audit')fail(['disabled','warn','not-configured'].includes(rule.mode),409,'asr_audit_requires_disabled_or_warn');
  else {const w=row.asr.audit_window;fail(rule.mode==='audit'&&w?.status==='collected'&&w.unassigned_count===0&&Date.parse(w.end)-Date.parse(w.start)>=7*86400000-60000&&rule.audit_hits!==null&&now-Date.parse(w.end)<=86400000&&Date.parse(w.end)<=now+300000,409,'asr_measured_audit_required');fail(row.asr.global_exclusion_status==='collected'&&row.asr.per_rule_exclusion_status==='collected',409,'asr_exclusions_review_incomplete');}
  return {asset_id:id,event_id:row.event_id,previous_mode:rule.mode,audit_hits:rule.audit_hits,block_hits:rule.block_hits};
 });
 if(target_mode==='block')fail(business_review_ref&&business_impact==='reviewed-acceptable',409,'asr_business_review_required');
 return {asset_ids,rule_id,target_mode,pilot_group_ref,authorization_ref,business_review_ref,business_impact,evidence,execution_allowed:false,apply_requires_external_authorization:true};
}
export class AsrRollout {
 constructor(store,domain,{clock=()=>Date.now()}={}){this.s=store;this.domain=domain;this.clock=clock;}
 now(){return new Date(this.clock()).toISOString();}
 rows(){return this.domain.windowsProtection({limit:100000}).items;}
 view(r){return {...JSON.parse(r.proposal_json),id:r.id,status:r.status,requested_by:r.requested_by,requested_at:r.requested_at,reviewed_by:r.reviewed_by,reviewed_at:r.reviewed_at,execution_allowed:false};}
 list(){return {items:this.s.all('SELECT * FROM asr_rollout_reviews ORDER BY requested_at DESC,id DESC LIMIT 100').map(r=>this.view(r)),execution_allowed:false};}
 request(actor,input){const proposal=buildAsrProposal(input,this.rows(),this.clock()),id=randomUUID(),at=this.now();this.domain.assertNoEndpointPolicyConflict(proposal.asset_ids,'asr:'+proposal.rule_id);return this.s.transaction(()=>{this.s.run('INSERT INTO asr_rollout_reviews(id,proposal_json,requested_by,requested_at,status) VALUES (?,?,?,?,?)',id,JSON.stringify(proposal),actor,at,'pending');this.s.audit(actor,'asr.proposal.request',id,{rule_id:proposal.rule_id,target_mode:proposal.target_mode,assets:proposal.asset_ids.length},at);return this.view(this.s.get('SELECT * FROM asr_rollout_reviews WHERE id=?',id));});}
 decide(actor,id,decision){choice(decision,['approve','reject'],'asr_review_decision');return this.s.transaction(()=>{const row=this.s.get('SELECT * FROM asr_rollout_reviews WHERE id=?',id);fail(row,404,'asr_proposal_not_found');fail(row.status==='pending',409,'asr_proposal_not_pending');fail(actor!==row.requested_by,403,'asr_independent_reviewer_required');const proposal=JSON.parse(row.proposal_json);
  if(decision==='approve'){this.domain.assertNoEndpointPolicyConflict(proposal.asset_ids,'asr:'+proposal.rule_id);const {asset_ids,rule_id,target_mode,pilot_group_ref,authorization_ref,business_review_ref,business_impact}=proposal;const current=buildAsrProposal({asset_ids,rule_id,target_mode,pilot_group_ref,authorization_ref,business_review_ref,business_impact},this.rows(),this.clock());fail(digest(current.evidence)===digest(proposal.evidence),409,'asr_evidence_changed');}
  const status=decision==='approve'?'reviewed':'rejected',at=this.now();this.s.run('UPDATE asr_rollout_reviews SET status=?,reviewed_by=?,reviewed_at=? WHERE id=?',status,actor,at,id);this.s.audit(actor,'asr.proposal.'+decision,id,{execution_allowed:false},at);return this.view(this.s.get('SELECT * FROM asr_rollout_reviews WHERE id=?',id));});}
}
