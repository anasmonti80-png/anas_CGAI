// CG-112 threat intelligence quality: every indicator keeps its source, dates, confidence,
// expiry and redistribution rights. A match is investigation context only and never creates
// a response action or an automatic block.
// CG-247 time-bounded IOC hygiene: each indicator also keeps when the source observed it, and its validity is
// bounded by a per-type maximum (addresses and URLs change hands quickly, domains less so, file hashes keep their
// meaning longer), whatever the feed says. Blocking is weighed against false positives: corroboration by independent
// verified sources, reserved or internal addresses, widely shared domains, how many of our own assets already talk
// to the value, and the age of the observation. Appearing in one feed is never enough, and nothing blocks by itself.
import { isIP } from 'node:net';
import { choice, digest, fail, integer, object, text } from './common.js';

const TYPES=['ipv4','ipv6','domain','url','sha256'];
// CyberGuard policy: the longest validity an indicator of each type keeps after its observation (or publication).
export const MAX_VALIDITY_DAYS={ipv4:30,ipv6:30,url:30,domain:90,sha256:365};
// Widely shared infrastructure: blocking these, or a name under them, breaks ordinary work.
export const SHARED_DOMAINS=['microsoft.com','windowsupdate.com','office.com','office365.com','live.com','outlook.com','google.com','googleapis.com','gstatic.com','apple.com','icloud.com','amazonaws.com','cloudfront.net','azureedge.net','azurewebsites.net','windows.net','cloudflare.com','akamaiedge.net','akamaized.net','github.com','githubusercontent.com','fastly.net'];
const RESERVED=/^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|192\.0\.2\.|198\.1[89]\.|198\.51\.100\.|203\.0\.113\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.|::1$|fe80:|f[cd][0-9a-f]{2}:|2001:db8:)/i;
const RIGHTS=['permitted','restricted','prohibited','unknown'];
const iso=(value,name)=>{fail(typeof value==='string'&&Number.isFinite(Date.parse(value))&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(value),400,`invalid_${name}`);return new Date(value).toISOString();};
export function indicator(type,value){
  const raw=text(value,'indicator_value',2048);
  if(type==='ipv4'||type==='ipv6'){fail(isIP(raw)===(type==='ipv4'?4:6),400,'invalid_indicator_value');return raw.toLowerCase();}
  if(type==='domain'){const v=raw.toLowerCase().replace(/\.$/,'');fail(v.length<=253&&/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(v),400,'invalid_indicator_value');return v;}
  if(type==='url'){let u;try{u=new URL(raw);}catch{}fail(u&&['http:','https:'].includes(u.protocol)&&!u.username&&!u.password,400,'invalid_indicator_value');u.hash='';return u.toString();}
  const v=raw.toLowerCase();fail(/^[a-f0-9]{64}$/.test(v),400,'invalid_indicator_value');return v;
}

export class ThreatIntelligence {
  constructor(store,{clock}={}){this.s=store;this.clock=clock||(()=>Date.now());}
  now(){return new Date(this.clock()).toISOString();}
  add(actor,input){
    object(input,['type','value','source_name','source_ref','published_at','observed_at','expires_at','confidence','redistribution_rights','source_verified'],'threat_indicator');
    const type=choice(input.type,TYPES,'indicator_type'),value=indicator(type,input.value),source_name=text(input.source_name,'indicator_source_name',200),source_ref=text(input.source_ref,'indicator_source_ref',1000);
    fail(/^https:\/\/[^\s]+$/.test(source_ref),400,'indicator_source_must_be_https');
    const published_at=iso(input.published_at,'indicator_published_at'),expires_at=iso(input.expires_at,'indicator_expires_at');
    fail(Date.parse(published_at)<=this.clock()+300000&&Date.parse(expires_at)>Date.parse(published_at),400,'invalid_indicator_lifetime');
    const observed_at=input.observed_at==null?null:iso(input.observed_at,'indicator_observed_at');fail(observed_at===null||(Date.parse(observed_at)<=Date.parse(published_at)+300000&&Date.parse(observed_at)<=this.clock()+300000),400,'indicator_observed_after_publication');
    const confidence=integer(input.confidence,0,100,'indicator_confidence'),redistribution_rights=choice(input.redistribution_rights,RIGHTS,'indicator_redistribution_rights');
    fail(typeof input.source_verified==='boolean',400,'invalid_indicator_source_verified');
    const id=digest({type,value,source_ref,published_at});
    this.s.run('INSERT INTO threat_indicators(id,type,value,source_name,source_ref,published_at,expires_at,confidence,redistribution_rights,source_verified,added_by,added_at,observed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET observed_at=COALESCE(excluded.observed_at,observed_at),expires_at=excluded.expires_at,confidence=excluded.confidence,redistribution_rights=excluded.redistribution_rights,source_verified=excluded.source_verified',id,type,value,source_name,source_ref,published_at,expires_at,confidence,redistribution_rights,input.source_verified?1:0,actor,this.now(),observed_at);
    this.s.audit(actor,'threat_indicator.recorded',id,{type,source_name,confidence,redistribution_rights,source_verified:input.source_verified},this.now());return this.get(id);
  }
  row(r){if(!r)return null;const anchor=r.observed_at||r.published_at,cap=Date.parse(anchor)+MAX_VALIDITY_DAYS[r.type]*86400000,effective=Math.min(Date.parse(r.expires_at),cap),current=effective>this.clock(),trusted=Boolean(r.source_verified)&&r.confidence>=70&&current;return {...r,source_verified:Boolean(r.source_verified),observed_at:r.observed_at||null,effective_expires_at:new Date(effective).toISOString(),validity_capped:cap<Date.parse(r.expires_at),current,trusted,quality_state:!current?'expired':trusted?'trusted':'untrusted',enforcement:'manual-review-only',auto_block_allowed:false};}
  get(id){return this.row(this.s.get('SELECT * FROM threat_indicators WHERE id=?',id));}
  list(){return this.s.all('SELECT * FROM threat_indicators ORDER BY published_at DESC,id LIMIT 500').map(r=>this.row(r));}
  check(input){object(input,['type','value'],'indicator_check');const type=choice(input.type,TYPES,'indicator_type'),value=indicator(type,input.value),matches=this.s.all('SELECT * FROM threat_indicators WHERE type=? AND value=? ORDER BY confidence DESC',type,value).map(r=>this.row(r));return {type,value,matches,classification:matches.some(x=>x.trusted)?'trusted-match-requires-investigation':matches.length?'untrusted-context-only':'no-match',can_raise_alert:matches.some(x=>x.trusted),auto_block_allowed:false,action_created:false,claim:'An indicator match is investigation context, not proof. No indicator creates an automatic block.'};}
  // How many of our own assets reported this value in the last 30 days (a block would cut them off).
  prevalence(type,value){const since=new Date(this.clock()-30*86400000).toISOString(),needle=`%${JSON.stringify(value).slice(1,-1).replace(/[\\%_]/g,'\\$&')}%`;
    return this.s.get("SELECT COUNT(DISTINCT asset_id) n FROM (SELECT asset_id FROM events WHERE observed_at>=? AND payload LIKE ? ESCAPE '\\' LIMIT 50000)",since,needle).n;}
  blockAssessment(id){
    const x=this.get(id);fail(x,404,'not_found');const factors=[],add=(f,risk,detail)=>factors.push({factor:f,risk,detail});
    const peers=this.s.all('SELECT * FROM threat_indicators WHERE type=? AND value=?',x.type,x.value).map(r=>this.row(r)).filter(r=>r.current&&r.source_verified),sources=new Set(peers.map(r=>r.source_name)).size;
    if(!x.current)add('validity','blocking',`Expired on ${x.effective_expires_at}${x.validity_capped?' (per-type maximum)':''}.`);
    if(!x.trusted)add('trust','high',`Source ${x.source_verified?'verified':'not verified'}, confidence ${x.confidence}.`);
    add('corroboration',sources>=2?'low':'high',`${sources} independent verified source(s) currently list it.`);
    if((x.type==='ipv4'||x.type==='ipv6')&&RESERVED.test(x.value))add('reserved-address','blocking','Internal, reserved or documentation address.');
    const host=x.type==='domain'?x.value:x.type==='url'?new URL(x.value).hostname:null,shared=host&&SHARED_DOMAINS.find(d=>host===d||host.endsWith('.'+d));
    if(shared)add('shared-infrastructure','blocking',`Under the widely shared domain ${shared}.`);
    const n=this.prevalence(x.type,x.value);add('local-prevalence',n>=5?'high':n>=1?'medium':'low',`${n} of our assets reported it in the last 30 days.`);
    const anchor=Date.parse(x.observed_at||x.published_at),age=(this.clock()-anchor)/86400000,half=MAX_VALIDITY_DAYS[x.type]/2;
    add('observation-age',age>half?'medium':'low',`${Math.floor(age)} day(s) since ${x.observed_at?'observation':'publication (observation time not provided)'}.`);
    const worst=factors.some(f=>f.risk==='blocking')?'blocking':factors.some(f=>f.risk==='high')?'high':factors.some(f=>f.risk==='medium')?'medium':'low';
    const recommendation=worst==='blocking'?'do-not-block':worst==='low'?'eligible-for-block-proposal':'monitor-and-investigate';
    return {indicator:{id:x.id,type:x.type,value:x.value,source_name:x.source_name,observed_at:x.observed_at,published_at:x.published_at,effective_expires_at:x.effective_expires_at,confidence:x.confidence},false_positive_risk:worst,factors,recommendation,auto_block_allowed:false,action_created:false,
      next_step:recommendation==='eligible-for-block-proposal'?'An analyst may propose a block through the action gateway; it needs independent approval and a rollback.':'Keep as investigation context; do not block.'};
  }
  hygiene(){
    const rows=this.s.all('SELECT * FROM threat_indicators ORDER BY published_at DESC,id LIMIT 500').map(r=>this.row(r)),current=rows.filter(r=>r.current),soon=current.filter(r=>Date.parse(r.effective_expires_at)-this.clock()<7*86400000);
    return {policy:{max_validity_days:MAX_VALIDITY_DAYS,shared_domains:SHARED_DOMAINS.length,auto_block:false},counts:{indicators:rows.length,current:current.length,expired:rows.length-current.length,expiring_within_7_days:soon.length,observation_time_missing:rows.filter(r=>!r.observed_at).length,validity_capped:rows.filter(r=>r.validity_capped).length},
      assessments:current.slice(0,50).map(r=>this.blockAssessment(r.id)),
      claim:'Every indicator keeps its source, observation time, bounded validity and confidence. A block is only proposed after false positives are weighed (corroboration, reserved addresses, shared domains, local prevalence and age); appearing in a feed never blocks anything.',claim_ar:'كل مؤشر يحتفظ بمصدره ووقت رصده وصلاحية محدودة ودرجة ثقة. لا يُقترح المنع إلا بعد موازنة الإيجابيات الكاذبة (تعدد المصادر والعناوين المحجوزة والنطاقات المشتركة والانتشار المحلي والعمر)، وظهور المؤشر في مصدر تهديدات لا يمنع شيئًا.'};
  }
  exportable(){return {schema_version:'cg.threat-intelligence/1',generated_at:this.now(),items:this.list().filter(x=>x.current&&x.redistribution_rights==='permitted').map(({added_by,added_at,enforcement,auto_block_allowed,...x})=>x)};}
}
