import { choice, digest, fail, integer, object, timestamp } from './common.js';
import { parseSbom, purlKey } from './supply-chain.js';

const DAY=86400000;
const SHA=/^[a-f0-9]{64}$/;
const ids=/^(?:CVE-\d{4}-\d{4,}|GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4})$/;
const validPurl=value=>{
  if(typeof value!=='string'||value.length>500||!/^pkg:[A-Za-z0-9][^\s]*$/.test(value))return false;
  try{return !!purlKey(value);}catch{return false;}
};

function normalizeRecord(row,now) {
  object(row,['purl','observed_at','source_sha256','security_policy','maintenance','release_cadence_days',
    'advisory_coverage','open_advisories','redistribution'],'dependency_review');
  fail(validPurl(row.purl)&&typeof row.source_sha256==='string'&&SHA.test(row.source_sha256),400,'invalid_dependency_reference');
  fail(Array.isArray(row.open_advisories)&&row.open_advisories.length<=1000&&
    row.open_advisories.every(id=>typeof id==='string'&&ids.test(id)),400,'invalid_dependency_advisories');
  return {purl:row.purl,observed_at:timestamp(row.observed_at,'dependency_observed_at',now),source_sha256:row.source_sha256,
    security_policy:choice(row.security_policy,['published','missing','unknown'],'security_policy_status'),
    maintenance:choice(row.maintenance,['active','inactive','archived','unknown'],'maintenance_status'),
    release_cadence_days:row.release_cadence_days===null?null:integer(row.release_cadence_days,1,36500,'release_cadence_days'),
    advisory_coverage:choice(row.advisory_coverage,['collected','partial','unknown'],'advisory_coverage'),
    open_advisories:[...new Set(row.open_advisories)],
    redistribution:choice(row.redistribution,['approved-for-scope','review-required','denied','unknown'],'redistribution_status')};
}

export function reviewDependencies(sbom,evidence,{now=Date.now(),maxEvidenceDays=90}={}) {
  integer(maxEvidenceDays,1,3650,'dependency_evidence_days');
  fail(Array.isArray(evidence)&&evidence.length<=50000,400,'invalid_dependency_evidence');
  const inventory=parseSbom(sbom);
  fail(inventory.components.length>0&&inventory.components.length<=50000,400,'invalid_dependency_inventory');
  const byPurl=new Map();
  for(const value of evidence){
    const row=normalizeRecord(value,now);
    fail(!byPurl.has(row.purl),400,'duplicate_dependency_evidence');
    byPurl.set(row.purl,row);
  }
  const items=inventory.components.map(component=>{
    const purl=validPurl(component.purl)?component.purl:null;
    const row=byPurl.get(purl);
    const current=!!row&&now-Date.parse(row.observed_at)<=maxEvidenceDays*DAY;
    const blockers=[];
    if(!purl)blockers.push('versioned-purl-required');
    if(!component.license)blockers.push('license-missing');
    if(!current)blockers.push(row?'evidence-stale':'evidence-missing');
    if(current){
      if(row.security_policy!=='published')blockers.push('security-policy-review');
      if(row.maintenance!=='active')blockers.push('maintenance-review');
      if(row.release_cadence_days===null)blockers.push('release-cadence-missing');
      if(row.advisory_coverage!=='collected')blockers.push('advisory-coverage-gap');
      if(row.open_advisories.length)blockers.push('open-advisories-review');
      if(row.redistribution!=='approved-for-scope')blockers.push('redistribution-review');
    }
    return {purl,license:component.license,observed_at:row?.observed_at??null,source_sha256:row?.source_sha256??null,
      security_policy:current?row.security_policy:'unknown',maintenance:current?row.maintenance:'unknown',
      release_cadence_days:current?row.release_cadence_days:null,advisory_coverage:current?row.advisory_coverage:'unknown',
      open_advisories:current?row.open_advisories:null,redistribution:current?row.redistribution:'unknown',blockers};
  });
  return {sbom_sha256:digest(sbom),review_max_age_days:maxEvidenceDays,items,
    decision:items.some(row=>row.blockers.length)?'review-required':'documented-for-owner-review',
    redistribution_authorized:false};
}
