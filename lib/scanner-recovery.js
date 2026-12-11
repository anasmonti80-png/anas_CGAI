import {choice,digest,fail,object} from './common.js';

const advisory='GHSA-69fq-xp46-6x23';
const components=['binary','container','trivy-action','setup-trivy'];
const sha256=/^[a-f0-9]{64}$/;
const actionSha=/^[a-f0-9]{40}$/;
const versionPattern=/^v?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/;
const numericVersion=v=>typeof v==='string'?versionPattern.exec(v)?.slice(1).map(Number):null;

function advisoryReview(component,version) {
  const v=numericVersion(version);
  if (!v) return 'indeterminate';
  const [major,minor,patch]=v;
  const known=major===0&&minor===69&&(patch===4||(component==='container'&&[5,6].includes(patch)));
  if(['binary','container'].includes(component))return known?'affected-version':'version-not-listed';
  if(major>0)return 'version-not-listed';
  if(component==='trivy-action')return minor<35?'affected-version':'version-not-listed';
  return minor<2||(minor===2&&patch<6)?'affected-version':'version-not-listed';
}

export function reviewScannerRecovery(input) {
  object(input,['component','version','pin','artifact_sha256','signature','provenance','exposure_review','rotation'],'scanner_recovery');
  const component=choice(input.component,components,'scanner_component');
  const exposure=advisoryReview(component,input.version);
  const action=component==='setup-trivy'||component==='trivy-action';
  const pin=typeof input.pin==='string'?input.pin:'';
  const subject=typeof input.artifact_sha256==='string'&&sha256.test(input.artifact_sha256)?input.artifact_sha256:null;
  const proof=(v,name)=>{
    if(v==null)return false;
    object(v,['subject_sha256','evidence_sha256','status','source_commit'],name);
    return subject!==null&&v.subject_sha256===subject&&sha256.test(v.evidence_sha256??'')&&v.status==='verified'&&
      (name!=='scanner_provenance'||!action||v.source_commit===pin);
  };
  const pinned=action?actionSha.test(pin):subject!==null&&pin===subject;
  if(input.exposure_review!=null)object(input.exposure_review,['state','evidence_sha256'],'scanner_exposure_review');
  const historical=input.exposure_review?.state;
  const scopedReview=['potential','cleared'].includes(historical)&&sha256.test(input.exposure_review?.evidence_sha256??'');
  const blockers=[];
  if(exposure==='affected-version')blockers.push('advisory-listed-version');
  if(exposure==='indeterminate')blockers.push('version-unresolved');
  if(!pinned)blockers.push('immutable-pin-required');
  if(!proof(input.signature,'scanner_signature'))blockers.push('signature-evidence-required');
  if(!proof(input.provenance,'scanner_provenance'))blockers.push('provenance-evidence-required');
  if(!scopedReview)blockers.push('exposure-review-required');
  if(input.rotation!=null)object(input.rotation,['evidence_sha256'],'scanner_rotation');
  const rotationRecorded=typeof input.rotation?.evidence_sha256==='string'&&sha256.test(input.rotation.evidence_sha256);
  if((exposure!=='version-not-listed'||historical!=='cleared')&&!rotationRecorded)blockers.push('rotation-evidence-required');
  fail(!input.version||typeof input.version==='string',400,'invalid_scanner_version');
  return {advisory,component,exposure,blockers,state:blockers.length?'blocked':'ready-for-review',
    evidence_sha256:digest(input),compromise_confirmed:false,execution_allowed:false};
}
