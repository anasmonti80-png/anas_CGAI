import {createPublicKey,verify} from 'node:crypto';
import {choice,fail,object,text,timestamp} from './common.js';

const sha256=/^[a-f0-9]{64}$/;
const hash=value=>{
  fail(typeof value==='string'&&sha256.test(value),400,'invalid_backup_digest');
  return value;
};

export function backupManifestPayload(manifest,now=Date.now()) {
  object(manifest,['copy_id','snapshot_at','artifact_sha256'],'backup_integrity_manifest');
  return Buffer.from(JSON.stringify({copy_id:text(manifest.copy_id,'integrity_copy',200),
    snapshot_at:timestamp(manifest.snapshot_at,'integrity_snapshot',now),artifact_sha256:hash(manifest.artifact_sha256)}));
}

export function verifyBackupDigest({manifest,signature,publicKey,observedDigest,now=Date.now()}) {
  const payload=backupManifestPayload(manifest,now),key=createPublicKey(publicKey);
  const signature_verified=key.asymmetricKeyType==='ed25519'&&typeof signature==='string'&&
    /^[A-Za-z0-9+/]{86}==$/.test(signature)&&verify(null,payload,key,Buffer.from(signature,'base64'));
  return {...JSON.parse(payload.toString()),checksum_matches:hash(observedDigest)===manifest.artifact_sha256,
    signature_verified,restoration_verified:false};
}

export function normalizeBackupIntegrity(value,copies,observedAt) {
  object(value,['snapshots','key_changes'],'backup_integrity_evidence');
  fail(Array.isArray(value.snapshots)&&value.snapshots.length<=100&&Array.isArray(value.key_changes)&&value.key_changes.length<=100,
    400,'invalid_backup_integrity_records');
  const observed=Date.parse(observedAt),ids=new Set(copies.map(c=>c.copy_id)),seen=new Set();
  const at=(input,name)=>{
    const result=timestamp(input,name,observed);
    fail(Date.parse(result)<=observed,400,'backup_integrity_time_after_observation');
    return result;
  };
  const snapshots=value.snapshots.map(row=>{
    object(row,['copy_id','snapshot_at','artifact_sha256','checksum','signature','object_lock','evidence_ref'],'backup_integrity_snapshot');
    const copy_id=text(row.copy_id,'integrity_copy',200),snapshot_at=at(row.snapshot_at,'integrity_snapshot');
    const key=JSON.stringify([copy_id,snapshot_at]);
    fail(ids.has(copy_id)&&!seen.has(key),400,'invalid_or_duplicate_integrity_snapshot');
    seen.add(key);
    const proof=name=>choice(row[name],['matched','failed','not-tested'],'backup_integrity_'+name);
    return {copy_id,snapshot_at,artifact_sha256:hash(row.artifact_sha256),checksum:proof('checksum'),signature:proof('signature'),
      object_lock:choice(row.object_lock,['compliance','governance','not-enabled','unknown'],'backup_integrity_object_lock'),
      evidence_ref:text(row.evidence_ref,'backup_integrity_evidence_ref',300)};
  });
  const key_changes=value.key_changes.map(row=>{
    object(row,['changed_at','action','previous_ref_sha256','next_ref_sha256','evidence_ref'],'backup_integrity_key_change');
    return {changed_at:at(row.changed_at,'backup_key_changed'),
      action:choice(row.action,['rotated','disabled','re-enabled','changed'],'backup_key_change_action'),
      previous_ref_sha256:row.previous_ref_sha256===null?null:hash(row.previous_ref_sha256),
      next_ref_sha256:row.next_ref_sha256===null?null:hash(row.next_ref_sha256),
      evidence_ref:text(row.evidence_ref,'backup_key_change_evidence',300)};
  });
  return {snapshots,key_changes};
}

export function backupIntegrityView(value,{stale=false}={}) {
  const state=stale?'stale-or-revoked':!value?.snapshots.length?'evidence-missing':'source-reported';
  return {state,snapshots:stale?[]:value?.snapshots??[],key_changes:stale?[]:value?.key_changes??[],
    restoration_verified:false};
}
