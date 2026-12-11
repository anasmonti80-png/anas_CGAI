import {createPublicKey,verify} from 'node:crypto';
import {choice,fail,integer,object} from './common.js';

const format='cg.update-channel/1';
const channels=['stable','canary'];
const components=['app','agent','detection-rules'];
const sha256=/^[a-f0-9]{64}$/;
function hash(value) {
  fail(typeof value==='string'&&sha256.test(value),400,'invalid_update_digest');
  return value;
}

function normalize(manifest) {
  object(manifest,['schema','channel','component','sequence','artifact_sha256','attestation_sha256','rollback_from_sha256'],'update_manifest');
  fail(manifest.schema===format,400,'unsupported_update_manifest');
  return {schema:format,channel:choice(manifest.channel,channels,'update_channel'),
    component:choice(manifest.component,components,'update_component'),
    sequence:integer(manifest.sequence,1,Number.MAX_SAFE_INTEGER,'update_sequence'),
    artifact_sha256:hash(manifest.artifact_sha256),attestation_sha256:hash(manifest.attestation_sha256),
    rollback_from_sha256:manifest.rollback_from_sha256===null?null:hash(manifest.rollback_from_sha256)};
}

export const updatePayload=manifest=>Buffer.from(JSON.stringify(normalize(manifest)));

export function preflightUpdate({envelope,publicKey,artifactDigest,attestationDigest,installation}) {
  object(envelope,['manifest','signature'],'update_envelope');
  const manifest=normalize(envelope.manifest);
  object(installation,['channel','component','current_sequence','current_sha256','previous_sequence','previous_sha256'],'update_installation');
  const current=integer(installation.current_sequence,1,Number.MAX_SAFE_INTEGER,'current_update_sequence');
  const currentHash=hash(installation.current_sha256);
  const key=createPublicKey(publicKey);
  fail(key.asymmetricKeyType==='ed25519'&&/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature??'')&&
    verify(null,updatePayload(manifest),key,Buffer.from(envelope.signature,'base64')),400,'invalid_update_signature');
  fail(manifest.channel===installation.channel&&manifest.component===installation.component,400,'update_scope_mismatch');
  fail(manifest.artifact_sha256===hash(artifactDigest)&&manifest.attestation_sha256===hash(attestationDigest),400,'update_digest_mismatch');
  fail(manifest.artifact_sha256!==currentHash,400,'update_artifact_already_current');
  const rollback=manifest.rollback_from_sha256!==null;
  if(rollback){
    fail(manifest.rollback_from_sha256===currentHash&&manifest.sequence<current&&
      manifest.sequence===installation.previous_sequence&&manifest.artifact_sha256===installation.previous_sha256,400,'update_rollback_scope_mismatch');
  }else{
    fail(manifest.sequence>current,400,'update_sequence_not_newer');
  }
  return {channel:manifest.channel,component:manifest.component,sequence:manifest.sequence,artifact_sha256:manifest.artifact_sha256,
    verdict:rollback?'verified-rollback-package':'verified-update-package',installed:false};
}
