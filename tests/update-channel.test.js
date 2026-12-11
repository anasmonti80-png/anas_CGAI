import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {preflightUpdate,updatePayload} from '../lib/update-channel.js';

const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const current_sha256='a'.repeat(64),previous_sha256='b'.repeat(64),artifactDigest='c'.repeat(64),attestationDigest='d'.repeat(64);
const installation={channel:'stable',component:'agent',current_sequence:2,current_sha256,previous_sequence:1,previous_sha256};
const manifest={schema:'cg.update-channel/1',channel:'stable',component:'agent',sequence:3,artifact_sha256:artifactDigest,
  attestation_sha256:attestationDigest,rollback_from_sha256:null};
const envelope=m=>({manifest:m,signature:sign(null,updatePayload(m),privateKey).toString('base64')});
const args={envelope:envelope(manifest),publicKey:publicKey.export({type:'spki',format:'pem'}),artifactDigest,attestationDigest,installation};

test('CG-220 checks update signatures, channels, component and package/attestation digests',()=>{
  assert.equal(preflightUpdate(args).verdict,'verified-update-package');
  assert.equal(preflightUpdate(args).installed,false);
  assert.throws(()=>preflightUpdate({...args,attestationDigest:current_sha256}),/update_digest_mismatch/);
  assert.throws(()=>preflightUpdate({...args,installation:{...installation,channel:'canary'}}),/update_scope_mismatch/);
  assert.throws(()=>preflightUpdate({...args,envelope:{...args.envelope,manifest:{...manifest,sequence:4}}}),/invalid_update_signature/);
  assert.throws(()=>preflightUpdate({...args,envelope:envelope({...manifest,sequence:2})}),/update_sequence_not_newer/);
});

test('CG-220 permits only a signed rollback to the recorded previous package from the current release',()=>{
  const rollback={...manifest,sequence:1,artifact_sha256:previous_sha256,rollback_from_sha256:current_sha256};
  const candidate={...args,envelope:envelope(rollback),artifactDigest:previous_sha256};
  assert.equal(preflightUpdate(candidate).verdict,'verified-rollback-package');
  assert.throws(()=>preflightUpdate({...candidate,installation:{...installation,previous_sha256:artifactDigest}}),/update_rollback_scope_mismatch/);
  assert.throws(()=>preflightUpdate({...candidate,envelope:envelope({...rollback,rollback_from_sha256:artifactDigest})}),/update_rollback_scope_mismatch/);
});

test('CG-220 signing and preflight CLIs verify real file digests before installation',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg220-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=name=>path.join(dir,name);
  const write=(name,value)=>fs.writeFileSync(file(name),value,{mode:0o600});
  const dig=value=>createHash('sha256').update(value).digest('hex');
  write('public.pem',args.publicKey);write('private.pem',privateKey.export({type:'pkcs8',format:'pem'}));
  write('artifact','synthetic artifact');write('attestation','synthetic attestation');
  write('metadata.json',JSON.stringify({...manifest,artifact_sha256:dig('synthetic artifact'),attestation_sha256:dig('synthetic attestation')}));
  write('installation.json',JSON.stringify(installation));
  const run=(script,...values)=>spawnSync(process.execPath,[fileURLToPath(new URL('../scripts/'+script,import.meta.url)),...values],{encoding:'utf8'});
  const signed=run('release-sign.js','sign-update','--private',file('private.pem'),'--metadata',file('metadata.json'),'--output',file('signed.json'));
  assert.equal(signed.status,0,signed.stderr);
  const verify=()=>run('update-preflight.js',...['signed.json','public.pem','artifact','attestation','installation.json'].map(file));
  const valid=verify();
  assert.equal(valid.status,0,valid.stderr);
  assert.equal(JSON.parse(valid.stdout).verdict,'verified-update-package');
  write('artifact','changed synthetic artifact');
  const invalid=verify();
  assert.equal(invalid.status,2);
  assert.match(invalid.stderr,/update_digest_mismatch/);
});
