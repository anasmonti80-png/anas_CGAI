import test from 'node:test';
import assert from 'node:assert/strict';
import {reviewScannerRecovery} from '../lib/scanner-recovery.js';

const subject='a'.repeat(64), evidence='b'.repeat(64), pin='c'.repeat(40);
const proof={subject_sha256:subject,evidence_sha256:evidence,status:'verified'};
const verified={component:'binary',version:'0.69.3',pin:subject,artifact_sha256:subject,signature:proof,provenance:proof,
  exposure_review:{state:'cleared',evidence_sha256:evidence}};

test('CG-219 recovery blocks affected scanner versions and scopes trust evidence to an immutable artifact',()=>{
  assert.equal(reviewScannerRecovery(verified).state,'ready-for-review');
  assert.equal(reviewScannerRecovery({...verified,pin:'latest'}).state,'blocked');
  assert.equal(reviewScannerRecovery({...verified,version:'0.69.4'}).exposure,'affected-version');
  assert.equal(reviewScannerRecovery({...verified,component:'container',version:'0.69.6'}).exposure,'affected-version');
  const action={...verified,component:'trivy-action',version:'0.35.0',pin};
  assert.equal(reviewScannerRecovery(action).state,'blocked');
  assert.equal(reviewScannerRecovery({...action,provenance:{...proof,source_commit:pin}}).state,'ready-for-review');
  assert.equal(reviewScannerRecovery({...verified,signature:{...proof,subject_sha256:evidence}}).state,'blocked');
});

test('CG-219 a replacement still needs rotation evidence when historical exposure is possible',()=>{
  const input={...verified,exposure_review:{state:'potential',evidence_sha256:evidence}};
  const held=reviewScannerRecovery(input);
  assert.deepEqual(held.blockers,['rotation-evidence-required']);
  const ready=reviewScannerRecovery({...input,rotation:{evidence_sha256:evidence}});
  assert.equal(ready.state,'ready-for-review');
  assert.equal(ready.compromise_confirmed,false);
  assert.equal(ready.execution_allowed,false);
});
