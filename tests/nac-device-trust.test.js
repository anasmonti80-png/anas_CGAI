import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeNacTrust, assessNacTrust } from '../lib/nac-policy.js';
import { nacTrustFixture } from './helpers/nac-trust-fixture.js';
const now=Date.parse('2026-01-01T10:00:00.000Z'), at=new Date(now).toISOString();
test('CG-210 recommends review only with corroboration and a known owner, with no execution',()=>{
  const evaluate=v=>assessNacTrust(normalizeNacTrust(v,at,now),{now});
  assert.equal(evaluate(nacTrustFixture).recommendation,'review-quarantine');
  assert.equal(evaluate(nacTrustFixture).execution_allowed,false);
  assert.equal(evaluate({...nacTrustFixture,owner_ref:null}).recommendation,'review-evidence');
  assert.equal(evaluate({...nacTrustFixture,mdm:'unknown'}).recommendation,'review-evidence');
  assert.equal(evaluate({...nacTrustFixture,owner_policy:'critical-hold'}).recommendation,'critical-owner-review');
});
test('CG-210 active emergency review is separate and evidence expires with source freshness',()=>{
  const emergency={ticket_ref:'SYNTH-TICKET',approved_by_ref:'SYNTH-APPROVER',expires_at:new Date(now+60000).toISOString()};
  const d=normalizeNacTrust({...nacTrustFixture,emergency},at,now);
  assert.equal(assessNacTrust(d,{now}).recommendation,'emergency-exception-review');
  assert.equal(assessNacTrust(d,{now:now+60000}).recommendation,'review-quarantine');
  assert.equal(assessNacTrust(d,{now,stale:true}).evidence,null);
});
