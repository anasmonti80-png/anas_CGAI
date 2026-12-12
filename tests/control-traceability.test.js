import assert from 'node:assert/strict';
import test from 'node:test';
import { controlTraceability } from '../lib/control-traceability.js';

test('CG-235 binds a passive export review to a specific control, asset and current evidence event',()=>{
  const asset={asset_id:'1',external_id:'host-1',event_id:'report',visibility:'reporting',observed_at:'2026-12-12T09:50:00Z',
    control_status:{cfa:{state:'enforced'},asr_rules:[{rule_id:'9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',state:'not-supported'}]}};
  const now='2026-12-12T10:00:00Z';
  const result={target_ref:'host-1',technique_id:'config-export-review',evidence_ref:'cfa:report',outcome:'pass'};
  const run={run_id:'run-1',compliance:'within-plan',ended_at:'2026-12-12T09:55:00Z',results:[result]};
  const plan={plan_id:'plan-1',tier:'passive',status:'approved',authorization_ref:'auth-1',approved_by:'reviewer',targets:{asset_refs:['host-1']},runs:[run]};
  const report=(plans,endpoint=asset)=>controlTraceability([endpoint],plans,new Map([['1','owner-1']]),now);
  const [cfa,asr]=report([plan]);
  assert.equal(cfa.state,'tested');
  assert.equal(cfa.validation.outcome,'pass');
  assert.equal(cfa.owner,'owner-1');
  assert.equal(cfa.technique,'T1486');
  assert.equal(asr.state,'unsupported');
  assert.equal(asr.validation,null);
  assert.equal(report([])[0].state,'untested');
  assert.equal(report([{...plan,authorization_ref:null}])[0].state,'untested');
  assert.equal(report([plan],{...asset,event_id:'new'})[0].state,'untested');
  assert.equal(report([plan],{...asset,visibility:'stale'})[0].state,'untested');
  assert.equal(report([plan],{...asset,observed_at:'2026-12-12T09:56:00Z'})[0].state,'untested');
  const failure={...run,run_id:'run-2',results:[{...result,outcome:'fail'}]};
  assert.equal(report([{...plan,runs:[failure,run]}])[0].validation.outcome,'fail');
  assert.equal(report([{...plan,runs:[{...run,compliance:'out-of-plan'}]}])[0].state,'untested');
});
