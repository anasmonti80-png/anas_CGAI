import test from 'node:test';
import assert from 'node:assert/strict';
import {legacyIsolationReview} from '../lib/legacy-isolation.js';

test('CG-231 complete reported controls on an unsupported host leave residual risk open',()=>{
  const now=Date.parse('2026-12-12T10:00:00Z'),compatibility={support_state:'end-of-support',agent:{status:'unsupported'}};
  const passed={status:'enforced',evidence_ref:'synthetic-control'};
  const controls={network_segmentation:passed,allowlist:passed,jump_host:passed,
    monitoring:{status:'operational',evidence_ref:'synthetic-monitor',last_signal_at:'2026-12-12T09:00:00Z'},
    migration:{owner_id:'platform',target:'replacement',due_at:'2027-01-01T10:00:00Z',status:'planned'}};
  const assess=value=>legacyIsolationReview(compatibility,{now,controls:value});
  assert.equal(assess(controls).state,'controls-reported');
  assert.equal(assess(controls).residual_risk,'open');
  assert.deepEqual(assess({...controls,allowlist:undefined}).controls.filter(c=>c.state==='evidence-needed').map(c=>c.id),['allowlist']);
  assert.equal(assess({...controls,monitoring:{...controls.monitoring,last_signal_at:'2026-12-14T00:00:00Z'}}).state,'gaps-present');
  assert.equal(assess({...controls,migration:{...controls.migration,status:'blocked'}}).roadmap,null);
});
