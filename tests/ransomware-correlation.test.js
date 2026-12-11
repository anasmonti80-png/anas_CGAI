import test from 'node:test';
import assert from 'node:assert/strict';
import {correlateRansomwareSignals} from '../lib/ransomware-correlation.js';

const end='2026-12-12T10:00:00.000Z',now=Date.parse(end),address='10.23.0.1';
const posture={asset:{id:'A'},event_id:'file',observed_at:end,posture_state:'active-indicators',
  indicators:['modification-spike'],file_activity:{starts_at:'2026-12-12T09:45:00.000Z',ends_at:end},recovery_store:{shadow_copies:'unknown'}};
const row={asset_id:'A',revoked:false,observed_at:end,stale_seconds:300};
const tamper={...row,id:'tamper',kind:'endpoint.defense_tamper',details:{control:{type:'edr'},
  change:{action:'stopped',occurred_at:end},context:{maintenance_window:false}}};
const network={...row,id:'network',kind:'log.batch',details:{records:Array.from({length:5},(_,index)=>({
  src_ip:address,dst_ip:`10.23.1.${index+1}`,dst_port:445,category:'flow',time:end,action:'allowed'
}))}};

test('CG-226 only correlates current, same-asset evidence in the file-change window',()=>{
  const evaluate=events=>correlateRansomwareSignals(posture,events,{now,addresses:[address]});
  const result=evaluate([tamper,network]);
  assert.equal(result.state,'urgent-review');
  assert.deepEqual(result.signals.map(s=>s.type),['mass-file-change','protection-disruption','reported-network-fanout']);
  assert.equal(result.ransomware_confirmed,false);
  assert.equal(result.automatic_isolation_allowed,false);
  assert.equal(evaluate([{...tamper,asset_id:'B'},{...network,revoked:true}]).state,'file-change-review');
  const approved={...tamper,details:{...tamper.details,context:{maintenance_window:true}}};
  assert.equal(evaluate([approved]).state,'file-change-review');
  const late={...tamper,details:{...tamper.details,change:{...tamper.details.change,occurred_at:'2026-12-12T08:45:00Z'}}};
  assert.equal(evaluate([late]).state,'file-change-review');
});
