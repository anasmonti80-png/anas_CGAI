import test from 'node:test';
import assert from 'node:assert/strict';
import {protectionStatus,windowsControlStatus} from '../lib/protection-status.js';

test('CG-233 only treats current matching enforcement-point evidence as enforced or audited',()=>{
  const now=Date.parse('2026-12-12T10:00:00Z'),end=new Date(now).toISOString();
  const audit_window={status:'collected',end};
  const source='synthetic';
  const base={visibility:'reporting',antivirus:{state:'reported-on',source}, firewall:{Domain:{state:'reported-on',source}},
    cfa:{mode:'block',block_hits:0,audit_hits:0,audit_window},asr:{audit_window,rules:[
      {id:'one',mode:'audit',audit_hits:2,block_hits:9},{id:'two',mode:'block',audit_hits:2,block_hits:0}
    ]}};
  const current=windowsControlStatus(base,{now});
  assert.equal(current.cfa.state,'configured');
  assert.deepEqual(current.asr_rules.map(x=>x.state),['audited','configured']);
  assert.equal(current.firewall.Domain.state,'configured');
  assert.equal(windowsControlStatus({...base,cfa:{...base.cfa,block_hits:3}},{now}).cfa.state,'enforced');
  assert.equal(windowsControlStatus({...base,cfa:{...base.cfa,block_hits:3}},{now:now+86400001}).cfa.state,'configured');
  assert.equal(windowsControlStatus({...base,visibility:'stale-agent'},{now}).cfa.state,'unknown');
  assert.equal(protectionStatus({supported:false}).state,'not-supported');
  assert.equal(protectionStatus({configured:'disabled'}).state,'failed');
  assert.equal(current.independently_verified,false);
});
