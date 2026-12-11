import test from 'node:test';
import assert from 'node:assert/strict';
import {Store} from '../lib/store.js';
import {Domain} from '../lib/domain.js';
import {identityPolicyView} from '../lib/cloud-identity-policy.js';
import {policyGrants} from './helpers/cloud-identity-policy-fixture.js';

test('CG-213 keeps IAM grants isolated by provider and scope and hides revoked evidence',t=>{
  let now=Date.parse('2026-01-01T12:00:00Z');
  const store=new Store(':memory:');
  t.after(()=>store.close());
  const domain=new Domain(store,{clock:()=>now});
  store.run('INSERT INTO users VALUES (?,?,?,?,?)','admin','admin','fixture-not-a-password-hash','admin',new Date(now).toISOString());
  const source=domain.createSource('admin',{name:'Synthetic IAM',stale_seconds:600});
  const asset={external_id:'cg213-fixture',hostname:null,os_family:'unknown',device_type:'unknown',addresses:[]};
  const load=(event_id,details)=>domain.ingest('admin',source.id,{schema_version:'cg.telemetry/1',events:[
    {kind:'cloud.access_grant',event_id,observed_at:new Date(now).toISOString(),asset,details}
  ]});
  load('cg213-first',policyGrants);
  now+=1000;
  load('cg213-newest',{...policyGrants,grants:[{...policyGrants.grants[0],mechanism:'standing-assignment'}]});
  const report=identityPolicyView(store,{},now), {items}=report;
  assert.equal(items.length,2);
  assert.deepEqual(items.map(i=>[i.provider,i.scope_class,i.state]),[
    ['aws','account-or-project','warning'],['gcp','broader-or-unknown','warning']
  ]);
  assert.equal(identityPolicyView(store,{q:'gcp'},now).total,1);
  assert.equal(report.execution_allowed,false);
  assert.equal(report.provider_enforcement_verified,false);
  assert.doesNotMatch(JSON.stringify(items),/private-fixture-principal|folders\/1234|000000000013/);
  domain.revokeSource('admin',source.id);
  assert.ok(identityPolicyView(store,{},now).items.every(r=>r.state==='stale-or-revoked'&&r.count===null&&r.review===null));
});
