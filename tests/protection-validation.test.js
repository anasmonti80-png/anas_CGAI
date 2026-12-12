import assert from 'node:assert/strict';
import test from 'node:test';
import { Domain } from '../lib/domain.js';
import { Store } from '../lib/store.js';

test('CG-236 requires eligible authorized lab records and separates events, decisions and performance', t => {
  const store=new Store(':memory:');
  t.after(()=>store.close());
  const at='2026-11-11T10:00:00.000Z';
  const d=new Domain(store,{clock:()=>Date.parse(at)});
  store.run('INSERT INTO users VALUES (?,?,?,?,?)','admin','admin','fixture','admin',at);
  const source=d.createSource('admin',{name:'Validation fixture'});
  const unsafeSource=d.createSource('admin',{name:'Other fixture'});
  const asset={external_id:'test-asset',hostname:'test-asset',os_family:'unknown',device_type:'unknown',addresses:[]};
  const event=(id,kind,details)=>({event_id:id,kind,observed_at:at,asset,details});
  const ingest=(src,...events)=>d.ingest('admin',src.id,{schema_version:'cg.telemetry/1',events});
  const plan=(id,environment)=>event(id,'validation.test_plan',{plan_id:id,tier:'passive',title:'Passive evidence review',
    authorization_ref:'fixture-approval',approved_by:'reviewer',window_start:'2026-11-11T09:00:00.000Z',window_end:at,
    environment,targets:{asset_refs:[asset.external_id],networks:[]},techniques:[{id:'log-analysis'}],safeguards:{},status:'approved'});
  const run=(id,plan_id,protection_check)=>event(id,'validation.test_run',{run_id:id,plan_id,
    started_at:'2026-11-11T09:15:00.000Z',ended_at:'2026-11-11T09:30:00.000Z',executed_by:'reviewer',
    results:[{technique_id:'log-analysis',target_ref:asset.external_id,outcome:'pass',protection_check}]});
  const check={control:'waf',mode:'block',event_state:'observed',event_ref:'event-7',decision:'blocked',decision_ref:'decision-7',
    performance:{baseline_p95_ms:40,during_p95_ms:56,sample_count:150,evidence_ref:'timing-7'}};
  ingest(source,plan('lab-plan','lab'),run('lab-run','lab-plan',check));
  ingest(unsafeSource,plan('production-plan','production'),run('production-run','production-plan',check));
  assert.throws(()=>ingest(source,run('no-ref','lab-plan',{...check,decision_ref:null})),/protection_check_decision_evidence_required/);
  assert.throws(()=>ingest(source,run('audit-block','lab-plan',{...check,mode:'audit'})),/protection_check_block_requires_block_mode/);
  const report=d.protectionValidation();
  assert.equal(report.total,1);
  assert.equal(report.items[0].event_state,'observed');
  assert.equal(report.items[0].decision,'blocked');
  assert.equal(report.items[0].p95_delta_ms,16);
  assert.equal(report.independently_verified,false);
  d.revokeSource('admin',source.id);
  assert.equal(d.protectionValidation().total,0);
});
