import assert from 'node:assert/strict';
import test from 'node:test';
import { Domain } from '../lib/domain.js';
import { Store } from '../lib/store.js';
import { assessProtectionImpact, normalizeProtectionImpact } from '../lib/protection-impact.js';

const impact={policy_ref:'policy-new',last_known_good_ref:'policy-known-good',reviewed_alerts:20,false_positives:5,
  incidents:[{incident_ref:'one',attribution:'confirmed-policy',restore_minutes:20},
    {incident_ref:'two',attribution:'confirmed-policy',restore_minutes:35},{incident_ref:'other',attribution:'unrelated',restore_minutes:99}],
  limits:{min_reviewed_alerts:10,max_false_positive_percent:20,max_policy_incidents:1,max_restore_median_minutes:25,max_p95_delta_ms:10},evidence_ref:'impact-export'};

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
    performance:{baseline_p95_ms:40,during_p95_ms:56,sample_count:150,evidence_ref:'timing-7'},impact};
  ingest(source,plan('lab-plan','lab'),run('lab-run','lab-plan',check));
  ingest(unsafeSource,plan('production-plan','production'),run('production-run','production-plan',check));
  assert.throws(()=>ingest(source,run('no-ref','lab-plan',{...check,decision_ref:null})),/protection_check_decision_evidence_required/);
  assert.throws(()=>ingest(source,run('audit-block','lab-plan',{...check,mode:'audit'})),/protection_check_block_requires_block_mode/);
  const report=d.protectionValidation();
  assert.equal(report.total,1);
  assert.equal(report.items[0].event_state,'observed');
  assert.equal(report.items[0].decision,'blocked');
  assert.equal(report.items[0].p95_delta_ms,16);
  assert.equal(report.items[0].impact_budget.state,'hold');
  assert.equal(report.items[0].impact_budget.rollback_candidate_ref,'policy-known-good');
  assert.equal(report.independently_verified,false);
  d.revokeSource('admin',source.id);
  assert.equal(d.protectionValidation().total,0);
});

test('CG-237 evaluates false positives, confirmed interruptions and median restore without counting unknowns as a pass',()=>{
  const report=assessProtectionImpact(normalizeProtectionImpact(impact),16);
  assert.deepEqual(report.exceeds,['false-positives','policy-incidents','restore-time','latency']);
  assert.equal(report.policy_incidents,2);
  assert.equal(report.restore_median_minutes,27.5);
  assert.equal(report.false_positive_percent,25);
  assert.equal(report.rollback_executed,false);
  const pending={...impact,reviewed_alerts:1,false_positives:0,incidents:[{incident_ref:'pending',attribution:'pending',restore_minutes:null}]};
  assert.deepEqual(assessProtectionImpact(normalizeProtectionImpact(pending),null).insufficient,['triage-sample','incident-review','latency']);
  assert.equal(assessProtectionImpact(normalizeProtectionImpact({...impact,false_positives:2,incidents:[]}),2).state,'within-budget');
  assert.throws(()=>normalizeProtectionImpact({...impact,false_positives:21}),/invalid_impact_false_positives/);
  assert.throws(()=>normalizeProtectionImpact({...impact,incidents:[impact.incidents[0],impact.incidents[0]]}),/duplicate_impact_incident/);
});
