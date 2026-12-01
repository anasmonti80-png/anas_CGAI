import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ROOT, sourceInventory } from '../scripts/requirements.js';
import { traceability, traceabilitySummary, TRACE_STATES } from '../lib/requirement-traceability.js';
import { readiness } from '../scripts/development-prompt.js';

test('all CG IDs have source, question, evidence, connector, cost, priority and restrictions without invented answers (CG-180)',()=>{
  const canonical=sourceInventory().requirements;
  const rows=fs.readFileSync(new URL('../docs/engineering/TRACEABILITY.jsonl',import.meta.url),'utf8').trim().split('\n').map(JSON.parse);
  const result=traceability(ROOT,rows), summary=traceabilitySummary(result);
  assert.equal(result.length,1440);
  result.forEach((r,i)=>{
    const t=r.traceability;
    assert.equal(r.id,canonical[i].id); assert.equal(r.raw_requirement,canonical[i].text_verbatim);
    assert.equal(t.source.line,canonical[i].source_line); assert.equal(t.source.sha256,r.source_sha256);
    assert.ok(t.security_question.text);assert.ok(t.connector_api);assert.ok(t.operating_cost);assert.ok(t.priority);
    assert.ok(Array.isArray(t.restrictions));assert.ok(Array.isArray(t.verification.tests));
    assert.ok(Array.isArray(t.verification.evidence));assert.ok(Array.isArray(t.metadata_gaps));assert.ok(TRACE_STATES.includes(t.state));
    if(t.state==='verified') assert.equal(t.verification.full_acceptance,true);
  });
  assert.equal(Object.values(summary.states).reduce((a,b)=>a+b,0),1440);
  assert.equal(summary.production_validated,false);
  const known=result[178].traceability;assert.ok(known.research.some(r=>r.id==='R-051'&&r.reviewed_at&&r.url));
  const own=result[179].traceability;assert.equal(own.priority.value,'P1');assert.equal(own.connector_api.status,'documented');assert.equal(own.operating_cost.status,'documented');
  const unreviewed=result[1439].traceability;assert.equal(unreviewed.source.reviewed_at,null);assert.equal(unreviewed.operating_cost.status,'unknown');assert.equal(unreviewed.priority.value,null);assert.equal(unreviewed.verification.full_acceptance,false);
  assert.equal(readiness(ROOT).ready,false);assert.ok(readiness(ROOT).blockers.traceability_incomplete>0);
});
test('deferred and unsupported are not accepted, and research decisions do not promote an unverified requirement (CG-180)',()=>{
  const base={source_line:1,source_sha256:'x',raw_requirement:'Requirement',current_scope:'CyberGuard',status:'planned',review_status:'needs-semantic-review',restrictions:[]};
  // Use the real registered rows rather than inventing a second metadata ledger.
  const rows=fs.readFileSync(new URL('../docs/engineering/TRACEABILITY.jsonl',import.meta.url),'utf8').trim().split('\n').map(JSON.parse);
  const changed=rows.map(r=>r.id==='CG-181'?{...r,...base,status:'deferred'}:r.id==='CG-182'?{...r,...base,status:'unsupported'}:r.id==='CG-179'?{...r,status:'implemented-unverified',test_result:'stale-or-missing-verification'}:r);
  const result=traceability(ROOT,changed);
  assert.equal(result[180].traceability.state,'deferred');assert.equal(result[181].traceability.state,'unsupported');
  assert.equal(result[178].traceability.verification.full_acceptance,false);assert.notEqual(result[178].traceability.state,'verified');
});
