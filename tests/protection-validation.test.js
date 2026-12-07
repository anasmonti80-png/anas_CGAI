import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeValidationRuns, assessValidationRun } from '../lib/protection-validation.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/protection-validation/runs.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizeValidationRuns(d, NOW).runs.map(assessValidationRun);

test('CG-236 each run records whether an event was emitted, whether it actually blocked and the performance impact', () => {
  const [asr, cfa, waf, ips, fw] = run(F());
  assert.deepEqual([asr.outcome, asr.result, asr.latency_increase_pct, asr.performance_flag], ['prevented', 'passed', 10, 'within-budget']);
  assert.deepEqual([cfa.outcome, cfa.result], ['detected-not-blocked', 'failed']);
  assert.deepEqual([waf.outcome, waf.result, waf.latency_increase_pct, waf.performance_flag], ['blocked-without-event', 'failed', 50, 'latency-over-budget']);
  assert.deepEqual([ips.outcome, ips.result, ips.performance_flag], ['audit-confirmed', 'passed', 'not-measured']);
  assert.deepEqual([fw.outcome, fw.result], ['missed', 'failed']);
});

test('CG-236 production runs, destructive methods and unsafe methods are refused', () => {
  const prod = F(); prod.runs[0].environment = 'production'; assert.throws(() => normalizeValidationRuns(prod, NOW), /validation_on_production_refused/);
  const destr = F(); destr.runs[0].destructive = true; assert.throws(() => normalizeValidationRuns(destr, NOW), /destructive_validation_refused/);
  const live = F(); live.runs[0].method = 'live-malware-sample'; assert.throws(() => normalizeValidationRuns(live, NOW), /invalid_validation_method_validation_method|invalid_validation_method/);
  const wrong = F(); wrong.runs[1].method = 'waf-benign-test-payload'; assert.throws(() => normalizeValidationRuns(wrong, NOW), /invalid_validation_method/);
});

test('CG-236 the domain lists runs and feeds passed or failed tests into the control-to-threat trace', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Lab', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'pv-1', kind: 'protection.validation_run', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'lab:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.protectionValidation(); assert.deepEqual([v.counts.runs, v.counts.passed, v.counts.failed, v.counts.latency_over_budget], [5, 2, 3, 1]);
  const tr = d.controlTraceability().rows, f = (te, c) => tr.find(r => r.technique === te && r.control === c);
  assert.deepEqual([f('T1059.001', 'asr').validation.result, f('T1486', 'controlled-folder-access').gap], ['passed', 'control-not-enforced-anywhere']);
  assert.equal(f('T1021.002', 'host-firewall').validation.result, 'failed'); assert.match(v.claim_ar, /الحدث بلا منع ليس منعًا/);
});
