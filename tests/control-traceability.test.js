import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { MAP, traceRows } from '../lib/control-traceability.js';
import { TECHNIQUES } from '../lib/attack-mapping.js';

const NOW = Date.parse('2026-12-01T00:00:00Z');

test('CG-235 every row links a known technique to a preventive control, an ATT&CK mitigation, remediation and owner', () => {
  assert.ok(MAP.length >= 10); assert.ok(MAP.every(r => TECHNIQUES[r.technique] && /^https:\/\/attack\.mitre\.org\/mitigations\/M1\d{3}\/$/.test(r.source_ref) && r.remediation.length > 20 && r.owner_role));
  const st = [{ control: 'asr', state: 'enforced' }, { control: 'asr', state: 'configured' }, { control: 'credential-guard', state: 'not-supported' }];
  const tests = [{ control: 'asr', technique: 'T1059.001', result: 'passed', at: '2026-11-20T00:00:00Z', evidence_ref: 'fixture:t1' }, { control: 'asr', technique: null, result: 'passed', at: '2026-06-01T00:00:00Z', evidence_ref: 'fixture:t0' }];
  const rows = traceRows(st, tests, NOW), f = (t, c) => rows.find(r => r.technique === t && r.control === c);
  assert.deepEqual([f('T1059.001', 'asr').status, f('T1059.001', 'asr').evidence.enforced, f('T1059.001', 'asr').gap], ['tested', 1, null]);
  assert.deepEqual([f('T1204.002', 'asr').status, f('T1204.002', 'asr').gap], ['untested', 'validation-stale']);
  assert.deepEqual([f('T1003', 'credential-guard').status, f('T1003', 'credential-guard').gap], ['unsupported', 'platform-cannot-run-control']);
  assert.deepEqual([f('T1486', 'controlled-folder-access').status, f('T1486', 'controlled-folder-access').gap], ['untested', 'control-not-enforced-anywhere']);
  const failed = traceRows(st, [{ ...tests[0], result: 'failed' }], NOW); assert.equal(failed.find(r => r.technique === 'T1059.001' && r.control === 'asr').gap, 'validation-failed');
});

test('CG-235 the domain builds the trace from verified protection status', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Protection', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'ps-1', kind: 'protection.control_state', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'fixture-ws-01', hostname: 'fixture-ws-01', os_family: 'windows', device_type: 'workstation', addresses: [] }, details: JSON.parse(fs.readFileSync(new URL('./fixtures/protection-status/controls.json', import.meta.url), 'utf8')) }] });
  const v = d.controlTraceability(); assert.equal(v.counts.rows, MAP.length); assert.equal(v.counts.unsupported, 1);
  assert.equal(v.rows.find(r => r.technique === 'T1059.001' && r.control === 'asr').evidence.enforced, 1); assert.match(v.claim_ar, /ليست دليلًا على أنها مُنعت/);
});
