import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeControlStates, verifyControl } from '../lib/protection-status.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/protection-status/controls.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizeControlStates(d, NOW).controls.map(c => verifyControl(c, NOW));

test('CG-233 a control is enforced only with fresh evidence from the enforcement point, never from policy alone', () => {
  const by = Object.fromEntries(run(F()).map(c => [c.control, c]));
  assert.deepEqual([by.asr.state, by.asr.reason, by.asr.protection_counted], ['enforced', 'verified-by-block-event', true]);
  assert.deepEqual([by['controlled-folder-access'].state, by['controlled-folder-access'].mismatch], ['audited', 'policy-block-but-point-audits']);
  assert.deepEqual([by['tamper-protection'].state, by['tamper-protection'].reason, by['tamper-protection'].protection_counted], ['configured', 'no-enforcement-point-evidence', false]);
  assert.deepEqual([by.edr.state, by.edr.reason], ['failed', 'enforcement-point-not-running']);
  assert.deepEqual([by['app-control'].state, by['app-control'].reason, by['app-control'].evidence_age_days], ['configured', 'enforcement-evidence-stale', 30]);
  assert.equal(by['credential-guard'].state, 'not-supported'); assert.equal(by.waf.state, 'unknown');
  const off = F(); off.controls[2].policy.mode = 'off'; assert.deepEqual([run(off)[2].state, run(off)[2].reason], ['failed', 'policy-off']);
  const dup = F(); dup.controls[1].control = 'asr'; assert.throws(() => normalizeControlStates(dup, NOW), /duplicate_protection_control/);
});

test('CG-233 the domain reports one status model per asset and counts configured controls without proof', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Protection', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'ps-1', kind: 'protection.control_state', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'fixture-ws-01', hostname: 'fixture-ws-01', os_family: 'windows', device_type: 'workstation', addresses: [] }, details: F() }] });
  const v = d.protectionStatus();
  assert.deepEqual(v.by_state, { enforced: 1, audited: 1, configured: 2, failed: 1, unknown: 1, 'not-supported': 1 });
  assert.deepEqual([v.configured_without_proof, v.mismatches, v.by_control.asr.enforced], [2, 1, 1]); assert.match(v.claim_ar, /لا يُحتسب حماية أبدًا/);
});
