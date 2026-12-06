import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeRansomwareProfile, assessDevice, summarizeProfile, LAYERS, REFERENCE } from '../lib/ransomware-profile.js';

const P = () => JSON.parse(fs.readFileSync(new URL('./fixtures/ransomware/profile.json', import.meta.url), 'utf8'));

test('CG-223 each device layer maps to a CSF 2.0 Function and the profile documents exactly where a device lacks a layer', () => {
  const [ws, fs1, lnx] = normalizeRansomwareProfile(P()).devices.map(assessDevice);
  assert.deepEqual([ws.posture, ws.gap_statement, ws.severity], ['defense-in-depth', [], 'info']);
  assert.deepEqual(fs1.gap_statement, [{ layer: 'attack-surface-reduction', why: 'absent' }, { layer: 'response', why: 'no-evidence' }, { layer: 'recovery', why: 'no-evidence' }]);
  assert.deepEqual([fs1.recoverable, fs1.posture, fs1.severity], [false, 'not-recoverable', 'critical'], 'without a tested restore a device is not recoverable');
  assert.deepEqual(fs1.functions.find(f => f.function === 'RECOVER').state, 'gap');
  assert.deepEqual([lnx.posture, lnx.partial], ['gaps', ['attack-surface-reduction', 'response']]);
  assert.deepEqual([...new Set(LAYERS.map(l => l.fn))].sort(), ['DETECT', 'IDENTIFY', 'PROTECT', 'RECOVER', 'RESPOND']);
  assert.ok(LAYERS.every(l => l.csf.every(c => /^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$/.test(c))));
  const sum = summarizeProfile([ws, fs1, lnx]); assert.equal(REFERENCE.published, '2026-06-11');
  assert.deepEqual(sum.layers.find(l => l.id === 'recovery'), { ...sum.layers.find(l => l.id === 'recovery'), enforced: 2, unknown: 1 });
});

test('CG-223 a layer state other than unknown needs a source and evidence, and the domain reports the profile', t => {
  const bad = P(); bad.devices[0].layers.backup = { state: 'enforced', source: null, evidence_ref: null };
  assert.throws(() => normalizeRansomwareProfile(bad), /ransomware_layer_needs_source_and_evidence/);
  const dup = P(); dup.devices[1].device_ref = dup.devices[0].device_ref; assert.throws(() => normalizeRansomwareProfile(dup), /duplicate_ransomware_device/);
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'Endpoint profile', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'rp-1', kind: 'endpoint.ransomware_profile', observed_at: new Date().toISOString(), asset: { external_id: 'profile:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: P() }] });
  const v = d.ransomwareProfile(); assert.deepEqual([v.devices, v.defense_in_depth, v.not_recoverable, v.items[0].device_ref], [3, 1, 1, 'fixture-fs-01']);
  assert.match(v.claim_ar, /NIST IR 8374 Rev\. 1/);
});
