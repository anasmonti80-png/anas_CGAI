import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeIntegrityProofs, assessIntegrityPoint } from '../lib/integrity-proof.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/integrity/points.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizeIntegrityProofs(d, NOW).points.map(p => assessIntegrityPoint(p, NOW));

test('CG-228 a restore point is proven only with a matching recomputed digest, a verified signature, usable keys and clean capture', () => {
  const [erp, crm, files, hr] = run(F());
  assert.deepEqual([erp.verdict, erp.digest_state, erp.signature_state, erp.lock_state, erp.lock_proves], ['restoration-proven', 'matches', 'verified', 'immutable', 'no-change-after-capture']);
  assert.deepEqual([crm.verdict, crm.digest_state], ['tampered-or-corrupt', 'mismatch']);
  assert.deepEqual([files.verdict, files.lock_state, files.lock_proves], ['restorable-integrity-at-capture-unknown', 'bypassable', 'nothing']);
  assert.deepEqual([hr.verdict, hr.keys_unavailable], ['key-unavailable', ['fixture-kms-2:scheduled-deletion']]);
  const back = F(); back.points[3].key_events.push({ at: '2026-11-29T00:00:00Z', action: 'deletion-cancelled', key_ref: 'fixture-kms-2' }); assert.equal(run(back)[3].verdict, 'restoration-proven');
  const sig = F(); sig.points[0].manifest.signature.verified = false; assert.equal(run(sig)[0].verdict, 'tampered-or-corrupt');
  const none = F(); none.points[0].restore_verification = null; assert.deepEqual([run(none)[0].verdict, run(none)[0].digest_state], ['unproven', 'not-verified']);
  const anom = F(); anom.points[0].capture_validation = { state: 'anomalies-found', at: '2026-11-19T23:00:00Z' }; assert.equal(run(anom)[0].verdict, 'captured-with-anomalies');
});

test('CG-228 a lock never stands in for correctness at capture, and malformed evidence is refused', () => {
  const [erp] = run(F()); assert.match(erp.lock_limitation, /not correctness at capture/);
  const locked = F(); locked.points[0].capture_validation = { state: 'not-validated', at: null }; assert.equal(run(locked)[0].verdict, 'restorable-integrity-at-capture-unknown');
  const expired = assessIntegrityPoint(normalizeIntegrityProofs(F(), NOW).points[0], Date.parse('2027-07-01T00:00:00Z')); assert.equal(expired.lock_state, 'retention-expired');
  const hex = F(); hex.points[0].manifest.digest = 'ABC'; assert.throws(() => normalizeIntegrityProofs(hex, NOW), /invalid_integrity_digest/);
  const len = F(); len.points[2].restore_verification.recomputed_digest = F().points[0].manifest.digest; assert.throws(() => normalizeIntegrityProofs(len, NOW), /invalid_integrity_digest/);
  const uns = F(); uns.points[0].manifest.signature = { algorithm: 'none', verified: true, signer_ref: null }; assert.throws(() => normalizeIntegrityProofs(uns, NOW), /invalid_integrity_signature/);
});

test('CG-228 the domain lists restore points worst first with the lock limitation', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Backup', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'ip-1', kind: 'resilience.integrity_proof', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'integrity:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.integrityProofs(); assert.deepEqual([v.counts.points, v.counts.proven, v.counts.tampered, v.counts.key_unavailable, v.counts.capture_unknown], [4, 1, 1, 1, 1]);
  assert.equal(v.items[0].verdict, 'tampered-or-corrupt'); assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /لا يثبت أن البيانات كانت صحيحة/);
});
