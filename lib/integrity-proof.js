// CG-228 Data integrity and restoration proof. Each restore point keeps its manifest digest (SHA-256 or SHA-512) and
// signature verification result, the digest recomputed at a test restore, the object lock mode and retention, the log
// of encryption key events and whether the data was validated before capture. Object Lock or vault lock only proves
// the copy was not changed after it was written; it does not prove the data was correct when it was written, so a
// point captured without pre-backup validation is never shown as proven clean.
import { fail, object, choice, text, timestamp } from './common.js';

const HEX = { sha256: /^[0-9a-f]{64}$/, sha512: /^[0-9a-f]{128}$/ };
const KEY_ACTIONS = ['created', 'rotated', 'imported', 'disabled', 'enabled', 'scheduled-deletion', 'deletion-cancelled', 'deleted'];
export const LOCK_LIMITATION = 'Lock proves no change after capture, not correctness at capture.';

export function normalizeIntegrityPoint(d, now = Date.now()) {
  object(d, ['point_ref', 'system_ref', 'created_at', 'manifest', 'restore_verification', 'lock', 'key_events', 'capture_validation'], 'integrity_point');
  const m = object(d.manifest, ['algorithm', 'digest', 'signature'], 'integrity_manifest'), sg = object(m.signature, ['algorithm', 'verified', 'signer_ref'], 'integrity_signature');
  const algorithm = choice(m.algorithm, ['sha256', 'sha512'], 'integrity_algorithm'), hex = v => (fail(typeof v === 'string' && HEX[algorithm].test(v), 400, 'invalid_integrity_digest'), v);
  const sigAlg = choice(sg.algorithm, ['ed25519', 'rsa-pss', 'ecdsa-p256', 'none'], 'integrity_signature_algorithm');
  fail(sigAlg === 'none' ? sg.verified === null && sg.signer_ref === null : [true, false, null].includes(sg.verified), 400, 'invalid_integrity_signature');
  const rv = d.restore_verification === null ? null : object(d.restore_verification, ['at', 'recomputed_digest', 'evidence_ref'], 'integrity_restore_verification');
  const l = object(d.lock, ['mode', 'retain_until', 'legal_hold'], 'integrity_lock'), mode = choice(l.mode, ['compliance', 'governance', 'none'], 'integrity_lock_mode');
  const cv = object(d.capture_validation, ['state', 'at'], 'integrity_capture_validation');
  fail(Array.isArray(d.key_events) && d.key_events.length <= 200, 400, 'invalid_integrity_key_events');
  const created_at = timestamp(d.created_at, 'integrity_created_at', now);
  return { point_ref: text(d.point_ref, 'integrity_point_ref', 200), system_ref: text(d.system_ref, 'integrity_system_ref', 200), created_at,
    manifest: { algorithm, digest: hex(m.digest), signature: { algorithm: sigAlg, verified: sigAlg === 'none' ? null : sg.verified, signer_ref: sigAlg === 'none' ? null : text(sg.signer_ref, 'integrity_signer', 200) } },
    restore_verification: rv && { at: timestamp(rv.at, 'integrity_restore_at', now), recomputed_digest: hex(rv.recomputed_digest), evidence_ref: text(rv.evidence_ref, 'integrity_restore_evidence', 300) },
    lock: { mode, retain_until: mode === 'none' ? null : timestamp(l.retain_until, 'integrity_retain_until', Infinity), legal_hold: l.legal_hold === true },
    key_events: d.key_events.map(k => { object(k, ['at', 'action', 'key_ref'], 'integrity_key_event'); return { at: timestamp(k.at, 'integrity_key_at', now), action: choice(k.action, KEY_ACTIONS, 'integrity_key_action'), key_ref: text(k.key_ref, 'integrity_key_ref', 200) }; }).sort((a, b) => a.at.localeCompare(b.at)),
    capture_validation: { state: choice(cv.state, ['validated-clean', 'anomalies-found', 'not-validated'], 'integrity_capture_state'), at: cv.at === null ? null : timestamp(cv.at, 'integrity_capture_at', now) } };
}

export function normalizeIntegrityProofs(d, now = Date.now()) {
  object(d, ['points'], 'details');
  fail(Array.isArray(d.points) && d.points.length >= 1 && d.points.length <= 500, 400, 'invalid_integrity_points');
  const points = d.points.map(p => normalizeIntegrityPoint(p, now));
  fail(new Set(points.map(p => p.point_ref)).size === points.length, 400, 'duplicate_integrity_point');
  return { points };
}

export function assessIntegrityPoint(p, now = Date.now()) {
  const digest_state = !p.restore_verification ? 'not-verified' : p.restore_verification.recomputed_digest === p.manifest.digest ? 'matches' : 'mismatch';
  const signature_state = p.manifest.signature.algorithm === 'none' ? 'unsigned' : p.manifest.signature.verified === true ? 'verified' : p.manifest.signature.verified === false ? 'failed' : 'not-checked';
  const lock_state = p.lock.mode === 'none' ? 'unlocked' : Date.parse(p.lock.retain_until) <= now && !p.lock.legal_hold ? 'retention-expired' : p.lock.mode === 'compliance' ? 'immutable' : 'bypassable';
  const keyState = new Map(); for (const k of p.key_events) keyState.set(k.key_ref, k.action);
  const unavailable = [...keyState].filter(([, a]) => ['disabled', 'scheduled-deletion', 'deleted'].includes(a)).map(([r, a]) => `${r}:${a}`);
  const capture = p.capture_validation.state;
  const verdict = digest_state === 'mismatch' || signature_state === 'failed' ? 'tampered-or-corrupt'
    : unavailable.length ? 'key-unavailable'
    : capture === 'anomalies-found' ? 'captured-with-anomalies'
    : digest_state !== 'matches' || !['verified', 'unsigned'].includes(signature_state) ? 'unproven'
    : capture === 'not-validated' ? 'restorable-integrity-at-capture-unknown' : 'restoration-proven';
  return { ...p, digest_state, signature_state, lock_state, keys_unavailable: unavailable, verdict,
    lock_proves: lock_state === 'immutable' ? 'no-change-after-capture' : 'nothing', lock_limitation: LOCK_LIMITATION, execution_allowed: false };
}
