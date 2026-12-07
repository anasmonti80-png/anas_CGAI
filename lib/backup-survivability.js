// CG-224 Backup survivability assessment. A backup job that ran is not a copy that can be restored. Per protected system
// an offline import lists the job's last run, the latest restore point (time, size, catalog verified), every copy
// (location, connectivity: online, offline, air-gapped or logically isolated, deletion protection, retention,
// encryption and whether the key lives outside the production identity domain), the repository access lifecycle
// (principals, domain-joined or separate identity provider, MFA, credential age, last access review) and the last
// restore test. Survivable means a ransomware actor holding production domain admin still could neither delete nor
// encrypt at least one restorable copy: isolated or offline, deletion-protected, encrypted with a separate key,
// reachable only through separately governed access, and proven by a recent passed restore.
import { fail, object, choice, text, timestamp } from './common.js';

const DAY = 86_400_000;
export const POLICY = Object.freeze({ restore_test_days: 90, access_review_days: 90, credential_age_days: 180, min_retention_days: 14 });
const ISOLATED = ['offline', 'air-gapped', 'logically-isolated'], LOCKED = ['object-lock-compliance', 'air-gapped-media'];

export function normalizeSurvivability(d, now = Date.now()) {
  object(d, ['assessment_ref', 'systems'], 'details');
  fail(Array.isArray(d.systems) && d.systems.length >= 1 && d.systems.length <= 5000, 400, 'invalid_survivability_systems');
  const ts = (v, n) => v ? timestamp(v, n, now) : null;
  return { assessment_ref: text(d.assessment_ref, 'survivability_ref', 200), systems: d.systems.map((x, i) => {
    object(x, ['system_ref', 'criticality', 'job', 'restore_point', 'copies', 'repository_access', 'restore_test'], `survivability_system_${i}`);
    const j = object(x.job, ['last_run_at', 'last_result'], 'survivability_job');
    const rp = x.restore_point ? object(x.restore_point, ['created_at', 'size_bytes', 'catalog_verified'], 'survivability_restore_point') : null;
    fail(Array.isArray(x.copies) && x.copies.length <= 20, 400, 'invalid_survivability_copies');
    const ra = object(x.repository_access, ['principals', 'domain_joined', 'separate_identity_provider', 'mfa', 'credential_age_days', 'last_review_at'], 'survivability_access');
    const rt = x.restore_test ? object(x.restore_test, ['tested_at', 'result', 'evidence_ref'], 'survivability_restore_test') : null;
    return { system_ref: text(x.system_ref, 'survivability_system_ref', 200), criticality: choice(x.criticality, ['critical', 'high', 'standard'], 'survivability_criticality'),
      job: { last_run_at: ts(j.last_run_at, 'survivability_job_run'), last_result: choice(j.last_result, ['success', 'warning', 'failed', 'unknown'], 'survivability_job_result') },
      restore_point: rp ? { created_at: ts(rp.created_at, 'survivability_rp_at'), size_bytes: Number.isInteger(rp.size_bytes) && rp.size_bytes >= 0 ? rp.size_bytes : null, catalog_verified: rp.catalog_verified === true } : null,
      copies: x.copies.map((c, k) => { object(c, ['copy_ref', 'location', 'connectivity', 'deletion_protection', 'retention_days', 'encrypted', 'key_outside_production_domain'], `survivability_copy_${k}`);
        return { copy_ref: text(c.copy_ref, 'survivability_copy_ref', 200), location: choice(c.location, ['same-site', 'offsite', 'cloud', 'unknown'], 'survivability_location'),
          connectivity: choice(c.connectivity, ['online', ...ISOLATED, 'unknown'], 'survivability_connectivity'),
          deletion_protection: choice(c.deletion_protection, ['object-lock-compliance', 'object-lock-governance', 'soft-delete', 'air-gapped-media', 'none', 'unknown'], 'survivability_deletion_protection'),
          retention_days: Number.isInteger(c.retention_days) && c.retention_days >= 0 ? c.retention_days : null, encrypted: choice(c.encrypted, ['yes', 'no', 'unknown'], 'survivability_encrypted'), key_outside_production_domain: c.key_outside_production_domain === true }; }),
      repository_access: { principals: Number.isInteger(ra.principals) ? ra.principals : null, domain_joined: choice(ra.domain_joined, ['yes', 'no', 'unknown'], 'survivability_domain_joined'),
        separate_identity_provider: ra.separate_identity_provider === true, mfa: choice(ra.mfa, ['enforced', 'not-enforced', 'unknown'], 'survivability_mfa'),
        credential_age_days: Number.isInteger(ra.credential_age_days) ? ra.credential_age_days : null, last_review_at: ts(ra.last_review_at, 'survivability_review_at') },
      restore_test: rt ? { tested_at: ts(rt.tested_at, 'survivability_test_at'), result: choice(rt.result, ['passed', 'failed'], 'survivability_test_result'), evidence_ref: text(rt.evidence_ref, 'survivability_test_evidence', 300) } : null };
  }) };
}

export function assessSurvivability(s, now = Date.now()) {
  const age = t => t ? (now - Date.parse(t)) / DAY : Infinity, findings = [];
  const tested = s.restore_test?.result === 'passed' && age(s.restore_test.tested_at) <= POLICY.restore_test_days;
  const restorable = !!s.restore_point?.catalog_verified && tested;
  if (!s.restore_point) findings.push('no-restore-point'); else if (!s.restore_point.catalog_verified) findings.push('restore-point-not-verified');
  if (!s.restore_test) findings.push('never-restore-tested'); else if (s.restore_test.result === 'failed') findings.push('last-restore-test-failed'); else if (!tested) findings.push('restore-test-older-than-90-days');
  const copies = s.copies.map(c => {
    const gaps = [];
    if (!ISOLATED.includes(c.connectivity)) gaps.push(c.connectivity === 'unknown' ? 'connectivity-unknown' : 'online-copy');
    if (!LOCKED.includes(c.deletion_protection)) gaps.push(c.deletion_protection === 'object-lock-governance' ? 'governance-lock-can-be-bypassed' : c.deletion_protection === 'soft-delete' ? 'soft-delete-only' : 'no-deletion-protection');
    if (c.encrypted !== 'yes') gaps.push(c.encrypted === 'no' ? 'not-encrypted' : 'encryption-unknown');
    if (!c.key_outside_production_domain) gaps.push('key-in-production-domain');
    if (c.retention_days === null || c.retention_days < POLICY.min_retention_days) gaps.push('retention-too-short');
    return { ...c, gaps, survivable_copy: gaps.length === 0 };
  });
  if (!copies.some(c => c.survivable_copy)) findings.push('no-isolated-protected-copy');
  const a = s.repository_access, access = [];
  if (a.domain_joined !== 'no' && !a.separate_identity_provider) access.push('repository-in-production-identity-domain');
  if (a.mfa !== 'enforced') access.push('repository-mfa-not-enforced');
  if (a.credential_age_days === null || a.credential_age_days > POLICY.credential_age_days) access.push('repository-credential-stale');
  if (age(a.last_review_at) > POLICY.access_review_days) access.push('repository-access-not-reviewed');
  findings.push(...access);
  const job_ran = s.job.last_result === 'success' || s.job.last_result === 'warning';
  const verdict = !restorable ? (job_ran ? 'job-only-not-proven-restorable' : 'no-restorable-backup') : !copies.some(c => c.survivable_copy) || access.length ? 'restorable-not-survivable' : 'survivable';
  return { ...s, copies, findings, restorable, verdict, severity: verdict === 'survivable' ? 'info' : verdict === 'restorable-not-survivable' ? (s.criticality === 'standard' ? 'medium' : 'high') : s.criticality === 'standard' ? 'high' : 'critical', execution_allowed: false };
}
