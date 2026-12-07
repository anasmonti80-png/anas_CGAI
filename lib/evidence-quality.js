// CG-238 Research evidence quality and staleness. Every rule, source and connector carries an evidence profile: official
// link, version, review date, publication status (final or draft), the permissions it needs, its cost, its licence, the
// platforms where it is supported or not, and its test results. CyberGuard grades each profile, lists what is missing or
// stale, and labels research that is not confirmed. Unconfirmed research, a non-final publication, missing evidence,
// a stale review or a failing test keep the subject out of any execution decision: at best a complete, current and
// tested profile becomes eligible for review by the approval gateway. CyberGuard executes nothing.
import { fail, object, choice, text, timestamp } from './common.js';
import { VERIFICATION } from './research-register.js';

export const EVIDENCE_POLICY = { max_review_age_days: 180, max_test_age_days: 90 };
const DAY = 86400000;
const url = (v, n) => (v === null ? null : (fail(typeof v === 'string' && /^https:\/\/[^\s]+$/.test(v) && v.length <= 500, 400, `invalid_${n}`), v));
const list = (v, n, max) => (fail(v === null || (Array.isArray(v) && v.length <= max), 400, `invalid_${n}`), v);

export function normalizeEvidenceProfile(p, now = Date.now()) {
  object(p, ['subject_type', 'subject_ref', 'official_url', 'version', 'reviewed_at', 'publication_status', 'permissions', 'cost', 'license', 'support', 'tests', 'research_verification', 'requested_use'], 'evidence_profile');
  const cost = p.cost === null ? null : (object(p.cost, ['model', 'pricing_url'], 'evidence_cost'), { model: choice(p.cost.model, ['free', 'included', 'paid', 'unknown'], 'evidence_cost_model'), pricing_url: url(p.cost.pricing_url, 'evidence_pricing_url') });
  if (cost) fail(cost.model !== 'paid' || cost.pricing_url, 400, 'paid_cost_needs_pricing_url');
  const support = list(p.support, 'evidence_support', 50)?.map(s => { object(s, ['platform', 'state'], 'evidence_support_case'); return { platform: text(s.platform, 'evidence_platform', 60), state: choice(s.state, ['supported', 'unsupported', 'untested'], 'evidence_support_state') }; }) ?? null;
  if (support) fail(new Set(support.map(s => s.platform)).size === support.length, 400, 'duplicate_evidence_platform');
  const tests = list(p.tests, 'evidence_tests', 200)?.map(t => { object(t, ['test_ref', 'result', 'at'], 'evidence_test'); return { test_ref: text(t.test_ref, 'evidence_test_ref', 200), result: choice(t.result, ['pass', 'fail'], 'evidence_test_result'), at: timestamp(t.at, 'evidence_test_at', now) }; }) ?? null;
  return { subject_type: choice(p.subject_type, ['rule', 'source', 'connector'], 'evidence_subject_type'), subject_ref: text(p.subject_ref, 'evidence_subject_ref', 200),
    official_url: url(p.official_url, 'evidence_official_url'), version: p.version === null ? null : text(p.version, 'evidence_version', 64),
    reviewed_at: p.reviewed_at === null ? null : timestamp(p.reviewed_at, 'evidence_reviewed_at', now),
    publication_status: choice(p.publication_status, ['final', 'draft', 'superseded', 'withdrawn', 'unknown'], 'evidence_publication_status'),
    permissions: list(p.permissions, 'evidence_permissions', 100)?.map(x => text(x, 'evidence_permission', 200)) ?? null,
    cost, license: p.license === null ? null : text(p.license, 'evidence_license', 120), support, tests,
    research_verification: choice(p.research_verification, VERIFICATION, 'evidence_research_verification'),
    requested_use: choice(p.requested_use, ['reference-only', 'detection', 'execution-decision'], 'evidence_requested_use') };
}

export function normalizeEvidenceProfiles(d, now = Date.now()) {
  object(d, ['profiles'], 'details');
  fail(Array.isArray(d.profiles) && d.profiles.length >= 1 && d.profiles.length <= 500, 400, 'invalid_evidence_profiles');
  const profiles = d.profiles.map(p => normalizeEvidenceProfile(p, now));
  fail(new Set(profiles.map(p => `${p.subject_type}:${p.subject_ref}`)).size === profiles.length, 400, 'duplicate_evidence_subject');
  return { profiles };
}

export function assessEvidenceProfile(p, now = Date.now()) {
  const missing = [];
  if (!p.official_url) missing.push('official-url');
  if (!p.version) missing.push('version');
  if (!p.reviewed_at) missing.push('review-date');
  if (p.publication_status === 'unknown') missing.push('publication-status');
  if (p.permissions === null) missing.push('permissions');
  if (!p.cost || p.cost.model === 'unknown') missing.push('cost');
  if (!p.license) missing.push('license');
  if (!p.support?.length) missing.push('support-cases');
  if (!p.tests?.length) missing.push('test-results');
  const review_age_days = p.reviewed_at ? Math.floor((now - Date.parse(p.reviewed_at)) / DAY) : null;
  const latest = p.tests?.length ? [...p.tests].sort((a, b) => b.at.localeCompare(a.at))[0] : null;
  const test_age_days = latest ? Math.floor((now - Date.parse(latest.at)) / DAY) : null;
  const stale = [...(review_age_days !== null && review_age_days > EVIDENCE_POLICY.max_review_age_days ? ['review-stale'] : []), ...(test_age_days !== null && test_age_days > EVIDENCE_POLICY.max_test_age_days ? ['test-stale'] : [])];
  const unconfirmed = !['verified-in-code', 'verified-source'].includes(p.research_verification);
  const blockers = [...(unconfirmed ? ['research-not-confirmed'] : []), ...(p.publication_status !== 'final' && p.publication_status !== 'unknown' ? ['publication-not-final'] : []),
    ...(latest?.result === 'fail' ? ['latest-test-failed'] : []), ...missing.map(m => `missing-${m}`), ...stale];
  const quality = latest?.result === 'fail' ? 'failing' : missing.length ? 'incomplete' : stale.length ? 'stale' : 'complete-current';
  const decision_status = p.requested_use !== 'execution-decision' ? (blockers.length ? 'use-with-caveats' : 'use-as-recorded') : blockers.length ? 'not-promoted' : 'eligible-for-approval-review';
  return { ...p, missing, stale, review_age_days, latest_test: latest, test_age_days, unconfirmed_research: unconfirmed, label: unconfirmed ? 'unconfirmed-research' : null,
    unsupported_platforms: (p.support || []).filter(s => s.state === 'unsupported').map(s => s.platform), untested_platforms: (p.support || []).filter(s => s.state === 'untested').map(s => s.platform),
    blockers, quality, decision_status, execution_allowed: false };
}
