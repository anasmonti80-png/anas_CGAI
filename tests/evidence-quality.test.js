import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeEvidenceProfiles, assessEvidenceProfile } from '../lib/evidence-quality.js';
import { validateRegister, registerView } from '../lib/research-register.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/evidence-quality/profiles.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const ROOT = fileURLToPath(new URL('../', import.meta.url));
const run = d => normalizeEvidenceProfiles(d, NOW).profiles.map(p => assessEvidenceProfile(p, NOW));

test('CG-238 each profile lists missing and stale evidence and only a complete, confirmed, tested final profile is eligible for review', () => {
  const [conn, draft, feed, failing] = run(F());
  assert.deepEqual([conn.quality, conn.blockers, conn.decision_status, conn.untested_platforms, conn.label, conn.execution_allowed], ['complete-current', [], 'eligible-for-approval-review', ['linux'], null, false]);
  assert.deepEqual([draft.blockers, draft.decision_status, draft.label], [['research-not-confirmed', 'publication-not-final'], 'not-promoted', 'unconfirmed-research']);
  assert.deepEqual(feed.missing, ['official-url', 'version', 'publication-status', 'permissions', 'license', 'support-cases', 'test-results']);
  assert.deepEqual([feed.stale, feed.review_age_days, feed.quality, feed.decision_status, feed.unconfirmed_research], [['review-stale'], 275, 'incomplete', 'use-with-caveats', true]);
  assert.deepEqual([failing.quality, failing.blockers, failing.latest_test.test_ref, failing.unsupported_platforms], ['failing', ['latest-test-failed'], 'fixture-rule-unit-3', ['macos']]);
  const old = F(); old.profiles[0].tests[0].at = '2026-08-01T00:00:00Z';
  assert.deepEqual([run(old)[0].stale, run(old)[0].decision_status], [['test-stale'], 'not-promoted']);
  const unk = F(); unk.profiles[0].research_verification = 'unverified';
  assert.deepEqual([run(unk)[0].decision_status, run(unk)[0].label], ['not-promoted', 'unconfirmed-research']);
  const paid = F(); paid.profiles[2].cost.pricing_url = null; assert.throws(() => normalizeEvidenceProfiles(paid, NOW), /paid_cost_needs_pricing_url/);
  const http = F(); http.profiles[0].official_url = 'http://insecure.example'; assert.throws(() => normalizeEvidenceProfiles(http, NOW), /invalid_evidence_official_url/);
  const dup = F(); dup.profiles[1].subject_ref = 'fixture-rule-failing'; assert.throws(() => normalizeEvidenceProfiles(dup, NOW), /duplicate_evidence_subject/);
});

test('CG-238 the register refuses to accept unverified research and requires the pending confirmation for partial verification', () => {
  const reg = JSON.parse(fs.readFileSync(new URL('../docs/research/register.json', import.meta.url), 'utf8'));
  assert.deepEqual(validateRegister(reg, ROOT), []);
  const bad = structuredClone(reg), r20 = bad.entries.find(e => e.id === 'R-020'), r10 = bad.entries.find(e => e.id === 'R-010');
  r20.decision = 'accepted'; r20.requirements = r20.requirements.length ? r20.requirements : ['CG-130']; delete r10.confirmation_pending;
  const errors = validateRegister(bad, ROOT);
  assert.ok(errors.includes('R-020: unverified research cannot be accepted'));
  assert.ok(errors.includes('R-010: accepted partially verified research must state confirmation_pending'));
  const v = registerView(ROOT, NOW); assert.ok(v.unconfirmed.length >= 4);
  assert.ok(v.unconfirmed.every(u => u.label === 'unconfirmed-research'));
  assert.match(v.unconfirmed.find(u => u.id === 'R-010').confirmation_pending, /Arabic text/);
});

test('CG-238 the domain grades evidence per subject without executing anything', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Evidence', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'eq-1', kind: 'research.evidence_profile', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'evidence:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.evidenceQuality();
  assert.deepEqual(v.counts, { profiles: 4, complete_current: 2, incomplete: 1, stale: 0, failing: 1, unconfirmed_research: 2, not_promoted: 1, eligible_for_approval_review: 1 });
  assert.deepEqual(v.items.map(i => i.subject_ref), ['fixture-rule-failing', 'fixture-feed-unknown', 'fixture-defender-reader', 'fixture-rule-draft-guidance']);
  assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /لا يُرقّى أبدًا إلى قرار تنفيذي/);
});
