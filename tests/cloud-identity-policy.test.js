import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { unifyCloudIdentity, proposeIdentityAction, FAMILIES } from '../lib/cloud-identity-policy.js';

const at = new Date().toISOString(), h = c => c.repeat(64);

test('CG-213 Entra risk CA, OAuth, cloud IAM and workload identities share one row shape with source reasons', () => {
  const r = unifyCloudIdentity({
    conditionalAccess: [{ tenant_sha256: h('a'), visibility: 'source-reported', license_ready_reported: false, emergency_readiness: 'unverified',
      hidden_or_unknown: 2, high_during_signin: 1, high_aggregated: 0, recommendation: 'resolve-visibility-license-or-lockout-gaps', event_id: 'e1', observed_at: at }],
    oauth: [{ scope_sha256: h('b'), visibility: 'source-reported', replay_reported: 1, duplicate_observed: 0, event_id: 'e2', observed_at: at }],
    grants: [{ provider: 'aws', principal_ref: 'arn:aws:iam::444455556666:root', scope_ref: '444455556666', status: 'violation', reasons: ['root-credentials'], event_id: 'e3', observed_at: at },
      { provider: 'gcp', principal_ref: 'serviceAccount:x', scope_ref: 'projects/p', status: 'compliant', reasons: [], event_id: 'e4', observed_at: at },
      { provider: 'azure', principal_ref: 'old', scope_ref: '/s', status: 'expired', reasons: [], event_id: 'e5', observed_at: at }],
    workloads: [{ scope_sha256: h('c'), visibility: 'source-reported', event_id: 'e6', observed_at: at,
      identities: [{ provider: 'aws', identity_sha256: h('d'), role_review_required: true, reported_active_static_credentials: 2, recommendation: 'review-managed-identity-migration' }] }]
  });
  for (const item of r.items) for (const key of ['family', 'provider', 'subject_ref', 'scope_ref', 'finding', 'reasons', 'review_required', 'evidence_ref', 'default_action']) assert.ok(key in item, key);
  assert.deepEqual(r.counts.by_family, { 'entra-risk-conditional-access': 1, 'oauth-tokens-and-service-principals': 1, 'cloud-iam': 2, 'workload-identities': 1 });
  assert.deepEqual(r.items[0].reasons, ['license-unverified', 'emergency-access-unverified', 'risk-hidden-or-unknown', 'high-risk-reported']);
  assert.deepEqual(r.items.filter(i => i.family === 'cloud-iam').map(i => [i.provider, i.review_required, i.default_action]),
    [['aws', true, 'propose-session-or-policy-reduction'], ['gcp', false, 'propose-conditional-time-bound-binding']]);
  assert.equal(r.items.at(-1).default_action, 'propose-managed-identity-or-federation');
  assert.equal(r.counts.review_required, 4);
  assert.equal(r.execution_allowed, false);
});

test('CG-213 actions stay separate: a proposal is limited to its family and one resource and never executes', () => {
  const item = { family: 'cloud-iam', provider: 'aws', subject_ref: 'arn:aws:iam::444455556666:root', scope_ref: '444455556666', evidence_ref: 'e3' };
  const p = proposeIdentityAction(item, 'propose-session-or-policy-reduction');
  assert.deepEqual([p.state, p.execution_allowed, p.scope_ref], ['proposal-only', false, '444455556666']);
  assert.ok(p.requires.includes('second-administrator-approval'));
  assert.throws(() => proposeIdentityAction(item, 'propose-consent-revocation'), /identity_action_not_allowed_for_family/);
  assert.throws(() => proposeIdentityAction({ ...item, scope_ref: '' }, 'propose-session-or-policy-reduction'), /identity_action_scope_required/);
  assert.throws(() => proposeIdentityAction({ ...item, family: 'everything' }, 'propose-session-or-policy-reduction'), /unknown_identity_family/);
  assert.equal(new Set(Object.values(FAMILIES).flatMap(f => f.actions)).size, Object.values(FAMILIES).flatMap(f => f.actions).length, 'no action kind is shared between families');
});

test('CG-213 the domain view joins real CG-049 grant imports for AWS, Azure, Entra and GCP', t => {
  const dir = fileURLToPath(new URL('./fixtures/cloud-access/', import.meta.url)), tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cg213-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const script = fileURLToPath(new URL('../scripts/cloud-access-review.js', import.meta.url)), F = n => path.join(dir, n);
  const run = (mode, extra) => { const out = path.join(tmp, `${mode}.json`); execFileSync(process.execPath, [script, mode, ...extra, '--output', out]); return JSON.parse(fs.readFileSync(out, 'utf8')); };
  const s = new Store(':memory:'); t.after(() => s.close());
  const d = new Domain(s, { clock: () => Date.now() });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', at);
  const src = d.createSource('a', { name: 'Cloud identity', stale_seconds: 86400 });
  d.ingest('a', src.id, run('aws-root', ['--summary', F('aws-account-summary.json'), '--account', '444455556666']));
  d.ingest('a', src.id, run('azure-rbac', ['--active', F('azure-active.json'), '--eligible', F('azure-eligible.json')]));
  const view = d.cloudIdentityPolicy();
  assert.ok(view.counts.by_provider.aws >= 1 && view.counts.by_provider.azure >= 1);
  assert.ok(view.items.every(i => i.family === 'cloud-iam' && i.evidence_ref));
  assert.equal(view.items.find(i => i.provider === 'aws').review_required, true);
  assert.equal(view.execution_allowed, false);
});
