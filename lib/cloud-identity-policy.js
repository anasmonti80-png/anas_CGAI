// CG-213 Cloud identity policy in one shape. Projects the evidence CyberGuard already holds into one row format:
// Entra risk-based Conditional Access (CG-193), OAuth tokens and service principals (CG-194), cloud IAM grants for AWS,
// Azure and Google Cloud (CG-049) and workload identities with secrets (CG-195). Every row names its family, provider,
// subject, scope, the source's own finding, the reasons a review is needed and its evidence. Executive actions are kept
// apart: each family has its own proposal kinds, a proposal is bound to that row's resource only, and nothing executes:
// a proposal goes to the separate approval gateway (second administrator, change window, provider-native change).
import { fail } from './common.js';

export const FAMILIES = {
  'entra-risk-conditional-access': { actions: ['propose-report-only-policy', 'propose-risk-policy-scope-change'] },
  'oauth-tokens-and-service-principals': { actions: ['propose-consent-revocation', 'propose-token-lifetime-change'] },
  'cloud-iam': { actions: ['propose-session-or-policy-reduction', 'propose-pim-eligible-assignment', 'propose-conditional-time-bound-binding'] },
  'workload-identities': { actions: ['propose-managed-identity-or-federation', 'propose-credential-rotation'] }
};
const IAM_ACTION = { aws: 'propose-session-or-policy-reduction', azure: 'propose-pim-eligible-assignment', gcp: 'propose-conditional-time-bound-binding' };
const GATE = ['second-administrator-approval', 'policy-gateway', 'provider-native-change-window'];

function row(family, fields, action) {
  return { family, ...fields, review_required: fields.reasons.length > 0, default_action: action };
}

export function unifyCloudIdentity({ conditionalAccess = [], oauth = [], grants = [], workloads = [] } = {}) {
  const rows = [];
  for (const c of conditionalAccess) {
    const reasons = [];
    if (c.visibility !== 'source-reported') reasons.push('stale-or-revoked');
    if (c.license_ready_reported !== true) reasons.push('license-unverified');
    if (c.emergency_readiness === 'unverified') reasons.push('emergency-access-unverified');
    if (c.hidden_or_unknown > 0) reasons.push('risk-hidden-or-unknown');
    if (c.high_during_signin > 0 || c.high_aggregated > 0) reasons.push('high-risk-reported');
    rows.push(row('entra-risk-conditional-access', { provider: 'azure', subject_ref: c.tenant_sha256, scope_ref: c.tenant_sha256,
      finding: c.recommendation, reasons, evidence_ref: c.event_id, observed_at: c.observed_at }, 'propose-report-only-policy'));
  }
  for (const o of oauth) {
    const reasons = [];
    if (o.visibility !== 'source-reported') reasons.push('stale-or-revoked');
    if (o.replay_reported > 0) reasons.push('token-replay-reported');
    if (o.duplicate_observed > 0) reasons.push('duplicate-use-observed');
    rows.push(row('oauth-tokens-and-service-principals', { provider: 'identity-provider', subject_ref: o.scope_sha256, scope_ref: o.scope_sha256,
      finding: reasons.length ? 'review' : 'source-reported', reasons, evidence_ref: o.event_id, observed_at: o.observed_at }, 'propose-consent-revocation'));
  }
  for (const g of grants) {
    if (g.status === 'expired') continue;
    rows.push(row('cloud-iam', { provider: g.provider, subject_ref: g.principal_ref, scope_ref: g.scope_ref, finding: g.status,
      reasons: g.status === 'compliant' ? [] : [...g.reasons], evidence_ref: g.event_id, observed_at: g.observed_at }, IAM_ACTION[g.provider] || null));
  }
  for (const w of workloads) for (const i of w.identities || []) {
    const reasons = [];
    if (w.visibility !== 'source-reported') reasons.push('stale-or-revoked');
    if (i.role_review_required) reasons.push('broad-or-unknown-roles');
    if (i.reported_active_static_credentials === null) reasons.push('credential-inventory-incomplete');
    else if (i.reported_active_static_credentials > 0) reasons.push('active-static-credentials');
    rows.push(row('workload-identities', { provider: i.provider, subject_ref: i.identity_sha256, scope_ref: w.scope_sha256,
      finding: i.recommendation || (reasons.length ? 'review' : 'source-reported'), reasons, evidence_ref: w.event_id, observed_at: w.observed_at },
      reasons.includes('active-static-credentials') ? 'propose-managed-identity-or-federation' : 'propose-credential-rotation'));
  }
  const by = (key) => rows.reduce((m, r) => ((m[r[key]] = (m[r[key]] || 0) + 1), m), {});
  return { items: rows, counts: { total: rows.length, review_required: rows.filter(r => r.review_required).length, by_family: by('family'), by_provider: by('provider') },
    gate: GATE, execution_allowed: false, provider_enforcement_verified: false };
}

// A proposal is bound to exactly one row: its family must offer the kind, and its scope is that row's resource only.
export function proposeIdentityAction(item, kind) {
  const family = FAMILIES[item?.family];
  fail(family, 400, 'unknown_identity_family');
  fail(family.actions.includes(kind), 409, 'identity_action_not_allowed_for_family');
  fail(typeof item.scope_ref === 'string' && item.scope_ref.length > 0, 400, 'identity_action_scope_required');
  return { kind, family: item.family, provider: item.provider, subject_ref: item.subject_ref, scope_ref: item.scope_ref,
    evidence_ref: item.evidence_ref, requires: GATE, state: 'proposal-only', execution_allowed: false };
}
