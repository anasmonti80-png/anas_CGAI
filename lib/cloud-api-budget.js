// CG-216 Cloud API and credential budgeting. Before cloud monitoring runs, an offline plan states the exact accounts
// (or subscriptions / projects) and Regions, every read API with its calls per poll and poll interval, the provider
// quota for that API as the owner read it from their quota console (never assumed by CyberGuard), the expected event
// volume and retention, the credential used, and optionally a monthly cost plan with prices from the owner's contract.
// The assessment computes the query rate per quota scope, quota utilisation and headroom, monthly API calls, stored
// GB and, when prices are given, the monthly cost against the approved budget. Collection across more than one account
// or Region is refused without an authorization reference and an approved cost plan; wildcard scopes are rejected;
// any API over its quota, a static or write-capable credential, or a cost over budget refuses the plan. A collector
// may ask whether one call (account, Region, API) is inside an allowed plan; CyberGuard itself never calls the APIs.
import { fail, object, choice, text } from './common.js';

const ACCOUNT = { aws: /^\d{12}$/, azure: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, gcp: /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/ };
const REGION = /^[a-z]{2,}(?:-[a-z0-9]+){1,3}$|^global$/;
export const QUOTA_SCOPES = ['account-region', 'account', 'project', 'principal'];
export const CREDENTIALS = ['temporary-role', 'workload-federation', 'managed-identity', 'static-key'];
export const QUOTA_REFERENCES = {
  aws: { title: 'Service Quotas and per-API throttling limits', url: 'https://docs.aws.amazon.com/servicequotas/latest/userguide/intro.html' },
  azure: { title: 'Azure Resource Manager and Resource Graph throttling', url: 'https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling' },
  gcp: { title: 'Cloud quotas per API and project', url: 'https://cloud.google.com/docs/quotas/overview' }
};
const num = (v, name, min, max, optional = false) => { if (optional && (v === undefined || v === null)) return null; fail(typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max, 400, `invalid_api_budget_${name}`); return v; };
const r3 = n => n === null ? null : Math.round(n * 1000) / 1000;

export function normalizeApiBudgetPlan(d) {
  object(d, ['plan_ref', 'provider', 'scope', 'apis', 'events', 'credential', 'cost_plan'], 'details');
  const provider = choice(d.provider, ['aws', 'azure', 'gcp'], 'cloud_provider');
  const sc = object(d.scope, ['accounts', 'regions', 'authorization_ref'], 'api_budget_scope');
  fail(Array.isArray(sc.accounts) && sc.accounts.length >= 1 && sc.accounts.length <= 500, 400, 'invalid_api_budget_accounts');
  fail(Array.isArray(sc.regions) && sc.regions.length >= 1 && sc.regions.length <= 40, 400, 'invalid_api_budget_regions');
  fail(![...sc.accounts, ...sc.regions].some(x => x === '*' || x === 'all' || /\*/.test(String(x))), 400, 'api_budget_wildcard_scope_refused');
  fail(sc.accounts.every(a => typeof a === 'string' && ACCOUNT[provider].test(a)) && new Set(sc.accounts).size === sc.accounts.length, 400, 'invalid_api_budget_account');
  fail(sc.regions.every(r => typeof r === 'string' && REGION.test(r)) && new Set(sc.regions).size === sc.regions.length, 400, 'invalid_api_budget_region');
  fail(Array.isArray(d.apis) && d.apis.length >= 1 && d.apis.length <= 50, 400, 'invalid_api_budget_apis');
  const seen = new Set();
  const apis = d.apis.map((a, i) => {
    object(a, ['api', 'calls_per_poll', 'poll_seconds', 'quota', 'price_per_1000_calls'], `api_budget_api_${i}`);
    const api = text(a.api, 'api_budget_api_name', 120); fail(!seen.has(api), 400, 'duplicate_api_budget_api'); seen.add(api);
    const q = object(a.quota, ['limit', 'per_seconds', 'scope', 'source_ref'], 'api_budget_quota');
    return { api, calls_per_poll: num(a.calls_per_poll, 'calls_per_poll', 1, 100000), poll_seconds: num(a.poll_seconds, 'poll_seconds', 60, 86400),
      quota: { limit: num(q.limit, 'quota_limit', 0.001, 1e9), per_seconds: num(q.per_seconds, 'quota_period', 1, 86400), scope: choice(q.scope, QUOTA_SCOPES, 'api_budget_quota_scope'), source_ref: text(q.source_ref, 'api_budget_quota_source', 300) },
      price_per_1000_calls: num(a.price_per_1000_calls, 'price_calls', 0, 1e6, true) };
  });
  const ev = object(d.events, ['per_day', 'avg_bytes', 'retention_days', 'price_per_gb_month'], 'api_budget_events');
  const cr = object(d.credential, ['kind', 'read_only', 'max_session_seconds', 'evidence_ref'], 'api_budget_credential');
  let cost_plan = null;
  if (d.cost_plan !== null && d.cost_plan !== undefined) {
    const c = object(d.cost_plan, ['monthly_budget', 'currency', 'approved_by_ref'], 'api_budget_cost_plan');
    cost_plan = { monthly_budget: num(c.monthly_budget, 'monthly_budget', 0, 1e9), currency: choice(c.currency, ['USD', 'EUR', 'SAR', 'GBP'], 'api_budget_currency'), approved_by_ref: text(c.approved_by_ref, 'api_budget_approver', 200) };
  }
  return { plan_ref: text(d.plan_ref, 'api_budget_plan_ref', 200), provider,
    scope: { accounts: sc.accounts, regions: sc.regions, authorization_ref: text(sc.authorization_ref, 'api_budget_authorization', 200, true) },
    apis, events: { per_day: num(ev.per_day, 'events_per_day', 0, 1e12), avg_bytes: num(ev.avg_bytes, 'avg_bytes', 50, 100000), retention_days: num(ev.retention_days, 'retention_days', 1, 3650), price_per_gb_month: num(ev.price_per_gb_month, 'price_storage', 0, 1e6, true) },
    credential: { kind: choice(cr.kind, CREDENTIALS, 'api_budget_credential_kind'), read_only: cr.read_only === true, max_session_seconds: num(cr.max_session_seconds, 'session', 900, 43200, true), evidence_ref: text(cr.evidence_ref, 'api_budget_credential_evidence', 300) },
    cost_plan };
}

export function assessApiBudgetPlan(p) {
  const accounts = p.scope.accounts.length, regions = p.scope.regions.length, targets = accounts * regions;
  const apis = p.apis.map(a => {
    // Calls that share one quota bucket: every Region of an account for an account quota, everything for a principal quota.
    const sharing = a.quota.scope === 'account-region' || a.quota.scope === 'project' ? 1 : a.quota.scope === 'account' ? regions : targets;
    const rate = a.calls_per_poll / a.poll_seconds, quota_rate = a.quota.limit / a.quota.per_seconds, used = rate * sharing;
    const utilisation = used / quota_rate, monthly_calls = Math.round(rate * 30 * 86400 * targets);
    return { ...a, calls_per_second_per_target: r3(rate), calls_per_second_per_quota_scope: r3(used), quota_calls_per_second: r3(quota_rate), utilisation: r3(utilisation),
      headroom: r3(1 - utilisation), quota_state: utilisation >= 1 ? 'exceeds-quota' : utilisation >= 0.8 ? 'near-quota' : 'within-quota', monthly_calls,
      monthly_cost: a.price_per_1000_calls === null ? null : r3(monthly_calls / 1000 * a.price_per_1000_calls) };
  });
  const stored_gb = p.events.per_day * p.events.avg_bytes * Math.min(p.events.retention_days, 3650) / 1024 ** 3 * targets;
  const storage_cost = p.events.price_per_gb_month === null ? null : r3(stored_gb * p.events.price_per_gb_month);
  const costs = [...apis.map(a => a.monthly_cost), storage_cost], cost_complete = costs.every(c => c !== null);
  const monthly_cost = cost_complete ? r3(costs.reduce((s, c) => s + c, 0)) : null;
  const broad = targets > 1, blocked = [];
  if (broad && !p.scope.authorization_ref) blocked.push('broad-scope-without-authorization');
  if (broad && !p.cost_plan) blocked.push('broad-scope-without-cost-plan');
  if (broad && p.cost_plan && !cost_complete) blocked.push('cost-not-computable');
  if (p.cost_plan && monthly_cost !== null && monthly_cost > p.cost_plan.monthly_budget) blocked.push('over-budget');
  if (apis.some(a => a.quota_state === 'exceeds-quota')) blocked.push('quota-exceeded');
  if (p.credential.kind === 'static-key') blocked.push('static-credential');
  if (!p.credential.read_only) blocked.push('credential-not-read-only');
  return { plan_ref: p.plan_ref, provider: p.provider, scope: p.scope, targets, broad, apis, credential: p.credential, cost_plan: p.cost_plan,
    storage: { events_per_month: Math.round(p.events.per_day * 30 * targets), stored_gb: r3(stored_gb), retention_days: p.events.retention_days, monthly_cost: storage_cost },
    monthly_cost, cost_complete, budget_used: p.cost_plan && monthly_cost !== null && p.cost_plan.monthly_budget > 0 ? r3(monthly_cost / p.cost_plan.monthly_budget) : null,
    collection_allowed: blocked.length === 0, blocked_reasons: blocked, quota_reference: QUOTA_REFERENCES[p.provider], execution_allowed: false };
}

// A collector asks before one call. Allowed only inside an allowed plan, for a listed account, Region and API.
export function checkApiCall(assessment, request) {
  if (!assessment) return { allowed: false, reason: 'no-plan' };
  if (!assessment.collection_allowed) return { allowed: false, reason: 'plan-blocked', blocked_reasons: assessment.blocked_reasons };
  if (!assessment.scope.accounts.includes(request.account)) return { allowed: false, reason: 'account-outside-plan' };
  if (!assessment.scope.regions.includes(request.region)) return { allowed: false, reason: 'region-outside-plan' };
  const api = assessment.apis.find(a => a.api === request.api); if (!api) return { allowed: false, reason: 'api-outside-plan' };
  return { allowed: true, reason: 'inside-plan', min_interval_seconds: Math.ceil(api.poll_seconds / api.calls_per_poll * 1000) / 1000 };
}
