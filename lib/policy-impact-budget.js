// CG-237 False positive and service impact budget. For each protection policy rollout an offline import reports the
// versions (last known good, current, candidate) with their ring, and for the measurement window the alerts and how
// many were false positives, the service incidents attributed to the policy with start and restore times, and p95
// latency before and after. Against the policy's budget CyberGuard computes the false positive rate, the number of
// confirmed policy-caused incidents, the median time to restore and the latency increase. Any breach halts promotion;
// incident breaches or an incident still open propose a return to the last known good version. Nothing is executed:
// the rollback is a proposal for the approval gateway.
import { fail, object, choice, text, timestamp } from './common.js';

const num = (v, n, max) => (fail(Number.isFinite(v) && v >= 0 && v <= max, 400, `invalid_${n}`), v);
const int = (v, n) => (fail(Number.isInteger(v) && v >= 0 && v <= 10_000_000, 400, `invalid_${n}`), v);

export function normalizePolicyRollout(d, now = Date.now()) {
  object(d, ['policy_ref', 'control', 'versions', 'window', 'metrics', 'budget'], 'details');
  fail(Array.isArray(d.versions) && d.versions.length >= 1 && d.versions.length <= 20, 400, 'invalid_policy_versions');
  const versions = d.versions.map(v => { object(v, ['version', 'state', 'ring', 'deployed_at'], 'policy_version');
    return { version: text(v.version, 'policy_version', 64), state: choice(v.state, ['last-known-good', 'current', 'candidate', 'retired'], 'policy_version_state'), ring: choice(v.ring, ['lab', 'pilot', 'broad'], 'policy_ring'), deployed_at: timestamp(v.deployed_at, 'policy_deployed_at', now) }; });
  fail(versions.filter(v => v.state === 'current').length === 1, 400, 'policy_needs_one_current_version');
  fail(versions.filter(v => v.state === 'last-known-good').length <= 1, 400, 'policy_multiple_last_known_good');
  const w = object(d.window, ['start', 'end'], 'policy_window'), window = { start: timestamp(w.start, 'policy_window_start', now), end: timestamp(w.end, 'policy_window_end', now) };
  fail(window.start < window.end, 400, 'invalid_policy_window');
  const m = object(d.metrics, ['alerts_total', 'false_positives', 'service_incidents', 'p95_latency_ms_before', 'p95_latency_ms_after'], 'policy_metrics');
  const alerts_total = int(m.alerts_total, 'policy_alerts_total'), false_positives = int(m.false_positives, 'policy_false_positives');
  fail(false_positives <= alerts_total, 400, 'false_positives_exceed_alerts');
  fail(Array.isArray(m.service_incidents) && m.service_incidents.length <= 500, 400, 'invalid_policy_incidents');
  const service_incidents = m.service_incidents.map(i => { object(i, ['incident_ref', 'started_at', 'restored_at', 'attribution'], 'policy_incident');
    const x = { incident_ref: text(i.incident_ref, 'policy_incident_ref', 200), started_at: timestamp(i.started_at, 'policy_incident_start', now), restored_at: i.restored_at === null ? null : timestamp(i.restored_at, 'policy_incident_restored', now), attribution: choice(i.attribution, ['confirmed', 'suspected', 'ruled-out'], 'policy_incident_attribution') };
    fail(!x.restored_at || x.restored_at >= x.started_at, 400, 'invalid_policy_incident_times'); return x; });
  const b = object(d.budget, ['max_false_positive_rate', 'max_confirmed_incidents', 'max_latency_increase_pct'], 'policy_budget');
  return { policy_ref: text(d.policy_ref, 'policy_ref', 200), control: text(d.control, 'policy_control', 60), versions, window,
    metrics: { alerts_total, false_positives, service_incidents, p95_latency_ms_before: m.p95_latency_ms_before === null ? null : num(m.p95_latency_ms_before, 'policy_latency_before', 600000), p95_latency_ms_after: m.p95_latency_ms_after === null ? null : num(m.p95_latency_ms_after, 'policy_latency_after', 600000) },
    budget: { max_false_positive_rate: num(b.max_false_positive_rate, 'policy_budget_fp', 1), max_confirmed_incidents: int(b.max_confirmed_incidents, 'policy_budget_incidents'), max_latency_increase_pct: num(b.max_latency_increase_pct, 'policy_budget_latency', 1000) } };
}

const median = a => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y), h = s.length >> 1; return s.length % 2 ? s[h] : (s[h - 1] + s[h]) / 2; };

export function assessPolicyRollout(p) {
  const m = p.metrics, fp_rate = m.alerts_total ? Math.round(m.false_positives / m.alerts_total * 1000) / 1000 : null;
  const confirmed = m.service_incidents.filter(i => i.attribution === 'confirmed'), open = confirmed.filter(i => !i.restored_at);
  const restore = confirmed.filter(i => i.restored_at).map(i => Math.round((Date.parse(i.restored_at) - Date.parse(i.started_at)) / 60000));
  const latency_increase_pct = m.p95_latency_ms_before && m.p95_latency_ms_after !== null ? Math.round((m.p95_latency_ms_after - m.p95_latency_ms_before) / m.p95_latency_ms_before * 100) : null;
  const breaches = [];
  if (fp_rate !== null && fp_rate > p.budget.max_false_positive_rate) breaches.push('false-positive-rate');
  if (confirmed.length > p.budget.max_confirmed_incidents) breaches.push('policy-caused-incidents');
  if (open.length) breaches.push('policy-incident-still-open');
  if (latency_increase_pct !== null && latency_increase_pct > p.budget.max_latency_increase_pct) breaches.push('latency');
  const unmeasured = [...(fp_rate === null ? ['false-positive-rate'] : []), ...(latency_increase_pct === null ? ['latency'] : [])];
  const lkg = p.versions.find(v => v.state === 'last-known-good') || null, current = p.versions.find(v => v.state === 'current');
  const revert = breaches.some(b => ['policy-caused-incidents', 'policy-incident-still-open'].includes(b));
  const decision = revert ? (lkg ? 'revert-to-last-known-good-proposed' : 'halt-no-last-known-good') : breaches.length ? 'halt-promotion' : unmeasured.length ? 'hold-until-measured' : 'promotion-within-budget';
  return { ...p, false_positive_rate: fp_rate, confirmed_incidents: confirmed.length, open_incidents: open.map(i => i.incident_ref), median_time_to_restore_minutes: median(restore), latency_increase_pct,
    breaches, unmeasured, current_version: current.version, last_known_good: lkg && lkg.version, decision, requires_approval: decision !== 'promotion-within-budget' && decision !== 'hold-until-measured', execution_allowed: false };
}

export function normalizePolicyRollouts(d, now = Date.now()) {
  object(d, ['policies'], 'details');
  fail(Array.isArray(d.policies) && d.policies.length >= 1 && d.policies.length <= 200, 400, 'invalid_policy_rollouts');
  const policies = d.policies.map(p => normalizePolicyRollout(p, now));
  fail(new Set(policies.map(p => p.policy_ref)).size === policies.length, 400, 'duplicate_policy_ref');
  return { policies };
}
